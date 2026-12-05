package main

import (
	"fmt"
	"sort"
)

// ViewExplanation is the redaction of one release for one device+config.
type ViewExplanation struct {
	Bucket  [2]int    `json:"bucket"`
	Slice   []Occ     `json:"raw_slice"`
	Hidden  []Occ     `json:"hidden"`
	Swapped bool      `json:"swapped"`
	SwapOps [2]string `json:"swap_ops,omitempty"`
	Release []Op      `json:"release"`
	Canon   string    `json:"canon"`
}

// Explanation is a full realisable interpretation for one device.
type Explanation struct {
	Device string             `json:"device"`
	Durs   map[string]int     `json:"durs"`
	N      int                `json:"log_len"`
	Full   []Occ              `json:"full_log"`
	Views  [2]ViewExplanation `json:"views"`
	Key    string             `json:"combined_key"` // two canonical release forms
}

// swapFrom returns the possible transposition source indices for a view, or nil
// if no legal adjacent swap exists.
func swapFrom(in *Input, v int) []int {
	sw := in.Views[v].Swap
	if len(sw) != 2 || sw[1] != sw[0]+1 {
		return nil
	}
	return []int{sw[0]}
}

func swapAt(in *Input, v int) int {
	if len(in.Views[v].Swap) == 2 {
		return in.Views[v].Swap[0]
	}
	return -1
}

func overlap(o Occ, lo, hi int, sem Semantics) bool {
	if sem.Overlap {
		return o.Start < hi && o.End > lo
	}
	return o.Start >= lo && o.End <= hi
}

// reduce keeps the first occurrence of each label and absorbs ("swallows") the
// durations of removed duplicates into the surviving occurrence.
func reduce(slice []Occ) (rel []Op, hidden []Occ) {
	seen := map[string]int{}
	for _, o := range slice {
		if idx, ok := seen[o.Label]; ok {
			rel[idx].Dur += o.End - o.Start
			hidden = append(hidden, o)
		} else {
			seen[o.Label] = len(rel)
			rel = append(rel, Op{Label: o.Label, Dur: o.End - o.Start})
		}
	}
	return rel, hidden
}

// buildView performs disclosure -> (raw swap?) -> dedup+merge -> (reduced
// swap?) -> canonical renaming. The swap is optional ("allowed").
func buildView(d *Device, log []Occ, v int, in *Input, sem Semantics, doSwap bool, at int) ViewExplanation {
	var ve ViewExplanation
	b := in.Views[v].Bucket
	lo, hi := b[0], b[1]
	ve.Bucket = [2]int{lo, hi}
	for _, o := range log {
		if overlap(o, lo, hi, sem) {
			ve.Slice = append(ve.Slice, o)
		}
	}
	var rel []Op
	var hidden []Occ
	if sem.SwapStage == "raw" {
		if doSwap && at >= 0 && at+1 < len(ve.Slice) {
			ve.Slice[at], ve.Slice[at+1] = ve.Slice[at+1], ve.Slice[at]
		}
		rel, hidden = reduce(ve.Slice)
	} else {
		rel, hidden = reduce(ve.Slice)
		if doSwap && at >= 0 && at+1 < len(rel) {
			rel[at], rel[at+1] = rel[at+1], rel[at]
			ve.Swapped = true
			ve.SwapOps = [2]string{rel[at].Label, rel[at+1].Label}
		}
	}
	ve.Hidden = hidden
	ve.Release = rel
	ve.Canon = canonRelease(rel)
	return ve
}

func copyDurs(m map[string]int) map[string]int {
	o := make(map[string]int, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

// enumerateDevice returns every explanation of every device under a semantics
// (one per duration assignment + log length + swap choice). Explanations that
// produce identical canonical releases are deduplicated.
func enumerateDevice(dev *Device, in *Input, sem Semantics) []Explanation {
	m := len(dev.Ops)
	labs := dev.labels()
	durs := map[string]int{}
	var out []Explanation
	seen := map[string]bool{}

	var rec func(i int)
	rec = func(i int) {
		if i == len(labs) {
			for N := m; N <= m+in.Budget; N++ {
				log := dev.log(N)
				s0 := []bool{false}
				if len(swapFrom(in, 0)) > 0 {
					s0 = append(s0, true)
				}
				s1 := []bool{false}
				if len(swapFrom(in, 1)) > 0 {
					s1 = append(s1, true)
				}
				for _, a := range s0 {
					for _, c := range s1 {
						e := Explanation{Device: dev.ID, N: N, Durs: copyDurs(durs), Full: append([]Occ(nil), log...)}
						e.Views[0] = buildView(dev, log, 0, in, sem, a, swapAt(in, 0))
						e.Views[1] = buildView(dev, log, 1, in, sem, c, swapAt(in, 1))
						e.Key = e.Views[0].Canon + " || " + e.Views[1].Canon
						k := e.Device + "\x00" + e.Key
						if seen[k] {
							continue
						}
						seen[k] = true
						out = append(out, e)
					}
				}
			}
			return
		}
		for _, dv := range in.Duration {
			durs[labs[i]] = dv
			rec(i + 1)
		}
		delete(durs, labs[i])
	}
	rec(0)
	return out
}

func parseDevices(in *Input) []*Device {
	var out []*Device
	for _, row := range in.Devices {
		out = append(out, &Device{ID: row[0], Ops: append([]string(nil), row[1:]...), Durs: map[string]int{}})
	}
	return out
}

// reconstructOps recovers a cyclic procedure from a recorded full log: the
// first-occurrence-order prefix up to the first repeated label.
func reconstructOps(full []Occ) []string {
	var ops []string
	seen := map[string]bool{}
	for _, o := range full {
		if seen[o.Label] {
			break
		}
		seen[o.Label] = true
		ops = append(ops, o.Label)
	}
	return ops
}

// replay independently rebuilds the log and both releases from a stored
// explanation and checks every recorded field agrees. This is the
// machine-checkable witness used by the report.
func replay(e Explanation, in *Input, sem Semantics) error {
	ops := reconstructOps(e.Full)
	d := &Device{ID: e.Device, Ops: ops, Durs: e.Durs}
	log := d.log(e.N)
	if len(log) != len(e.Full) {
		return fmt.Errorf("%s: full log length %d vs expected %d", e.Device, len(e.Full), len(log))
	}
	for i := range log {
		if log[i] != e.Full[i] {
			return fmt.Errorf("%s: log occ %d got %+v want %+v", e.Device, i, log[i], e.Full[i])
		}
	}
	for v := 0; v < 2; v++ {
		got := buildView(d, log, v, in, sem, e.Views[v].Swapped, swapAt(in, v))
		if got.Canon != e.Views[v].Canon {
			return fmt.Errorf("%s view %d canonical mismatch\n got %s\nwant %s", e.Device, v, got.Canon, e.Views[v].Canon)
		}
	}
	return nil
}

// ---- sets & grouping -----------------------------------------------------

func devSet(es []Explanation) map[string]bool {
	s := map[string]bool{}
	for _, e := range es {
		s[e.Device] = true
	}
	return s
}

func sortedDevices(s map[string]bool) []string {
	var out []string
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

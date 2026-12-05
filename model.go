package main

// Core formal model for the "overlapping redaction" audit.
//
// The task wording is deliberately under-specified ("seem to", "interpretation").
// This file fixes one precise, self-consistent semantics and documents each
// modelling choice so results can be replayed and audited.  Sensitivity to the
// two most debatable choices (swap stage and overlap convention) is exposed in
// Semantics and exercised by the CLI.

import (
	"fmt"
	"sort"
	"strings"
)

type Input struct {
	Devices  [][]string `json:"devices"`  // [id, op0, op1, ...]
	Views    []View     `json:"views"`    // two releases
	Duration []int      `json:"duration"` // allowed single-state durations
	Budget   int        `json:"budget"`   // max extra/hidden occurrences
}

type View struct {
	Bucket []int `json:"bucket"` // [lo, hi)
	Swap   []int `json:"swap"`   // [] or [i, i+1]
}

type Semantics struct {
	SwapStage      string // "reduced" (default) or "raw"
	Overlap        bool   // true: half-open [start,end) intersection (default)
	RenameQuotient bool   // compare releases up to a single common renaming
}

func DefaultSemantics() Semantics {
	return Semantics{SwapStage: "reduced", Overlap: true, RenameQuotient: true}
}

func (s Semantics) String() string {
	return fmt.Sprintf("swap=%s overlap=%v rename-quotient=%v", s.SwapStage, s.Overlap, s.RenameQuotient)
}

type Op struct {
	Label string `json:"label"`
	Dur   int    `json:"dur"`
}

type Occ struct {
	Label string `json:"label"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Device is a cyclic state machine: Ops are the states (with durations chosen
// from the shared value set). Time 0 is the start of Ops[0] (the shared
// initial state).
type Device struct {
	ID   string
	Ops  []string
	Durs map[string]int
}

func (d *Device) clone() *Device {
	nd := &Device{ID: d.ID, Ops: append([]string(nil), d.Ops...), Durs: map[string]int{}}
	for k, v := range d.Durs {
		nd.Durs[k] = v
	}
	return nd
}

// labels returns the distinct operation labels in sorted order.
func (d *Device) labels() []string {
	out := append([]string(nil), d.Ops...)
	sort.Strings(out)
	uniq := out[:0]
	for i, l := range out {
		if i == 0 || l != out[i-1] {
			uniq = append(uniq, l)
		}
	}
	return uniq
}

func (d *Device) durOf(label string) int { return d.Durs[label] }

// log returns the underlying log of length n: the first n entries of the cyclic
// procedure, each carrying its operation's duration, starting at time 0.
func (d *Device) log(n int) []Occ {
	out := make([]Occ, 0, n)
	t := 0
	for i := 0; i < n; i++ {
		lab := d.Ops[i%len(d.Ops)]
		dur := d.durOf(lab)
		out = append(out, Occ{Label: lab, Start: t, End: t + dur})
		t += dur
	}
	return out
}

// Config is the shared interpretation state: one duration assignment, one
// underlying-log length (within the hidden-occurrence budget), one initial state.
type Config struct {
	Durs map[string]int `json:"durs"`
	N    int            `json:"n"`
}

func (c Config) key() string {
	var b strings.Builder
	fmt.Fprintf(&b, "n=%d;", c.N)
	keys := sortedKeys(c.Durs)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%d;", k, c.Durs[k])
	}
	return b.String()
}

// canonRelease maps an ordered release (labels + durations, repeats allowed) to
// a renaming-invariant key.
//
// Labels are unobservable: two releases are indistinguishable iff one can be
// turned into the other by an injective relabelling. Durations are observable.
// Every position gets a token: "first occurrence of its label" or "same label
// as an earlier position". Choosing the lexicographically-smallest assignment
// of public ranks to first occurrences makes the result canonical: the
// remaining freedom (which first occurrence gets which rank) cannot change the
// duration stream or the same-as-previous-indices, so we fix it deterministically.
func canonRelease(ops []Op) string {
	prev := make([]int, len(ops))
	last := map[string]int{}
	for i, op := range ops {
		j, ok := last[op.Label]
		if ok {
			prev[i] = j
		} else {
			prev[i] = -1
		}
		last[op.Label] = i
	}
	rank := map[string]int{}
	var firsts []int
	for i := range ops {
		if prev[i] == -1 {
			rank[ops[i].Label] = len(firsts)
			firsts = append(firsts, i)
		}
	}
	var b strings.Builder
	b.WriteString("seq:")
	for i, op := range ops {
		if i > 0 {
			b.WriteByte('|')
		}
		fmt.Fprintf(&b, "%d.%d", op.Dur, rank[op.Label])
	}
	b.WriteString(";sameas:")
	for i := range ops {
		if prev[i] >= 0 {
			fmt.Fprintf(&b, "%d<-%d;", i, prev[i])
		}
	}
	return b.String()
}

// canonOccurrences canonicalises a disclosed timeline up to renaming, keeping
// absolute times observable.
func canonOccurrences(occ []Occ) string {
	rank := map[string]int{}
	var b strings.Builder
	for _, o := range occ {
		r, ok := rank[o.Label]
		if !ok {
			r = len(rank)
			rank[o.Label] = r
		}
		fmt.Fprintf(&b, "%d.%d.%d|", o.Start, o.End, r)
	}
	return b.String()
}

func sortedKeys[T any](m map[string]T) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

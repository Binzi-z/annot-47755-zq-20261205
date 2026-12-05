package main

import (
	"fmt"
	"strings"
)

// ---- attribution over public prefixes ------------------------------------
//
// The auditor sees the two published canonical release forms but not the
// device identity. Because the two releases share one config, a "public
// prefix" of length k shows the first k released operations of each view.
// Candidate explanations at k are all explanations whose own prefix at k can
// produce the observed prefix. A prefix is "necessarily one device" iff every
// such candidate belongs to the same device.

type PrefixVerdict struct {
	K            int      `json:"k"`
	Devices      []string `json:"devices"`
	Unique       bool     `json:"unique"`
	UniqueDevice string   `json:"unique_device,omitempty"`
}

type Observation struct {
	Key              string          `json:"key"`
	Rep              Explanation     `json:"representative"`
	FullLen          int             `json:"full_prefix_len"`
	Prefixes         []PrefixVerdict `json:"prefixes"`
	UniqueAt         int             `json:"unique_at"` // -1 => ambiguous to the end
	CandidatesAtEnd  []string        `json:"candidates_at_end"`
	WitnessA         *Explanation    `json:"witness_a,omitempty"`
	WitnessB         *Explanation    `json:"witness_b,omitempty"`
	Eliminations     []Elimination   `json:"eliminations,omitempty"`
}

type Elimination struct {
	Device string `json:"device"`
	Reason string `json:"reason"`
	K      int    `json:"k"`
	// The observed prefix the device fails to reproduce, and the device's
	// nearest reachable prefix key.
	ObservedKey string `json:"observed_key"`
	NearestKey  string `json:"nearest_key,omitempty"`
}

type AttributeReport struct {
	Semantics      string        `json:"semantics"`
	NumExplanations int          `json:"num_explanations"`
	Devices        []string      `json:"devices"`
	Observations   []Observation `json:"observations"`
	// Global shortest prefix length at which every observation present at that
	// length is unique; -1 if at least one observation stays ambiguous.
	ShortestUniquePrefix int `json:"shortest_unique_prefix"`
	Ambiguous           bool `json:"ambiguous"`
}

func prefixKey(e Explanation, k int) string {
	return canonRelease(truncateRelease(e.Views[0].Release, k)) + " || " +
		canonRelease(truncateRelease(e.Views[1].Release, k))
}

func truncateRelease(rel []Op, k int) []Op {
	if k > len(rel) {
		k = len(rel)
	}
	if k < 0 {
		k = 0
	}
	return rel[:k]
}

func prefixLen(e Explanation) int {
	a, b := len(e.Views[0].Release), len(e.Views[1].Release)
	if a < b {
		return a
	}
	return b
}

// attributeAll builds the report for every distinct observed stream.
func attributeAll(es []Explanation, in *Input, sem Semantics) AttributeReport {
	rep := AttributeReport{Semantics: sem.String(), NumExplanations: len(es), ShortestUniquePrefix: -1}
	rep.Devices = deviceIDs(es)

	// group explanations by full combined canonical key = possible observation.
	byKey := map[string][]Explanation{}
	for _, e := range es {
		byKey[e.Key] = append(byKey[e.Key], e)
	}
	keys := sortedKeys(byKey)

	for _, key := range keys {
		group := byKey[key]
		obs := Observation{Key: key, FullLen: prefixLen(group[0]), Rep: group[0]}

		// candidate set at each prefix length, scanning ALL explanations.
		for k := 0; k <= obs.FullLen; k++ {
			pv := PrefixVerdict{K: k}
			observed := prefixKey(group[0], k)
			cands := candidatesAt(es, observed, k)
			pv.Devices = deviceIDs(cands)
			if len(pv.Devices) == 1 {
				pv.Unique = true
				pv.UniqueDevice = pv.Devices[0]
				if obs.UniqueAt < 0 {
					obs.UniqueAt = k
				}
			}
			obs.Prefixes = append(obs.Prefixes, pv)
		}

		obs.CandidatesAtEnd = obs.Prefixes[len(obs.Prefixes)-1].Devices
		if obs.UniqueAt >= 0 {
			// exclusion evidence for every other device, measured at obs.UniqueAt
			uni := obs.Prefixes[obs.UniqueAt].UniqueDevice
			observed := prefixKey(group[0], obs.UniqueAt)
			for _, id := range deviceIDs(es) {
				if id == uni {
					continue
				}
				obs.Eliminations = append(obs.Eliminations, excludeDevice(es, id, observed, obs.UniqueAt))
			}
		} else if len(obs.CandidatesAtEnd) >= 2 {
			obs.WitnessA, obs.WitnessB = pickWitnesses(byKey[key], obs.CandidatesAtEnd)
		}
		rep.Observations = append(rep.Observations, obs)
	}

	// global shortest unique prefix over all observations
	best := -1
	allUnique := true
	for _, o := range rep.Observations {
		if o.UniqueAt < 0 {
			allUnique = false
			continue
		}
		if best < 0 || o.UniqueAt < best {
			best = o.UniqueAt
		}
	}
	rep.ShortestUniquePrefix = best
	rep.Ambiguous = !allUnique
	return rep
}

// candidatesAt returns all explanations (any device) whose prefix at k equals
// the observed key. Equality at k means the canonical release prefixes match.
func candidatesAt(es []Explanation, observed string, k int) []Explanation {
	var out []Explanation
	for _, e := range es {
		if prefixLen(e) < k {
			// cannot display k operations; it disagrees (shorter stream)
			continue
		}
		if prefixKey(e, k) == observed {
			out = append(out, e)
		}
	}
	return out
}

// pickWitnesses chooses two explanations from two different devices that
// realise the same observed full key.
func pickWitnesses(group []Explanation, ids []string) (*Explanation, *Explanation) {
	for i := range group {
		if group[i].Device == ids[0] {
			a := group[i]
			for j := range group {
				if group[j].Device != ids[0] {
					b := group[j]
					return &a, &b
				}
			}
		}
	}
	return nil, nil
}

// excludeDevice finds the shortest prefix at which device id cannot reproduce
// the observed stream, giving a machine-checkable certificate.
func excludeDevice(es []Explanation, id string, observed string, k int) Elimination {
	el := Elimination{Device: id, K: k, ObservedKey: observed}
	var own []Explanation
	for _, e := range es {
		if e.Device == id {
			own = append(own, e)
		}
	}
	if len(own) == 0 {
		el.Reason = "empty explanation set: no shared duration/budget/initial-state choice lets this device produce any legal redaction"
		return el
	}
	for j := 0; j <= k; j++ {
		obsJ := truncateKey(observed, j)
		if !anyMatches(own, obsJ, j) {
			el.K = j
			el.Reason = fmt.Sprintf("no explanation of %s reproduces the observed canonical prefix of length %d", id, j)
			el.ObservedKey = obsJ
			if nearest, ok := nearestKey(own, obsJ, j); ok {
				el.NearestKey = nearest
			}
			return el
		}
	}
	el.Reason = fmt.Sprintf("%s matches the observed prefix of length %d yet is not the surviving device (it diverges later within the same observation)", id, k)
	return el
}

func anyMatches(own []Explanation, targetKey string, j int) bool {
	for _, e := range own {
		if prefixLen(e) < j {
			continue
		}
		if truncateKey(prefixKey(e, j), j) == targetKey {
			return true
		}
	}
	return false
}

func nearestKey(own []Explanation, targetKey string, j int) (string, bool) {
	best := ""
	found := false
	for _, e := range own {
		if prefixLen(e) < j {
			continue
		}
		cand := truncateKey(prefixKey(e, j), j)
		if !found {
			best, found = cand, true
		} else if cand < best {
			best = cand
		}
	}
	return best, found
}

func truncateKey(combined string, j int) string {
	parts := strings.Split(combined, " || ")
	if len(parts) != 2 {
		return combined
	}
	return truncSeq(parts[0], j) + " || " + truncSeq(parts[1], j)
}

func truncSeq(canon string, j int) string {
	start := strings.Index(canon, "seq:")
	if start < 0 {
		return canon
	}
	s := canon[start+len("seq:"):]
	if i := strings.Index(s, ";"); i >= 0 {
		s = s[:i]
	}
	if j <= 0 {
		return "seq:"
	}
	toks := strings.Split(s, "|")
	if j < len(toks) {
		toks = toks[:j]
	}
	return "seq:" + strings.Join(toks, "|")
}

func deviceIDs(es []Explanation) []string {
	return sortedDevices(devSet(es))
}

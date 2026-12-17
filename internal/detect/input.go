package detect

import (
	"cmp"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// input is what the flow-table detectors read: a capture's tables once indexing has ended.
type input struct {
	span      engine.Window
	stats     engine.Stats
	endpoints []engine.Endpoint
	convs     []engine.Conversation
	flows     []engine.Flow
	totals    [][2]engine.Bucket                // per flow: [0] sent by its A (which sent its first packet), [1] by its B
	times     []flowTime                        // per flow: its first and last packet, both directions (D124)
	scan      func(fn func(engine.Packet) bool) // every packet in time order until fn returns false
}

type flowTime struct{ first, last time.Duration }

// load reads c's tables. Call it after c.Wait. Until the engine serves its per-flow totals
// shared (M3-contract §10, D1) they come from FlowActivity over the whole span, a copy.
func load(c *engine.Capture) *input {
	in := &input{span: c.Span(), stats: c.Stats(), endpoints: c.Endpoints(), convs: c.Conversations(), flows: c.Flows()}
	in.totals = make([][2]engine.Bucket, len(in.flows))
	in.times = make([]flowTime, len(in.flows))
	for _, a := range c.FlowActivity(in.span) {
		if int(a.Flow) < len(in.flows) {
			in.totals[a.Flow] = [2]engine.Bucket{a.FromA, a.FromB}
			in.times[a.Flow] = flowTime{a.First, a.Last}
		}
	}
	in.scan = func(fn func(engine.Packet) bool) { c.Packets(in.span, fn) }
	return in
}

// answered reports whether f's B sent anything back.
func (in *input) answered(f engine.FlowID) bool { return in.totals[f][1].Packets > 0 }

func (in *input) packets(f engine.FlowID) int64 {
	return in.totals[f][0].Packets + in.totals[f][1].Packets
}

func (in *input) bytes(f engine.FlowID) int64 { return in.totals[f][0].Bytes + in.totals[f][1].Bytes }

// flowsWhere returns the IDs of the flows keep accepts, in ID order.
func (in *input) flowsWhere(keep func(engine.Flow) bool) []engine.FlowID {
	var ids []engine.FlowID
	for i := range in.flows {
		if keep(in.flows[i]) {
			ids = append(ids, engine.FlowID(i))
		}
	}
	return ids
}

// groups sorts ids by key, then first seen, then ID, and calls fn for each run of equal keys.
// Keys are worked out once each, not per comparison: at the flow cap the sort is most of a
// detector's time (M3-S3).
func groups(in *input, ids []engine.FlowID, key func(engine.FlowID) uint64, fn func([]engine.FlowID)) {
	type keyed struct {
		key   uint64
		first time.Duration
		id    engine.FlowID
	}
	ks := make([]keyed, len(ids))
	for i, f := range ids {
		ks[i] = keyed{key(f), in.times[f].first, f}
	}
	slices.SortFunc(ks, func(a, b keyed) int {
		if a.key != b.key {
			return cmp.Compare(a.key, b.key)
		}
		if a.first != b.first {
			return cmp.Compare(a.first, b.first)
		}
		return cmp.Compare(a.id, b.id)
	})
	for i, k := range ks {
		ids[i] = k.id
	}
	for i := 0; i < len(ks); {
		j := i + 1
		for j < len(ks) && ks[j].key == ks[i].key {
			j++
		}
		fn(ids[i:j])
		i = j
	}
}

// distinct counts the distinct keys of ids, using stamp (one entry per possible key, each zero
// or older than gen) so it needs no clearing between calls.
func distinct(ids []engine.FlowID, key func(engine.FlowID) int, stamp []uint32, gen uint32) int {
	n := 0
	for _, f := range ids {
		if k := key(f); stamp[k] != gen {
			stamp[k] = gen
			n++
		}
	}
	return n
}

// slideResult is where a run of flows reached a count of distinct keys within a time window.
type slideResult struct {
	hits    []engine.Window // merged windows that reached the count
	members []engine.FlowID // the flows inside them, in the run's order
	peak    int             // the most distinct keys in one such window
	peakWin engine.Window
}

// slide walks ids (sorted by first seen) with a window of length win and reports where the
// window held at least need distinct keys with at least unanswered (a fraction) of its flows
// unanswered. counts has one entry per possible key, all zero; slide leaves them zero.
func (in *input) slide(ids []engine.FlowID, key func(engine.FlowID) int, counts []int32, win time.Duration, need int, unanswered float64) (r slideResult) {
	l, nDistinct, nUnanswered, added := 0, 0, 0, 0
	drop := func(f engine.FlowID) {
		k := key(f)
		if counts[k]--; counts[k] == 0 {
			nDistinct--
		}
		if !in.answered(f) {
			nUnanswered--
		}
	}
	for i, f := range ids {
		k := key(f)
		if counts[k] == 0 {
			nDistinct++
		}
		counts[k]++
		if !in.answered(f) {
			nUnanswered++
		}
		for in.times[f].first-in.times[ids[l]].first > win {
			drop(ids[l])
			l++
		}
		if nDistinct < need || float64(nUnanswered) < unanswered*float64(i-l+1) {
			continue
		}
		w := span(in.times[ids[l]].first, in.times[f].first)
		if n := len(r.hits); n > 0 && w.Start <= r.hits[n-1].End {
			r.hits[n-1].End = max(r.hits[n-1].End, w.End)
		} else {
			r.hits = append(r.hits, w)
		}
		r.members = append(r.members, ids[max(l, added):i+1]...)
		added = i + 1
		if nDistinct > r.peak {
			r.peak, r.peakWin = nDistinct, w
		}
	}
	for ; l < len(ids); l++ {
		drop(ids[l])
	}
	return r
}

func (in *input) unansweredOf(ids []engine.FlowID) int64 {
	var n int64
	for _, f := range ids {
		if !in.answered(f) {
			n++
		}
	}
	return n
}

// median of xs, which it sorts; 0 for none.
func median(xs []int64) int64 {
	if len(xs) == 0 {
		return 0
	}
	slices.Sort(xs)
	return xs[len(xs)/2]
}

// sortedIDs is ids sorted and without repeats, in a new slice.
func sortedIDs[T cmp.Ordered](ids []T) []T {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return slices.Compact(ids)
}

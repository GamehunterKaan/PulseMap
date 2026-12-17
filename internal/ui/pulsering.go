package ui

import (
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// pulseRing keeps the slices of engine Pulses the Graph has fetched (D35). Slices lie on a fixed
// grid from the capture's start and a slice that has ended never changes, so each frame asks only
// for the slices it lacks or that were still open when fetched.
type pulseRing struct {
	view    *engine.View
	width   time.Duration
	done    bool   // indexing had ended when the ring started
	changes uint64 // the view's Changes() then
	slices  map[int]ringSlice
}

type ringSlice struct {
	pulses []engine.Pulse
	final  bool // fetched after it ended, or after indexing ended: it won't change
}

// pulseSlicesPerTravel is how finely pulses are placed along an edge: a pulse starts at the
// middle of its slice, and a pulse's crossing spans this many slices.
const pulseSlicesPerTravel = 32

// cover makes the ring hold every slice that overlaps [from, to) and calls visit for each, in
// order. Another view, a new width, indexing (or a filter's pass) ending, or after that a change
// starts a new ring: a filter's pass can start again and finish between two frames, so Done
// never reads false (a `finding` filter when the list changes, D196 R4).
func (r *pulseRing) cover(v *engine.View, width, from, to time.Duration, done bool, visit func(k int, s ringSlice)) {
	if width <= 0 || to <= from {
		return
	}
	changes := v.Changes()
	if v != r.view || width != r.width || done != r.done || done && changes != r.changes || r.slices == nil {
		*r = pulseRing{view: v, width: width, done: done, changes: changes, slices: map[int]ringSlice{}}
	}
	lo, hi := floorDiv(from, width), floorDiv(to-1, width)
	for k := range r.slices {
		if k < lo || k > hi {
			delete(r.slices, k)
		}
	}
	first, last := hi+1, lo-1 // the range to fetch: every slice missing or still open
	for k := lo; k <= hi; k++ {
		if s, ok := r.slices[k]; !ok || !s.final {
			first, last = min(first, k), max(last, k)
		}
	}
	if first <= last {
		end := v.Span().End // read before fetching: a slice ending by then is complete
		got := v.Pulses(width, first, last-first+1).Pulses
		for k := first; k <= last; k++ {
			n := 0
			for n < len(got) && got[n].Slice == k {
				n++
			}
			r.slices[k] = ringSlice{pulses: got[:n:n], final: done || time.Duration(k+1)*width <= end}
			got = got[n:]
		}
	}
	for k := lo; k <= hi; k++ {
		visit(k, r.slices[k])
	}
}

// floorDiv is a/b rounded down, for b > 0: offsets before the capture's start are negative.
func floorDiv(a, b time.Duration) int {
	q := a / b
	if a%b < 0 {
		q--
	}
	return int(q)
}

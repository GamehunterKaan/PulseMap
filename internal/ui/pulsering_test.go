package ui

import (
	"testing"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The ring covers the window with grid slices, keeps final slices as the window moves, and
// starts again for a new width; together the slices count every packet once.
func TestPulseRing(t *testing.T) {
	c, err := engine.Open("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	span := c.Span()
	width := (span.End - span.Start) / 40

	var r pulseRing
	var total int64
	var ks []int
	r.cover(c.View, width, span.Start, span.End, true, func(k int, s ringSlice) {
		ks = append(ks, k)
		if !s.final {
			t.Fatalf("slice %d not final after indexing", k)
		}
		for _, p := range s.pulses {
			if p.Slice != k {
				t.Fatalf("pulse of slice %d filed under %d", p.Slice, k)
			}
			total += p.Packets
		}
	})
	if total != c.Stats().IP {
		t.Fatalf("slices count %d packets, the capture has %d", total, c.Stats().IP)
	}
	for i := 1; i < len(ks); i++ {
		if ks[i] != ks[i-1]+1 {
			t.Fatalf("slices out of order: %v", ks)
		}
	}

	// Move the window by a few slices: the slices still in it are the same ones, not refetched.
	k := ks[len(ks)/2]
	kept := r.slices[k]
	r.cover(c.View, width, span.Start+3*width, span.End, true, func(int, ringSlice) {})
	if got := r.slices[k]; len(kept.pulses) == 0 || &got.pulses[0] != &kept.pulses[0] {
		t.Fatal("a final slice was fetched again")
	}
	if _, ok := r.slices[ks[0]]; ok {
		t.Fatal("a slice that left the window was kept")
	}

	r.cover(c.View, width/2, span.Start, span.End, true, func(int, ringSlice) {})
	if r.width != width/2 {
		t.Fatal("a new width didn't start a new ring")
	}
	if _, ok := r.slices[k]; ok && r.slices[k].pulses != nil && &r.slices[k].pulses[0] == &kept.pulses[0] {
		t.Fatal("a new width reused the old slices")
	}
}

package ui

import (
	"image"
	"testing"
	"time"

	"gioui.org/io/key"
)

// Resuming with Space goes on from where it paused (#79): a paused window draws no frames, and the
// time since the last one must not count as played.
func TestResumeAfterPause(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.1)
	now := time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	h.frameAt(now)
	paused := h.v.playhead
	now = now.Add(5 * time.Second) // idle: nothing to draw
	h.r.Queue(key.Event{Name: key.NameSpace, State: key.Press})
	h.frameAt(now)
	if h.v.playhead != paused || !h.v.playing {
		t.Fatalf("resumed after 5 s: playhead %v from %v, playing %v", h.v.playhead, paused, h.v.playing)
	}
	h.frameAt(now.Add(100 * time.Millisecond))
	if got := h.v.playhead - paused; got != 100*time.Millisecond {
		t.Fatalf("100 ms after resuming at 1× it moved %v", got)
	}
}

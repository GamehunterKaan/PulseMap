package ui

import (
	"image"
	"slices"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/unit"
)

// frameAt draws a frame as harness.frame does, at the wall-clock time now.
func (h *harness) frameAt(now time.Time) {
	h.ops.Reset()
	gtx := layout.Context{
		Ops:         &h.ops,
		Constraints: layout.Exact(h.size),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		Now:         now,
		Source:      h.r.Source(),
	}
	h.v.Frame(gtx)
	h.r.Frame(&h.ops)
}

func pulsesNow(g *Graph) (out []f32.Point) {
	for _, pts := range g.pulses {
		out = append(out, pts...)
	}
	return out
}

// When playback reaches the capture's end, the pulses in flight finish crossing their edges within
// one crossing time, and then none is left; nothing new leaves (D146, #21). A pause mid-capture
// freezes them.
func TestPulsesFinishAtTheEnd(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g, v := &h.v.graph, h.v
	span := v.capture.Span()
	travel := v.travel()
	step := 20 * time.Millisecond
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// A pause mid-capture: time passes, the pulses hold still.
	h.frameAt(now)
	held := pulsesNow(g)
	if len(held) == 0 {
		t.Fatal("no pulses mid-capture")
	}
	for range 10 {
		now = now.Add(step)
		h.frameAt(now)
	}
	if !slices.Equal(pulsesNow(g), held) {
		t.Fatal("pulses moved while paused mid-capture")
	}

	// Play from half a crossing before the end.
	v.seek(span.End - travel/2)
	v.playing = true
	var ended time.Time
	var last []f32.Point
	for i := 0; i < 400; i++ {
		now = now.Add(step)
		h.frameAt(now)
		p := pulsesNow(g)
		if ended.IsZero() {
			if v.playhead >= span.End {
				ended = now
				if len(p) == 0 {
					t.Fatal("no pulses in flight when playback reached the end")
				}
			}
			last = p
			continue
		}
		wall := time.Duration(float64(now.Sub(ended)) * v.speed())
		switch {
		case wall < travel/2 && len(p) > 0 && slices.Equal(p, last):
			t.Fatalf("%v after the end the pulses stand still", wall)
		case wall > travel+2*step && len(p) > 0:
			t.Fatalf("%v after the end, more than one crossing (%v), %d pulses are still drawn", wall, travel, len(p))
		}
		last = p
		if wall > 2*travel {
			return
		}
	}
	t.Fatal("playback never reached the end")
}

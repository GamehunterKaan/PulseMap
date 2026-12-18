package ui

import (
	"image"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// timelineAreas returns, in window coordinates, the Timeline's overview strip and its activity.
func timelineAreas(t *testing.T, h *harness) (overview, activity image.Rectangle) {
	t.Helper()
	for _, p := range h.v.dockUI.panes {
		if p.kind == PaneTimeline {
			r := p.r.Add(image.Pt(0, dockTop)).Inset(8) // the pane's inset, at 1 px per dp
			overview = image.Rect(r.Min.X, r.Min.Y, r.Max.X, r.Min.Y+overviewDp)
			activity = image.Rect(r.Min.X, r.Min.Y+overviewDp+4, r.Max.X, r.Max.Y)
			return overview, activity
		}
	}
	t.Fatal("no Timeline pane")
	return
}

func (h *harness) wheel(x, y, dx, dy float32, mods key.Modifiers) {
	h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: f32.Pt(x, y), Scroll: f32.Pt(dx, dy), Modifiers: mods})
	h.frame()
	h.frame()
}

// The window by pointer (S4.1, S4.2 as prototyped in S27): the wheel zooms about the pointer,
// Shift+wheel scrolls, the overview's bar moves and resizes the window, a double-click on it shows
// the whole capture, and a click on the activity seeks inside the window.
func TestTimelineZoomAndScroll(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	span := h.v.capture.Span()
	ov, act := timelineAreas(t, h)
	y := float32(act.Min.Y + act.Dy()/2)
	at := func(x float32, w engine.Window) time.Duration {
		return w.Start + time.Duration(float64(x-float32(act.Min.X))/float64(act.Dx())*float64(w.End-w.Start))
	}

	// One notch asks for another frame at once: the panes drawn before the Timeline read the
	// old window. (Alone in the window, so nothing else is asking for frames.)
	x := float32(act.Min.X + act.Dx()/4)
	lone := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	lone.v.dock.Root = &dockNode{Tabs: []PaneKind{PaneTimeline}}
	lone.frame()
	lone.r.WakeupTime() // the layout change's own redraw
	lone.frame()
	if at, ok := lone.r.WakeupTime(); ok && at.IsZero() { // a zero time is "at once"
		t.Fatal("an idle Timeline asks for frames")
	}
	_, lact := timelineAreas(t, lone)
	lone.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: f32.Pt(float32(lact.Min.X+lact.Dx()/2), float32(lact.Min.Y+lact.Dy()/2)), Scroll: f32.Pt(0, -120)})
	lone.frame()
	if at, ok := lone.r.WakeupTime(); !ok || !at.IsZero() || !lone.v.zoomed {
		t.Fatalf("the wheel (zoomed %v) didn't ask for a frame", lone.v.zoomed)
	}

	// Two notches away from the user zoom in about the pointer, at a quarter of the width.
	before := at(x, span)
	h.wheel(x, y, 0, -240, 0)
	w := h.v.window()
	if !h.v.zoomed || w.End-w.Start >= span.End-span.Start {
		t.Fatalf("the wheel didn't zoom in: %v", w)
	}
	if d := at(x, w) - before; d > (w.End-w.Start)/100 || -d > (w.End-w.Start)/100 {
		t.Fatalf("the time under the pointer moved by %v", d)
	}
	// Shift+wheel scrolls later by a tenth of the window per notch.
	h.wheel(x, y, 0, 120, key.ModShift)
	if w2 := h.v.window(); w2.End-w2.Start != w.End-w.Start || w2.Start-w.Start != (w.End-w.Start)/10 {
		t.Fatalf("Shift+wheel: %v from %v", w2, w)
	}
	w = h.v.window()

	// A click on the activity seeks inside the window, not the capture.
	h.pointer(pointer.Press, x, y)
	h.pointer(pointer.Release, x, y)
	if ph := h.v.playhead; ph < w.Start || ph >= w.End || ph-at(x, w) > (w.End-w.Start)/100 {
		t.Fatalf("seek to %v in %v", ph, w)
	}

	// Dragging the overview's bar moves the window by the same time.
	ovX := func(d time.Duration) float32 {
		return float32(ov.Min.X) + float32(d-span.Start)/float32(span.End-span.Start)*float32(ov.Dx())
	}
	oy := float32(ov.Min.Y + ov.Dy()/2)
	mid := (ovX(w.Start) + ovX(w.End)) / 2
	h.drag(f32.Pt(mid, oy), f32.Pt(mid+50, oy), true)
	w2 := h.v.window()
	if w2.End-w2.Start != w.End-w.Start || w2.Start <= w.Start {
		t.Fatalf("dragging the bar: %v from %v", w2, w)
	}
	// Dragging its end resizes it.
	h.drag(f32.Pt(ovX(w2.End), oy), f32.Pt(ovX(w2.End)+80, oy), true)
	if w3 := h.v.window(); w3.Start != w2.Start || w3.End <= w2.End {
		t.Fatalf("dragging the end: %v from %v", w3, w2)
	}
	// A double-click shows the whole capture.
	h.r.Queue(pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(mid, oy), Time: 10 * time.Second})
	h.r.Queue(pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: f32.Pt(mid, oy), Time: 10*time.Second + 50*time.Millisecond})
	h.r.Queue(pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(mid, oy), Time: 10*time.Second + 150*time.Millisecond})
	h.r.Queue(pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: f32.Pt(mid, oy), Time: 10*time.Second + 200*time.Millisecond})
	h.frame()
	h.frame()
	if h.v.zoomed {
		t.Fatalf("a double-click left the window at %v", h.v.window())
	}
}

// The playhead in a narrowed window (S4.3, S4.4): the arrows step a twentieth of the window,
// playing past its end pages it forward by its own width, and a seek outside moves it to contain
// the playhead.
func TestTimelineWindowFollowsPlayhead(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.1)
	span := h.v.capture.Span()
	width := (span.End - span.Start) / 5
	h.v.placeWindow(span.Start, width)
	h.v.seek(span.Start + width/2)
	h.v.focus = PaneTimeline
	h.frame()
	at := h.v.playhead
	h.press(key.NameRightArrow, 0)
	if h.v.playhead-at != width/20 {
		t.Fatalf("→ stepped %v, want %v", h.v.playhead-at, width/20)
	}
	// Playing past the end pages the window forward.
	h.v.seek(span.Start + width + width/3)
	h.frame()
	if w := h.v.window(); w.Start != span.Start+width || w.End-w.Start != width {
		t.Fatalf("after passing the end, window %v", w)
	}
	// End moves it to the capture's end, Home back to the start.
	h.press(key.NameEnd, 0)
	if w := h.v.window(); w.End != span.End || w.End-w.Start != width {
		t.Fatalf("End: window %v", w)
	}
	h.press(key.NameHome, 0)
	if w := h.v.window(); w.Start != span.Start || w.End-w.Start != width {
		t.Fatalf("Home: window %v", w)
	}
	h.run("Show whole capture (Timeline)")
	if h.v.zoomed {
		t.Fatal("Show whole capture")
	}

	// Ctrl+= and Ctrl+0 zoom the focused Timeline, not the Graph (D125).
	scale := h.v.graph.scale
	h.press("=", key.ModShortcut)
	if w := h.v.window(); !h.v.zoomed || w.End-w.Start >= span.End-span.Start || h.v.graph.scale != scale {
		t.Fatalf("Ctrl+= with the Timeline focused: window %v, Graph scale %v from %v", w, h.v.graph.scale, scale)
	}
	h.press("-", key.ModShortcut)
	h.press("=", key.ModShortcut)
	h.press("0", key.ModShortcut)
	if h.v.zoomed || h.v.graph.scale != scale {
		t.Fatal("Ctrl+0 with the Timeline focused")
	}
}

// Headless render check: the Timeline zoomed to a fifth of the capture, the bar on the overview.
func TestRenderTimelineZoomed(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			span := h.v.capture.Span()
			h.v.placeWindow(span.Start+(span.End-span.Start)*2/5, (span.End-span.Start)/5)
			h.frame()
			checkGraphRender(t, "timeline_zoomed", p, h.screenshot())
		})
	}
}

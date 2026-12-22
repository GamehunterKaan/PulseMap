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

// The window goes where the user puts it, away from the playhead too (#80): the wheel keeps the time
// under the pointer however far it zooms, Shift+wheel and the strip move it and it stays there.
func TestTimelineWindowStaysWherePut(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	span := h.v.capture.Span()
	all := span.End - span.Start
	ov, act := timelineAreas(t, h)
	y := float32(act.Min.Y + act.Dy()/2)
	near := func(a, b, tol time.Duration) bool { return a-b <= tol && b-a <= tol }

	x := float32(act.Min.X + act.Dx()/10)
	pivot := span.Start + all/10
	for i := 1; i <= 8; i++ {
		h.wheel(x, y, 0, -120, 0)
		w := h.v.window()
		if at := w.Start + (w.End-w.Start)/10; !near(at, pivot, all/200) {
			t.Fatalf("notch %d: the time under the pointer went from %v to %v; window %v", i, pivot, at, w)
		}
	}
	width := h.v.window().End - h.v.window().Start
	// A press on the strip centres the window there, wherever the playhead is.
	oy := float32(ov.Min.Y + ov.Dy()/2)
	h.click(f32.Pt(float32(ov.Min.X)+0.8*float32(ov.Dx()), oy), 0)
	if w := h.v.window(); !near((w.Start+w.End)/2, span.Start+all*8/10, all/200) || !near(w.End-w.Start, width, 2) {
		t.Fatalf("a press on the strip at 80 %% put the window at %v", w)
	}
	w := h.v.window()
	h.wheel(x, y, 0, -240, key.ModShift) // two notches earlier
	if w2 := h.v.window(); !near(w.Start-w2.Start, width/5, 2) {
		t.Fatalf("Shift+wheel moved the window from %v to %v", w, w2)
	}
	// A seek brings it back to the playhead: → steps from where the playhead was.
	h.v.focus = PaneTimeline
	h.frame()
	h.press(key.NameRightArrow, 0)
	if w := h.v.window(); h.v.playhead < w.Start || h.v.playhead >= w.End {
		t.Fatalf("after a seek to %v the window is %v", h.v.playhead, w)
	}
}

// Two wheel events in one frame both count, and a click after one seeks in the window it made (#97).
func TestTimelineEventsInOneFrame(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	span := h.v.capture.Span()
	all := span.End - span.Start
	_, act := timelineAreas(t, h)
	at := f32.Pt(float32(act.Min.X+act.Dx()/4), float32(act.Min.Y+act.Dy()/2))
	wheel := pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: at, Scroll: f32.Pt(0, 120), Modifiers: key.ModShift}
	h.v.setWindow(engine.Window{Start: span.Start + all/4, End: span.Start + all/2})
	h.frame()
	w := h.v.window()
	h.r.Queue(wheel, wheel)
	h.frame()
	if moved, want := h.v.window().Start-w.Start, 2*((w.End-w.Start)/10); moved != want {
		t.Fatalf("two notches in one frame moved the window %v, want %v", moved, want)
	}
	wheel.Modifiers = 0
	wheel.Scroll.Y = -480
	h.r.Queue(wheel, pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: at})
	h.frame()
	w = h.v.window()
	if want := w.Start + (w.End-w.Start)/4; h.v.playhead-want > all/1000 || want-h.v.playhead > all/1000 {
		t.Fatalf("a click after a zoom in one frame: playhead %v, want %v in %v", h.v.playhead, want, w)
	}
}

// Only the primary button seeks and moves the window (#97), as in every other pane.
func TestTimelinePrimaryButtonOnly(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	span := h.v.capture.Span()
	all := span.End - span.Start
	h.v.setWindow(engine.Window{Start: span.Start + all*4/10, End: span.Start + all*6/10})
	h.frame()
	ov, act := timelineAreas(t, h)
	w, playhead := h.v.window(), h.v.playhead
	for _, b := range []pointer.Buttons{pointer.ButtonSecondary, pointer.ButtonTertiary} {
		for _, r := range []image.Rectangle{ov, act} {
			y := float32(r.Min.Y + r.Dy()/2)
			for i, x := range []float32{0.1, 0.2, 0.3} {
				k := pointer.Move
				if i == 0 {
					k = pointer.Press
				}
				h.r.Queue(pointer.Event{Kind: k, Source: pointer.Mouse, Buttons: b, Position: f32.Pt(float32(r.Min.X)+x*float32(r.Dx()), y)})
				h.frame()
			}
			h.r.Queue(pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: f32.Pt(float32(r.Min.X), y)})
			h.frame()
			if h.v.window() != w || h.v.playhead != playhead {
				t.Fatalf("button %v on %v: window %v, playhead %v; want %v, %v", b, r, h.v.window(), h.v.playhead, w, playhead)
			}
		}
	}
}

// Playing leaves a window the user moved off the playhead where it is, and follows again once the
// playhead has come into it, even if it crosses the whole window between two frames, or on a seek
// (the product owner's answer to #80, D310).
func TestTimelineFollowsAgain(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0)
	span := h.v.capture.Span()
	all := span.End - span.Start
	now := time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	play := func(d time.Duration) { now = now.Add(d); h.frameAt(now) }
	start := func(at time.Duration, w engine.Window) {
		h.v.playing = false
		h.v.seek(at)
		play(0)
		h.v.setWindow(w)
		h.v.togglePlay()
		play(0)
	}
	put := engine.Window{Start: span.Start + all/2, End: span.Start + all*6/10}

	start(span.Start, put)
	play(all * 3 / 10)
	if h.v.window() != put {
		t.Fatalf("playing at %v moved the window to %v", h.v.playhead, h.v.window())
	}
	play(all * 25 / 100) // into it
	if h.v.window() != put {
		t.Fatalf("the playhead at %v is in the window, which moved to %v", h.v.playhead, h.v.window())
	}
	play(all / 10) // past its end: it pages again
	if w := h.v.window(); w.Start != put.End {
		t.Fatalf("playing past the end at %v: window %v", h.v.playhead, w)
	}

	start(span.Start+all*4/10, put)
	play(all * 25 / 100) // over the whole window in one frame
	if w := h.v.window(); w.Start != put.End {
		t.Fatalf("the playhead crossed the window to %v; it is %v", h.v.playhead, w)
	}

	start(span.Start+all*8/10, put) // moved behind the playhead
	play(all / 10)
	if h.v.window() != put {
		t.Fatalf("playing ahead of the window at %v moved it to %v", h.v.playhead, h.v.window())
	}
	h.v.seek(span.Start + all/4)
	play(0)
	if w := h.v.window(); h.v.playhead < w.Start || h.v.playhead >= w.End {
		t.Fatalf("a seek to %v left the window at %v", h.v.playhead, w)
	}

	// Playing again from the end goes back to the start: a window that was following does too, one
	// the user put elsewhere stays.
	for _, moved := range []bool{false, true} {
		h.v.setWindow(engine.Window{Start: span.End - all/10, End: span.End})
		h.v.seek(span.End)
		h.v.playing = false
		play(0)
		if moved {
			h.v.setWindow(put)
		}
		h.v.togglePlay()
		play(0)
		if w := h.v.window(); !moved && w.Start != span.Start || moved && w != put {
			t.Fatalf("played again from the start (moved %v): window %v", moved, w)
		}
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

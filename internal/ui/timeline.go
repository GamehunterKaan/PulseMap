package ui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func init() {
	registerPane(PaneTimeline, func(v *View) pane { return &Timeline{s: &v.shared} })
}

const (
	minWindow     = time.Millisecond // the narrowest window the Timeline zooms to
	windowZoom    = 1.25             // per wheel notch
	overviewDp    = 16               // the overview strip's height
	edgeGrabDp    = 5                // how near a window edge a press on the overview resizes it
	doubleClickIn = 400 * time.Millisecond
)

// Timeline is the Timeline pane (SPEC §6, S4 as prototyped in S27): a thin overview strip of the
// whole capture with the window drawn on it as a bar, and below it the window's activity and the
// playhead. A click or drag on the activity seeks; the wheel zooms the window about the pointer
// and Shift+wheel scrolls it. On the overview, dragging the bar moves the window, dragging its
// edges resizes it, and a double-click shows the whole capture. Playback controls are in the
// window-wide bar (D41).
type Timeline struct {
	s *shared
	// Pointer tags for the activity and the overview strip. Not struct{}: two zero-size fields
	// may share an address, and Gio would take them for one tag.
	seek, overview byte

	// The overview drag: which part was grabbed, and where in capture time.
	grab      int // 0 none, 1 the bar, 2 its start, 3 its end
	grabAt    time.Duration
	grabWin   engine.Window
	lastPress time.Duration // the last overview press, for double-clicks (pointer.Event.Time)

	hist, all []engine.Bucket // the window's activity and the whole capture's
	histKey   histKey
	allKey    histKey

	stripM, winM findingMarks      // where findings are marked on the strip and over the activity
	rs           []image.Rectangle // scratch for the marks
}

type histKey struct {
	w       engine.Window
	view    *engine.View
	changes uint64
	n       int
}

func (t *Timeline) layout(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Surface)
	layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		size := gtx.Constraints.Max
		oh := gtx.Dp(overviewDp)
		if size.Y < 3*oh {
			return t.histogram(gtx, th) // too short for both: the activity alone
		}
		og := gtx
		og.Constraints = layout.Exact(image.Pt(size.X, oh))
		t.overviewStrip(og, th)
		gap := gtx.Dp(4)
		off := image.Pt(0, oh+gap)
		hg := gtx
		hg.Constraints = layout.Exact(image.Pt(size.X, size.Y-off.Y))
		defer op.Offset(off).Push(gtx.Ops).Pop()
		return t.histogram(hg, th)
	})
}

func (t *Timeline) reset() { *t = Timeline{s: t.s} }

func (t *Timeline) stop() {}

func (t *Timeline) commands() []command {
	return []command{
		// The arrows seek a twentieth of the window while the Timeline has focus (D69, S4.3).
		{title: "Step back (Timeline)", keys: []key.Filter{{Name: key.NameLeftArrow}}, run: func() { t.step(-1) }, focused: true},
		{title: "Step forward (Timeline)", keys: []key.Filter{{Name: key.NameRightArrow}}, run: func() { t.step(+1) }, focused: true},
		// Ctrl+=, Ctrl+− and Ctrl+0 act on the focused pane (D125).
		{title: "Zoom in (Timeline)", keys: []key.Filter{{Name: "+", Required: key.ModShortcut, Optional: key.ModShift}, {Name: "=", Required: key.ModShortcut, Optional: key.ModShift}}, run: func() { t.zoomAbout(0.5, windowZoom*windowZoom) }, focused: true},
		{title: "Zoom out (Timeline)", keys: []key.Filter{{Name: "-", Required: key.ModShortcut}}, run: func() { t.zoomAbout(0.5, 1/(windowZoom*windowZoom)) }, focused: true},
		{title: "Show whole capture (Timeline)", keys: []key.Filter{{Name: "0", Required: key.ModShortcut}}, run: t.s.wholeCapture, ok: func() bool { return t.s.zoomed }, focused: true},
	}
}

func (t *Timeline) step(dir int) {
	w := t.s.window()
	t.s.seek(t.s.playhead + time.Duration(dir)*(w.End-w.Start)/20)
}

// zoomAbout scales the window by f (above 1 narrows it), keeping the time at fraction at of
// it still.
func (t *Timeline) zoomAbout(at float32, f float64) {
	w := t.s.window()
	width := w.End - w.Start
	pivot := w.Start + time.Duration(float64(at)*float64(width))
	nw := time.Duration(float64(width) / f)
	nw = max(nw, minWindow)
	start := pivot - time.Duration(float64(at)*float64(nw))
	t.s.placeWindow(start, nw)
}

// histogram draws the window's activity with the playhead, and seeks, zooms and scrolls.
func (t *Timeline) histogram(gtx layout.Context, th *Theme) layout.Dimensions {
	size := gtx.Constraints.Max
	r := image.Rectangle{Max: size}
	fillRect(gtx.Ops, r, th.Background)
	c := t.s.capture
	if c == nil || size.X <= 0 || size.Y <= 0 {
		return layout.Dimensions{Size: size}
	}
	win := t.s.window()
	width := win.End - win.Start
	if width <= 0 {
		return layout.Dimensions{Size: size}
	}

	area := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &t.seek)
	pointer.CursorPointer.Add(gtx.Ops)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &t.seek, Kinds: pointer.Press | pointer.Drag | pointer.Scroll,
			ScrollX: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32},
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32}})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		// The panes drawn before the Timeline this frame read the old window or playhead.
		gtx.Execute(op.InvalidateCmd{})
		win = t.s.window() // an earlier event of this frame may have moved it
		width = win.End - win.Start
		f := min(max(pe.Position.X/float32(size.X), 0), 1)
		switch pe.Kind {
		case pointer.Scroll:
			// A notch is 120. Shift+wheel (which Windows may send as a horizontal scroll) scrolls
			// a tenth of the window per notch; the wheel alone zooms, away from the user in.
			if dx := pe.Scroll.X; dx != 0 || pe.Modifiers.Contain(key.ModShift) {
				if dx == 0 {
					dx = pe.Scroll.Y
				}
				t.s.placeWindow(win.Start+time.Duration(float64(dx)/120*float64(width)/10), width)
			} else {
				t.zoomAbout(f, math.Pow(windowZoom, float64(-pe.Scroll.Y)/120))
			}
		default:
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				t.s.seek(win.Start + time.Duration(float64(f)*float64(width)))
			}
		}
	}
	win = t.s.window()
	width = win.End - win.Start

	// Activity bars, recomputed only when the window, the index or the width changes.
	n := max(size.X/3, 1)
	view := t.s.view()
	key := histKey{win, view, view.Changes(), n}
	if t.histKey != key {
		t.hist, t.histKey = view.Activity(win, n), key
	}
	x := float32(t.s.playhead-win.Start) / float32(width) * float32(size.X)
	t.spanTint(gtx, th, size, win)
	drawBars(gtx, t.hist, size, th.Bars, withAlpha(th.NodeStroke, 200), x)
	t.activityMarks(gtx, th, size, win)
	if note := t.emptyNote(); note != "" {
		l := material.Label(th.M, unit.Sp(13), note)
		l.Color, l.MaxLines = th.TextMuted, 1
		layout.Center.Layout(gtx, l.Layout)
	}

	dp := gtx.Metric.PxPerDp
	if x >= 0 && x <= float32(size.X) {
		fillRect(gtx.Ops, image.Rect(int(x-dp), 0, int(x+dp), size.Y), th.Playhead)
	}
	return layout.Dimensions{Size: size}
}

// emptyNote says why the histogram is blank once the filter's pass is done: the filter matches
// nothing in the capture, or nothing in the window. Empty while there are bars to see.
func (t *Timeline) emptyNote() string {
	for _, b := range t.hist {
		if b.Packets > 0 {
			return ""
		}
	}
	n, ok := t.s.matched()
	switch {
	case !ok:
		return ""
	case n == 0:
		return "No packets match " + t.s.filter.String()
	}
	return "No matching packets in the window"
}

// overviewStrip draws the whole capture's activity with the window as a bar, and moves and
// resizes the window.
func (t *Timeline) overviewStrip(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	r := image.Rectangle{Max: size}
	fillRect(gtx.Ops, r, th.Background)
	c := t.s.capture
	if c == nil {
		return
	}
	span := c.Span()
	width := span.End - span.Start
	if width <= 0 {
		return
	}
	toX := func(d time.Duration) float32 { return float32(d-span.Start) / float32(width) * float32(size.X) }
	toT := func(x float32) time.Duration {
		return span.Start + time.Duration(float64(min(max(x/float32(size.X), 0), 1))*float64(width))
	}

	area := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &t.overview)
	pointer.CursorGrab.Add(gtx.Ops)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &t.overview, Kinds: pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		gtx.Execute(op.InvalidateCmd{})
		win := t.s.window()
		at := toT(pe.Position.X)
		switch pe.Kind {
		case pointer.Press:
			if !pe.Buttons.Contain(pointer.ButtonPrimary) {
				continue
			}
			if pe.Time-t.lastPress < doubleClickIn && t.lastPress != 0 {
				t.s.wholeCapture()
				t.grab, t.lastPress = 0, 0
				continue
			}
			t.lastPress = pe.Time
			grab := float32(gtx.Dp(edgeGrabDp))
			x0, x1 := toX(win.Start), toX(win.End)
			switch {
			case t.s.zoomed && abs32(pe.Position.X-x0) <= grab:
				t.grab = 2
			case t.s.zoomed && abs32(pe.Position.X-x1) <= grab:
				t.grab = 3
			case pe.Position.X >= x0 && pe.Position.X <= x1:
				t.grab = 1
			default:
				// Outside the bar: centre the window there, then drag it from its middle.
				t.s.placeWindow(at-(win.End-win.Start)/2, win.End-win.Start)
				t.grab = 1
			}
			t.grabAt, t.grabWin = at, t.s.window()
		case pointer.Drag:
			w := t.grabWin
			switch t.grab {
			case 1:
				t.s.placeWindow(w.Start+at-t.grabAt, w.End-w.Start)
			case 2:
				start := min(at, w.End-minWindow)
				t.s.setWindow(engine.Window{Start: start, End: w.End})
			case 3:
				end := max(at, w.Start+minWindow)
				t.s.setWindow(engine.Window{Start: w.Start, End: end})
			}
		case pointer.Release, pointer.Cancel:
			t.grab = 0
		}
	}

	n := max(size.X/2, 1)
	view := t.s.view()
	key := histKey{span, view, view.Changes(), n}
	if t.allKey != key {
		t.all, t.allKey = view.Activity(span, n), key
	}
	drawBars(gtx, t.all, size, withAlpha(th.Bars, 160), withAlpha(th.Bars, 160), -1)
	t.stripMarks(gtx, th, size, span)

	// The window as a bar over it, with its edges as handles; the playhead as a thin line.
	win := t.s.window()
	x0, x1 := int(toX(win.Start)), int(math.Ceil(float64(toX(win.End))))
	x1 = max(x1, x0+gtx.Dp(2))
	bar := image.Rect(x0, 0, x1, size.Y)
	fillRect(gtx.Ops, bar, withAlpha(th.NodeStroke, 46))
	frame(gtx.Ops, bar, gtx.Dp(1), th.NodeStroke)
	px := int(toX(t.s.playhead))
	fillRect(gtx.Ops, image.Rect(px, 0, px+max(gtx.Dp(1), 1), size.Y), th.Playhead)
}

// drawBars draws buckets as bars filling size, tallest to the top; left of x they are drawn in
// played, the rest in c.
func drawBars(gtx layout.Context, buckets []engine.Bucket, size image.Point, c, played color.NRGBA, x float32) {
	n := len(buckets)
	if n == 0 {
		return
	}
	var peak int64 = 1
	for _, b := range buckets {
		peak = max(peak, b.Packets)
	}
	bw := float32(size.X) / float32(n)
	bars := func() clip.Op {
		var p clip.Path
		p.Begin(gtx.Ops)
		for i, b := range buckets {
			if b.Packets == 0 {
				continue
			}
			h := float32(size.Y) * float32(b.Packets) / float32(peak)
			x0 := float32(i) * bw
			p.MoveTo(f32.Pt(x0, float32(size.Y)))
			p.LineTo(f32.Pt(x0+max(bw-1, 1), float32(size.Y)))
			p.LineTo(f32.Pt(x0+max(bw-1, 1), float32(size.Y)-h))
			p.LineTo(f32.Pt(x0, float32(size.Y)-h))
			p.Close()
		}
		return clip.Outline{Path: p.End()}.Op()
	}
	paint.FillShape(gtx.Ops, c, bars())
	if x > 0 {
		// The part already played is drawn brighter.
		cl := clip.Rect(image.Rect(0, 0, int(min(x, float32(size.X))), size.Y)).Push(gtx.Ops)
		paint.FillShape(gtx.Ops, played, bars())
		cl.Pop()
	}
}

func abs32(x float32) float32 { return float32(math.Abs(float64(x))) }

// formatOffset prints a capture offset in the format the capture's span picks, so all its offsets
// read alike (D216): m:ss.mmm when it is shorter than an hour, h:mm:ss.mmm when it runs an hour or
// longer. One before the capture's first packet has a "-" (D301).
func formatOffset(d time.Duration, span engine.Window) string {
	sign := ""
	if d <= -time.Millisecond { // less reads 0:00.000
		sign = "-"
	}
	d = d.Abs()
	if span.End >= span.Start+time.Hour {
		return fmt.Sprintf("%s%d:%02d:%02d.%03d", sign, int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60, d.Milliseconds()%1000)
	}
	return fmt.Sprintf("%s%d:%02d.%03d", sign, int(d.Minutes()), int(d.Seconds())%60, d.Milliseconds()%1000)
}

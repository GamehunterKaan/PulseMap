package ui

import (
	"fmt"
	"image"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func init() {
	registerPane(PaneTimeline, func(v *View) pane { return &Timeline{s: &v.shared} })
}

// Timeline is the Timeline pane: activity over the whole capture and the playhead, which a
// click or drag moves (SPEC §6). Playback controls are in the window-wide bar (D41).
type Timeline struct {
	s    *shared
	seek struct{} // pointer tag for the histogram

	hist    []engine.Bucket
	histKey struct {
		span    engine.Window
		view    *engine.View
		changes uint64
		n       int
	}
}

func (t *Timeline) layout(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Surface)
	layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return t.histogram(gtx, th, &t.s.player)
	})
}

func (t *Timeline) reset() { *t = Timeline{s: t.s} }

func (t *Timeline) stop() {}

func (t *Timeline) commands() []command {
	// The arrows seek while the Timeline has focus (D69).
	return []command{
		{title: "Step back (Timeline)", keys: []key.Filter{{Name: key.NameLeftArrow}}, run: func() { t.s.step(-1) }, focused: true},
		{title: "Step forward (Timeline)", keys: []key.Filter{{Name: key.NameRightArrow}}, run: func() { t.s.step(+1) }, focused: true},
	}
}

func (t *Timeline) histogram(gtx layout.Context, th *Theme, v *player) layout.Dimensions {
	size := gtx.Constraints.Max
	r := image.Rectangle{Max: size}
	fillRect(gtx.Ops, r, th.Background)
	c := v.capture
	if c == nil || size.X <= 0 || size.Y <= 0 {
		return layout.Dimensions{Size: size}
	}
	span := c.Span()
	width := span.End - span.Start
	if width <= 0 {
		return layout.Dimensions{Size: size}
	}

	// Seek on press and drag.
	area := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &t.seek)
	pointer.CursorPointer.Add(gtx.Ops)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &t.seek, Kinds: pointer.Press | pointer.Drag})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok {
			f := min(max(pe.Position.X/float32(size.X), 0), 1)
			v.seek(span.Start + time.Duration(f*float32(width)))
		}
	}

	// Activity bars, through the filter, recomputed only when the index, the filter or the
	// width changes.
	n := max(size.X/3, 1)
	view := t.s.view()
	if ch := view.Changes(); t.histKey.span != span || t.histKey.view != view || t.histKey.changes != ch || t.histKey.n != n {
		t.hist = view.Activity(span, n)
		t.histKey.span, t.histKey.view, t.histKey.changes, t.histKey.n = span, view, ch, n
	}
	var peak int64 = 1
	for _, b := range t.hist {
		peak = max(peak, b.Packets)
	}
	bw := float32(size.X) / float32(n)
	bars := func() clip.Op {
		var p clip.Path
		p.Begin(gtx.Ops)
		for i, b := range t.hist {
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
	x := float32(v.playhead-span.Start) / float32(width) * float32(size.X)
	paint.FillShape(gtx.Ops, th.Bars, bars())
	// The part already played is drawn brighter.
	played := clip.Rect(image.Rect(0, 0, int(x), size.Y)).Push(gtx.Ops)
	paint.FillShape(gtx.Ops, withAlpha(th.NodeStroke, 200), bars())
	played.Pop()

	// Playhead.
	dp := gtx.Metric.PxPerDp
	fillRect(gtx.Ops, image.Rect(int(x-dp), 0, int(x+dp), size.Y), th.Playhead)
	return layout.Dimensions{Size: size}
}

// formatOffset prints a capture offset as m:ss.mmm (or h:mm:ss for long captures).
func formatOffset(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d >= time.Hour {
		return fmt.Sprintf("%d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d:%02d.%03d", int(d.Minutes()), int(d.Seconds())%60, d.Milliseconds()%1000)
}

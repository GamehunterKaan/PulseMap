package ui

import (
	"fmt"
	"image"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Timeline is the Timeline pane: transport controls, activity over the whole capture and the
// playhead, which a click or drag moves (SPEC §6).
type Timeline struct {
	play, slower, faster widget.Clickable
	seek                 struct{} // pointer tag for the histogram

	hist    []engine.Bucket
	histKey struct {
		span engine.Window
		ip   int64
		n    int
	}
}

func (t *Timeline) Layout(gtx layout.Context, th *Theme, v *View) layout.Dimensions {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Surface)
	for t.play.Clicked(gtx) {
		v.togglePlay()
	}
	for t.slower.Clicked(gtx) {
		v.changeSpeed(-1)
	}
	for t.faster.Clicked(gtx) {
		v.changeSpeed(+1)
	}
	inset := layout.UniformInset(unit.Dp(8))
	return inset.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return t.controls(gtx, th, v) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Flexed(1, func(gtx layout.Context) layout.Dimensions { return t.histogram(gtx, th, v) }),
		)
	})
}

func (t *Timeline) controls(gtx layout.Context, th *Theme, v *View) layout.Dimensions {
	button := func(c *widget.Clickable, label string) layout.FlexChild {
		return layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			b := material.Button(th.M, c, label)
			b.Background, b.Color = th.Divider, th.Text
			b.TextSize = unit.Sp(13)
			b.Inset = layout.Inset{Top: 4, Bottom: 4, Left: 10, Right: 10}
			return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, b.Layout)
		})
	}
	playLabel := "Play"
	if v.playing {
		playLabel = "Pause"
	}
	text := func(s string, muted bool) layout.FlexChild {
		return layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			l := material.Label(th.M, unit.Sp(13), s)
			l.Color = th.Text
			if muted {
				l.Color = th.TextMuted
			}
			return layout.Inset{Right: unit.Dp(16)}.Layout(gtx, l.Layout)
		})
	}
	status := "No capture"
	clock := ""
	if c := v.capture; c != nil {
		s, p := c.Stats(), c.Progress()
		span := c.Span()
		clock = fmt.Sprintf("%s / %s", formatOffset(v.playhead-span.Start), formatOffset(span.End-span.Start))
		status = fmt.Sprintf("%d packets · %d endpoints · %d conversations", s.IP, len(c.Endpoints()), len(c.Conversations()))
		if m := s.MalformedTotal(); m > 0 {
			status += fmt.Sprintf(" · %d malformed", m)
		}
		if !p.Done && p.TotalBytes > 0 {
			status += fmt.Sprintf(" · indexing %d%%", p.BytesRead*100/p.TotalBytes)
		}
		if s.Damaged {
			status += " · file ends in a damaged record"
		}
	}
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
		button(&t.play, playLabel),
		button(&t.slower, "−"),
		text(fmt.Sprintf("%g×", v.speed()), false),
		button(&t.faster, "+"),
		text(clock, false),
		text(status, true),
	)
}

func (t *Timeline) histogram(gtx layout.Context, th *Theme, v *View) layout.Dimensions {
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

	// Activity bars, recomputed only when the index or the width changes.
	n := max(size.X/3, 1)
	ip := c.Stats().IP
	if t.histKey.span != span || t.histKey.ip != ip || t.histKey.n != n {
		t.hist = c.Activity(span, n)
		t.histKey.span, t.histKey.ip, t.histKey.n = span, ip, n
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

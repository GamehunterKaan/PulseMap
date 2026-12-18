package ui

import (
	"fmt"
	"image"

	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// bar is the window-wide strip above the panes (D41): the command list and Open buttons, play,
// speed, the clock, the capture's status, indexing progress and cancel. It is not a pane, so
// closing the Timeline never takes playback away.
type bar struct {
	commands, open, play, slower, faster, cancel, cancelOpen widget.Clickable

	countedAt                int64 // Stats().IP when the tables below were counted
	endpoints, conversations int
}

const barDp = 40

// Layout draws the bar across the top of gtx and returns its height.
func (b *bar) Layout(gtx layout.Context, th *Theme, v *View) int {
	for b.commands.Clicked(gtx) {
		v.palette.show()
	}
	v.palette.takeFocus(gtx) // before the filter field draws (#48)
	for b.open.Clicked(gtx) {
		v.chooseCapture()
	}
	for b.play.Clicked(gtx) {
		v.togglePlay()
	}
	for b.slower.Clicked(gtx) {
		v.changeSpeed(-1)
	}
	for b.faster.Clicked(gtx) {
		v.changeSpeed(+1)
	}
	for b.cancel.Clicked(gtx) {
		v.cancelIndexing()
	}
	for b.cancelOpen.Clicked(gtx) {
		v.cancelOpening()
	}

	h := gtx.Dp(barDp)
	w := gtx.Constraints.Max.X
	fillRect(gtx.Ops, image.Rect(0, 0, w, h), th.Surface)
	fillRect(gtx.Ops, image.Rect(0, h-gtx.Dp(1), w, h), th.Divider)
	bg := gtx
	bg.Constraints = layout.Exact(image.Pt(w, h-gtx.Dp(1)))
	cl := clip.Rect(image.Rectangle{Max: bg.Constraints.Max}).Push(gtx.Ops)
	defer cl.Pop()

	// x is how far the row has come, so the filter field knows where it is in the window.
	x := gtx.Dp(8)
	track := func(w layout.Widget) layout.Widget {
		return func(gtx layout.Context) layout.Dimensions { d := w(gtx); x += d.Size.X; return d }
	}
	button := func(c *widget.Clickable, label string, enabled bool) layout.FlexChild {
		return layout.Rigid(track(func(gtx layout.Context) layout.Dimensions {
			if !enabled {
				gtx = gtx.Disabled()
			}
			btn := material.Button(th.M, c, label)
			btn.Background, btn.Color = th.Divider, th.Text
			if !enabled {
				btn.Color = th.TextMuted
			}
			btn.TextSize = unit.Sp(13)
			btn.Inset = layout.Inset{Top: 4, Bottom: 4, Left: 10, Right: 10}
			return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, btn.Layout)
		}))
	}
	text := func(s string, c colorRole) layout.FlexChild {
		return layout.Rigid(track(func(gtx layout.Context) layout.Dimensions {
			l := material.Label(th.M, unit.Sp(13), s)
			l.Color = th.role(c)
			l.MaxLines = 1
			return layout.Inset{Right: unit.Dp(14)}.Layout(gtx, l.Layout)
		}))
	}
	gap := layout.Rigid(track(layout.Spacer{Width: unit.Dp(10)}.Layout))

	has := v.capture != nil
	playLabel := "Play"
	if v.playing {
		playLabel = "Pause"
	}
	clock := "–:––"
	if has {
		span := v.capture.Span()
		clock = fmt.Sprintf("%s / %s", formatOffset(v.playhead-span.Start, span), formatOffset(span.End-span.Start, span))
	}
	status, role := v.status()
	children := []layout.FlexChild{
		button(&b.commands, "Commands", true),
		button(&b.open, "Open…", !v.choosing),
		gap,
		button(&b.play, playLabel, has),
		button(&b.slower, "−", true),
		text(fmt.Sprintf("%g×", v.speed()), roleText),
		button(&b.faster, "+", true),
		gap,
		text(clock, roleText),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			if !has {
				return layout.Dimensions{}
			}
			v.filterBar.at = image.Pt(x, h)
			return layout.Inset{Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return v.filterBar.Layout(gtx, th, v)
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			l := material.Label(th.M, unit.Sp(13), status)
			l.Color = th.role(role)
			l.MaxLines = 1
			return layout.W.Layout(gtx, l.Layout)
		}),
	}
	if v.fview != nil && !v.fview.Progress().Done && !v.indexing() {
		// The filter's pass over the index (D67): results are exact while it runs.
		p := v.fview.Progress()
		frac := float32(0)
		if p.TotalBytes > 0 {
			frac = float32(p.BytesRead) / float32(p.TotalBytes)
		}
		children = append(children, gap, text(fmt.Sprintf("Filtering %d%%", int(frac*100)), roleMuted))
	} else if f, ok := v.exportProgress(); ok {
		children = append(children, gap, text(fmt.Sprintf("Exporting %d%%", int(f*100)), roleMuted))
	} else if n, ok := v.matched(); ok && n == 0 {
		children = append(children, gap, text("0 packets match", roleWarning)) // the bar is full: only the surprise
	}
	if v.indexing() {
		p := v.capture.Progress()
		frac := float32(0)
		if p.TotalBytes > 0 {
			frac = float32(p.BytesRead) / float32(p.TotalBytes)
		}
		children = append(children,
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				size := image.Pt(gtx.Dp(120), gtx.Dp(6))
				fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Divider)
				fillRect(gtx.Ops, image.Rect(0, 0, int(frac*float32(size.X)), size.Y), th.EdgeActive)
				return layout.Inset{Right: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Dimensions{Size: size}
				})
			}),
			text(fmt.Sprintf("Indexing %d%%", int(frac*100)), roleMuted),
			button(&b.cancel, "Cancel", true),
		)
	}
	if v.opening != "" {
		children = append(children, button(&b.cancelOpen, "Cancel", true)) // beside "Opening x…" (#18, 10b)
	}
	layout.Inset{Left: unit.Dp(8), Right: unit.Dp(4)}.Layout(bg, func(gtx layout.Context) layout.Dimensions {
		// W centres the row vertically and lets each control take its own height.
		return layout.W.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0) // the status flexes into the rest
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx, children...)
		})
	})
	return h
}

// status is the bar's description of the capture, or the last error, with the index cache's
// note after it.
func (v *View) status() (string, colorRole) {
	if v.notice.text != "" {
		return v.notice.text, v.notice.role
	}
	s, role := v.captureStatus()
	if v.atNote != "" && v.message == "" && v.opening == "" && v.capture != nil {
		s, role = s+" · "+v.atNote, roleWarning
	}
	if v.memNote != "" && v.message == "" && v.opening == "" && v.capture != nil {
		s, role = s+" · "+v.memNote, roleWarning
	}
	if v.cacheNote == "" || v.message != "" || v.opening != "" {
		return s, role
	}
	if v.cacheFault {
		role = roleWarning
	}
	return s + " · " + v.cacheNote, role
}

func (v *View) captureStatus() (string, colorRole) {
	switch {
	case v.message != "":
		return v.message, roleWarning
	case v.opening != "":
		return "Opening " + v.opening + "…", roleMuted
	case v.capture == nil:
		return "No capture open", roleMuted
	}
	s := v.capture.Stats()
	if s.IP != v.bar.countedAt || v.bar.endpoints == 0 { // the tables are copied: count them only when they grow
		v.bar.countedAt, v.bar.endpoints, v.bar.conversations = s.IP, len(v.capture.Endpoints()), len(v.capture.Conversations())
	}
	out := fmt.Sprintf("%s · %d packets · %d endpoints · %d conversations", v.name, s.IP, v.bar.endpoints, v.bar.conversations)
	if m := s.MalformedTotal(); m > 0 {
		out += fmt.Sprintf(" · %d malformed", m)
	}
	if s.Damaged {
		out += " · file ends in a damaged record"
	}
	if v.cancelled {
		out += " · indexing cancelled"
	}
	if err := v.capture.Progress().Err; err != nil {
		return out + " · read error: " + err.Error(), roleWarning
	}
	return out, roleMuted
}

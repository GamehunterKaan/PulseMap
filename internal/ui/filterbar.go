package ui

import (
	"errors"
	"image"
	"strings"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// filterBar is the filter field in the window-wide bar (D120): Ctrl+F puts the caret in it; each
// keystroke only parses and shows what is wrong (the token underlined, a "!" mark and the message
// under the field, not colour alone); Enter applies, and Enter on an empty field clears; ↑ and ↓
// recall this session's earlier filters; Escape leaves the field. While it has the caret it takes
// every key but Escape, F6 and Ctrl chords (S6).
type filterBar struct {
	editor  widget.Editor
	focus   bool                // put the caret in the field on the next frame
	err     *engine.FilterError // what is wrong with the text, if anything
	parsed  string              // the text err is for
	history []string            // applied filters, oldest first, this session only
	recall  int                 // index into history while ↑ ↓ recall; len(history) when not
}

const filterFieldDp = 300

// typing reports whether the field has the caret.
func (f *filterBar) typing(gtx layout.Context) bool { return gtx.Focused(&f.editor) }

// focusField puts the caret in the field (Ctrl+F).
func (f *filterBar) focusField() { f.focus = true }

// setText replaces the field's text and parses it.
func (f *filterBar) setText(s string) {
	f.editor.SetText(s)
	f.editor.SetCaret(len(s), len(s))
	f.parse()
}

func (f *filterBar) parse() {
	t := f.editor.Text()
	if t == f.parsed {
		return
	}
	f.parsed, f.err = t, nil
	if strings.TrimSpace(t) == "" {
		return
	}
	if _, err := engine.ParseFilter(t); err != nil {
		var fe *engine.FilterError
		if !errors.As(err, &fe) {
			fe = &engine.FilterError{Pos: 0, End: len(t), Msg: err.Error()}
		}
		f.err = fe
	}
}

// apply runs the field's text as the filter: empty clears it. A text that doesn't parse changes
// nothing; its error is already shown.
func (v *View) applyFilter() {
	f := &v.filterBar
	f.parse()
	t := strings.TrimSpace(f.editor.Text())
	if t == "" {
		v.clearFilter()
		return
	}
	pf, err := engine.ParseFilter(t)
	if err != nil {
		return
	}
	if v.filter == nil || v.filter.String() != t {
		v.setFilter(pf) // each new filter starts a pass over the index: not again for the same one
	}
	if n := len(f.history); n == 0 || f.history[n-1] != t {
		f.history = append(f.history, t)
	}
	f.recall = len(f.history)
}

// clearFilter shows everything again and empties the field.
func (v *View) clearFilter() {
	v.setFilter(nil)
	v.filterBar.setText("")
	v.filterBar.recall = len(v.filterBar.history)
}

// Layout draws the field into the bar, handling its keys; the error's message is drawn over the
// panes below it.
func (f *filterBar) Layout(gtx layout.Context, th *Theme, v *View) layout.Dimensions {
	if f.focus {
		gtx.Execute(key.FocusCmd{Tag: &f.editor})
		f.focus = false
	}
	f.editor.SingleLine, f.editor.Submit = true, true
	for {
		ev, ok := gtx.Event(
			key.Filter{Focus: &f.editor, Name: key.NameUpArrow},
			key.Filter{Focus: &f.editor, Name: key.NameDownArrow},
			key.Filter{Focus: &f.editor, Name: key.NameEscape},
		)
		if !ok {
			break
		}
		e, ok := ev.(key.Event)
		if !ok || e.State != key.Press {
			continue
		}
		switch e.Name {
		case key.NameUpArrow:
			if f.recall > 0 {
				f.recall--
				f.setText(f.history[f.recall])
			}
		case key.NameDownArrow:
			if f.recall < len(f.history) {
				f.recall++
				t := ""
				if f.recall < len(f.history) {
					t = f.history[f.recall]
				}
				f.setText(t)
			}
		case key.NameEscape:
			gtx.Execute(key.FocusCmd{}) // leave the field: the panes have the keys again
		}
	}
	for {
		ev, ok := f.editor.Update(gtx)
		if !ok {
			break
		}
		if _, ok := ev.(widget.SubmitEvent); ok {
			v.applyFilter()
		}
	}
	f.parse()

	w := min(gtx.Dp(filterFieldDp), gtx.Constraints.Max.X)
	h := gtx.Dp(28)
	r := image.Rectangle{Max: image.Pt(w, h)}
	fillRect(gtx.Ops, r, th.Background)
	border := th.Divider
	switch {
	case f.err != nil:
		border = th.Playhead
	case v.filter != nil:
		border = th.NodeStroke // a filter is in effect
	}
	bw := gtx.Dp(1)
	if f.err != nil || f.typing(gtx) {
		bw = gtx.Dp(2)
	}
	frame(gtx.Ops, r, bw, border)

	pad := gtx.Dp(8)
	mark := 0
	if f.err != nil {
		// The "!" mark: the second cue besides the border's colour (D16).
		mark = gtx.Dp(16)
		l := material.Label(th.M, unit.Sp(14), "!")
		l.Color = th.Playhead
		l.Font.Weight = 700
		off := op.Offset(image.Pt(w-mark-gtx.Dp(2), gtx.Dp(5))).Push(gtx.Ops)
		l.Layout(gtx)
		off.Pop()
	}
	eg := gtx
	eg.Constraints = layout.Exact(image.Pt(max(w-2*pad-mark, 0), h-gtx.Dp(10)))
	off := op.Offset(image.Pt(pad, gtx.Dp(6))).Push(gtx.Ops)
	cl := clip.Rect(image.Rectangle{Max: eg.Constraints.Max}).Push(gtx.Ops)
	e := material.Editor(th.M, &f.editor, "Filter (Ctrl+F): host 10.0.0.1 and tcp port 443")
	e.TextSize = unit.Sp(13)
	e.Color, e.HintColor = th.Text, th.TextMuted
	e.Layout(eg)
	if f.err != nil {
		// Underline the token at fault, measured as the editor shapes the text before it.
		t := f.editor.Text()
		x0 := textWidth(eg, th, t[:min(f.err.Pos, len(t))])
		x1 := textWidth(eg, th, t[:min(max(f.err.End, f.err.Pos), len(t))])
		x1 = max(x1, x0+gtx.Dp(6)) // a missing token at the end still gets a mark
		y := eg.Constraints.Max.Y - gtx.Dp(2)
		fillRect(gtx.Ops, image.Rect(x0, y, x1, y+gtx.Dp(2)), th.Playhead)
	}
	cl.Pop()
	off.Pop()

	if f.err != nil && f.editor.Text() != "" && !v.palette.open {
		// The message, under the field and over the panes.
		m := op.Record(gtx.Ops)
		op.Offset(image.Pt(0, h+gtx.Dp(6))).Add(gtx.Ops)
		message(gtx, th, w, f.err.Msg)
		op.Defer(gtx.Ops, m.Stop())
	}
	return layout.Dimensions{Size: image.Pt(w, h)}
}

// textWidth is how wide s is in the filter field's font.
func textWidth(gtx layout.Context, th *Theme, s string) int {
	if s == "" {
		return 0
	}
	m := op.Record(gtx.Ops)
	l := material.Label(th.M, unit.Sp(13), s)
	l.MaxLines = 1
	gtx.Constraints = layout.Constraints{Max: image.Pt(1<<20, gtx.Constraints.Max.Y)}
	d := l.Layout(gtx)
	m.Stop() // measured, not drawn
	return d.Size.X
}

// message draws a box at least w wide holding s in the warning colour.
func message(gtx layout.Context, th *Theme, w int, s string) {
	rec := op.Record(gtx.Ops)
	gtx.Constraints = layout.Constraints{Min: image.Pt(w, 0), Max: image.Pt(max(w, gtx.Dp(420)), gtx.Dp(200))}
	d := layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		l := material.Label(th.M, unit.Sp(13), s)
		l.Color = th.Text
		return l.Layout(gtx)
	})
	call := rec.Stop()
	r := image.Rectangle{Max: d.Size}
	fillRect(gtx.Ops, r, th.Surface)
	frame(gtx.Ops, r, gtx.Dp(1), th.Playhead)
	call.Add(gtx.Ops)
}

package ui

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"strings"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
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
	editor   widget.Editor
	hasCaret bool                // the field had the caret in the last frame
	at       image.Point         // its lower left corner in the window, where Shift+F10 opens its menu
	menuTag  struct{}            // a right-click in the field opens Cut, Copy and Paste (D141(4))
	focus    bool                // put the caret in the field on the next frame
	err      *engine.FilterError // what is wrong with the text, if anything
	parsed   string              // the text err is for
	applied  string              // the text of the filter in effect, as Enter applied it
	history  []string            // applied filters, oldest first, this session only
	recall   int                 // index into history while ↑ ↓ recall; len(history) when not

	// Why "Filter to selection" couldn't write a filter, shown under the field for a while.
	note      string
	noteUntil time.Time // zero: from the next frame

	// The cheat sheet (D213(3), #42): open under the field until Escape, F1, "?" or the caret leaves.
	sheet     bool
	sheetSeen bool // the field has had the caret since the sheet opened
	helpTag   byte // the "?" at the field's right end; not struct{}, which would share sheetTag's address (#85)
	sheetTag  byte // the sheet, so a press on it doesn't reach the panes below
}

const (
	filterFieldDp = 300
	filterNoteFor = 6 * time.Second
)

// typing reports whether the field has the caret.
func (f *filterBar) typing(gtx layout.Context) bool { return gtx.Focused(&f.editor) }

// pending is the hint for a text that parses but isn't the filter in effect (D135): "Enter to
// apply", or "Enter to clear" for an emptied field; "" when the text is what is in effect.
func (f *filterBar) pending(v *View) string {
	in := ""
	if v.filter != nil {
		in = f.applied
	}
	switch t := strings.TrimSpace(f.editor.Text()); {
	case f.err != nil || t == in:
		return ""
	case t == "":
		return "Enter to clear"
	default:
		return "Enter to apply"
	}
}

// focusField puts the caret in the field (Ctrl+F).
func (f *filterBar) focusField() { f.focus = true }

// showSheet opens the cheat sheet with the caret in the field, so a filter can be written while
// reading it.
func (f *filterBar) showSheet() { f.sheet, f.sheetSeen, f.focus = true, false, true }

// setText replaces the field's text and parses it.
func (f *filterBar) setText(s string) {
	f.editor.SetText(s)
	f.editor.SetCaret(len(s), len(s))
	f.parse()
}

// hint is what the field says at its right end: that the text typed isn't in effect yet, else
// "updating…" while a `finding` filter keeps the last findings until a rerun's (D197(1)).
func (f *filterBar) hint(v *View, pending string) string {
	if pending != "" || f.err != nil || v.filter == nil || v.capture == nil { // never over the "!"
		return pending
	}
	if _, _, ok := v.filter.UsesFindings(); !ok {
		return ""
	}
	if _, _, st := v.capture.Findings(); st.Phase == engine.FindingsExpected || st.Phase == engine.FindingsRunning {
		return "updating…"
	}
	return ""
}

func (f *filterBar) parse() {
	t := f.editor.Text()
	if t == f.parsed {
		return
	}
	f.parsed, f.err, f.note = t, nil, ""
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
	f.applied = t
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
			key.Filter{Focus: &f.editor, Name: key.NameF1},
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
			if f.sheet {
				f.sheet = false // the first Escape closes the cheat sheet, the next leaves the field
			} else {
				gtx.Execute(key.FocusCmd{}) // leave the field: the panes have the keys again
			}
		case key.NameF1:
			f.sheet, f.sheetSeen = !f.sheet, true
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
	f.hasCaret = f.typing(gtx)
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &f.helpTag, Kinds: pointer.Press})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok && e.Buttons.Contain(pointer.ButtonPrimary) {
			if f.sheet {
				f.sheet = false
			} else {
				f.showSheet()
			}
		}
	}
	for { // a press on the sheet is its own, not the panes' below
		if _, ok := gtx.Event(pointer.Filter{Target: &f.sheetTag, Kinds: pointer.Press}); !ok {
			break
		}
	}
	switch {
	case f.sheet && f.hasCaret:
		f.sheetSeen = true
	case f.sheet && f.sheetSeen && !f.focus:
		f.sheet = false // the caret has left the field
	}
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &f.menuTag, Kinds: pointer.Press})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok && e.Buttons.Contain(pointer.ButtonSecondary) {
			v.openFieldMenu(v.pressAt)
		}
	}
	pending := f.pending(v)
	border := th.Divider
	switch {
	case f.err != nil:
		border = th.Playhead
	case v.filter != nil && pending == "":
		border = th.NodeStroke // the field shows the filter in effect
	}
	bw := gtx.Dp(1)
	if f.err != nil || f.typing(gtx) {
		bw = gtx.Dp(2)
	}
	frame(gtx.Ops, r, bw, border)

	pad := gtx.Dp(8)
	// The "?" that opens the cheat sheet, at the field's right end.
	q := gtx.Dp(22)
	qr := image.Rect(w-q-bw, bw, w-bw, h-bw)
	if f.sheet {
		fillRect(gtx.Ops, qr, th.Selection)
	}
	ql := material.Label(th.M, unit.Sp(13), "?")
	ql.Color = th.TextMuted
	ql.Font.Weight = 700
	qm := op.Record(gtx.Ops)
	qd := ql.Layout(gtx)
	qc := qm.Stop()
	qo := op.Offset(qr.Min.Add(image.Pt((qr.Dx()-qd.Size.X)/2, (qr.Dy()-qd.Size.Y)/2))).Push(gtx.Ops)
	qc.Add(gtx.Ops)
	qo.Pop()
	w -= q // what follows lays out left of the "?"
	mark := 0
	if f.err != nil {
		// The "!" mark: the second cue besides the border's colour (D16).
		mark = gtx.Dp(16)
		l := material.Label(th.M, unit.Sp(14), "!")
		l.Color = th.WarmText
		l.Font.Weight = 700
		off := op.Offset(image.Pt(w-mark-gtx.Dp(2), gtx.Dp(5))).Push(gtx.Ops)
		l.Layout(gtx)
		off.Pop()
	}
	if hintText := f.hint(v, pending); hintText != "" {
		// The hint: the text isn't in effect until Enter (D135), said in words, not colour alone.
		l := material.Label(th.M, unit.Sp(12), hintText)
		l.Color = th.TextMuted
		l.MaxLines = 1
		m := op.Record(gtx.Ops)
		d := l.Layout(gtx)
		c := m.Stop()
		mark = d.Size.X + gtx.Dp(12) // a gap between the text and the hint
		off := op.Offset(image.Pt(w-pad-d.Size.X, (h-d.Size.Y)/2)).Push(gtx.Ops)
		c.Add(gtx.Ops)
		off.Pop()
	}
	eg := gtx
	eg.Constraints = layout.Exact(image.Pt(max(w-2*pad-mark, 0), h-gtx.Dp(10)))
	off := op.Offset(image.Pt(pad, gtx.Dp(6))).Push(gtx.Ops)
	cl := clip.Rect(image.Rectangle{Max: eg.Constraints.Max}).Push(gtx.Ops)
	e := material.Editor(th.M, &f.editor, "Filter (Ctrl+F): host 10.0.0.1 and tcp port 443")
	e.TextSize = unit.Sp(13)
	e.Color, e.HintColor, e.SelectionColor = th.Text, th.TextMuted, th.Selection
	e.Layout(eg)
	if f.err != nil {
		underlineFault(eg, th, f.editor.Text(), f.err)
	}
	cl.Pop()
	off.Pop()
	// Over the editor, passing presses through to it: the right-click menu's.
	area := clip.Rect(r).Push(gtx.Ops)
	pass := pointer.PassOp{}.Push(gtx.Ops)
	event.Op(gtx.Ops, &f.menuTag)
	pass.Pop()
	area.Pop()
	qa := clip.Rect(qr).Push(gtx.Ops) // over both, and not passed on: a press on "?" leaves the caret
	pointer.CursorPointer.Add(gtx.Ops)
	event.Op(gtx.Ops, &f.helpTag)
	qa.Pop()
	w += q

	msg := ""
	switch {
	case f.err != nil && f.editor.Text() != "":
		msg = f.err.Msg
	case f.note != "":
		if f.noteUntil.IsZero() {
			f.noteUntil = gtx.Now.Add(filterNoteFor)
		}
		if gtx.Now.Before(f.noteUntil) {
			msg = f.note
			gtx.Execute(op.InvalidateCmd{At: f.noteUntil})
		} else {
			f.note = ""
		}
	}
	y := h + gtx.Dp(6)
	if msg != "" && !v.palette.open {
		// The message, under the field and over the panes.
		m := op.Record(gtx.Ops)
		op.Offset(image.Pt(0, y)).Add(gtx.Ops)
		y += message(gtx, th, w, msg) + gtx.Dp(4)
		op.Defer(gtx.Ops, m.Stop())
	}
	if f.sheet && !v.palette.open {
		m := op.Record(gtx.Ops)
		op.Offset(image.Pt(0, y)).Add(gtx.Ops)
		f.drawSheet(gtx, th)
		op.Defer(gtx.Ops, m.Stop())
	}
	return layout.Dimensions{Size: image.Pt(w, h)}
}

// underlineFault underlines the part of t at fault in a 13 sp editor laid out in gtx, measured
// as the editor shapes the text before it: the filter field's and a watch rule's.
func underlineFault(gtx layout.Context, th *Theme, t string, err *engine.FilterError) {
	x0 := textWidth(gtx, th, t[:min(max(err.Pos, 0), len(t))])
	x1 := textWidth(gtx, th, t[:min(max(err.End, err.Pos, 0), len(t))])
	x1 = max(x1, x0+gtx.Dp(6)) // a missing token at the end still gets a mark
	y := gtx.Constraints.Max.Y - gtx.Dp(2)
	fillRect(gtx.Ops, image.Rect(x0, y, x1, y+gtx.Dp(2)), th.Playhead)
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

// message draws a box at least w wide holding s in the warning colour; it returns its height.
func message(gtx layout.Context, th *Theme, w int, s string) int {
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
	return d.Size.Y
}

// cheatSheet is the filter language at a glance (D213(3), SPEC §5): an example of each keyword and
// what it matches.
var cheatSheet = [][2]string{
	{"host 10.0.0.1", "packets to or from this address (IPv4 or IPv6)"},
	{"src host 10.0.0.1", "from it; dst host: to it"},
	{"net 10.0.0.0/8", "to or from an address in this network"},
	{"port 443", "TCP or UDP port 443, either side"},
	{"tcp port 80", "TCP only; udp port 53 likewise"},
	{"portrange 6000-6010", "a port in this range"},
	{"tcp   udp   icmp", "that protocol (icmp also ICMPv6)"},
	{"ip   ip6", "IPv4 or IPv6 packets"},
	{"finding", "the flows of any finding"},
	{"finding scan.port", "of one kind, or a family: finding scan"},
	{"and   &&", "both"},
	{"or   ||", "either"},
	{"not   !", "the opposite: not port 22"},
	{"( )", "group: host 10.0.0.1 and (port 80 or port 443)"},
}

// drawSheet draws the cheat sheet at the origin, over the panes.
func (f *filterBar) drawSheet(gtx layout.Context, th *Theme) {
	pad, gap, rowH := gtx.Dp(12), gtx.Dp(16), gtx.Dp(22)
	label := func(s string, sp float32, c color.NRGBA, bold bool) (op.CallOp, int) {
		l := material.Label(th.M, unit.Sp(sp), s)
		l.Color = c
		l.MaxLines = 1
		if bold {
			l.Font.Weight = 600
		}
		m := op.Record(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: image.Pt(1<<20, rowH)}
		d := l.Layout(lg)
		return m.Stop(), d.Size.X
	}
	type cell struct {
		c op.CallOp
		w int
	}
	var keys, says []cell
	kw, sw := 0, 0
	for _, row := range cheatSheet {
		kc, k := label(row[0], 13, th.Text, true)
		sc, s := label(row[1], 13, th.TextMuted, false)
		keys, says = append(keys, cell{kc, k}), append(says, cell{sc, s})
		kw, sw = max(kw, k), max(sw, s)
	}
	title, tw := label("Filter language", 13, th.Text, true)
	foot, fw := label("Addresses only, no names. Repeat the keyword: port 80 or port 443.", 12, th.TextMuted, false)
	w := max(pad+kw+gap+sw+pad, pad+tw+pad, pad+fw+pad)
	h := pad + rowH*(len(cheatSheet)+2) + gtx.Dp(6) + pad
	r := image.Rectangle{Max: image.Pt(w, h)}
	fillRect(gtx.Ops, r, th.Surface)
	frame(gtx.Ops, r, gtx.Dp(1), th.Divider)
	at := func(c op.CallOp, x, y int) {
		o := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
		c.Add(gtx.Ops)
		o.Pop()
	}
	y := pad
	at(title, pad, y)
	y += rowH + gtx.Dp(6)
	for i := range keys {
		at(keys[i].c, pad, y)
		at(says[i].c, pad+kw+gap, y)
		y += rowH
	}
	at(foot, pad, y)
	a := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &f.sheetTag)
	a.Pop()
}

// filterToSelection writes the selection as the filter and applies it (D89(5)), or says under the
// field why it can't.
func (v *View) filterToSelection() {
	expr, err := selectionFilter(&v.sel, v.capture.Endpoints(), v.capture.Conversations(), v.capture.Flows())
	if err != nil {
		v.filterBar.note, v.filterBar.noteUntil = "Can't filter to the selection: "+err.Error(), time.Time{}
		return
	}
	v.filterBar.setText(expr)
	v.applyFilter()
}

// excludeFromFilter appends `and not …` for the selection to the filter in effect (D141(5)):
// the filter applied, not text pending in the field (D135). The selection is written as
// "Filter to selection" writes it, so exactly its packets leave; D38's 32 terms count the
// filter's and the selection's together.
func (v *View) excludeFromFilter() {
	expr, err := selectionFilter(&v.sel, v.capture.Endpoints(), v.capture.Conversations(), v.capture.Flows())
	if err == nil {
		expr = "not (" + expr + ")"
		if v.filter != nil {
			expr = "(" + v.filter.String() + ") and " + expr
		}
		if _, perr := engine.ParseFilter(expr); perr != nil {
			err = fmt.Errorf("with the filter it needs more than %d terms", maxSelectionTerms)
		}
	}
	if err != nil {
		v.filterBar.note, v.filterBar.noteUntil = "Can't exclude the selection: "+err.Error(), time.Time{}
		return
	}
	v.filterBar.setText(expr)
	v.applyFilter()
}

// selectionFilter writes an expression matching exactly the selection's packets: endpoints as
// host terms, a subnet whose every endpoint is selected as one net term; conversations as both
// hosts; flows by each end's address and port in both directions. It fails past D38's 32 terms
// and for flows the language can't name.
func selectionFilter(sel *selection, eps []engine.Endpoint, convs []engine.Conversation, flows []engine.Flow) (string, error) {
	var groups []string
	terms := 0
	add := func(n int, s string) { terms, groups = terms+n, append(groups, s) }
	between := func(a, b string) string {
		if a == b { // "host a and host a" is every packet of a (#97)
			return "src host " + a + " and dst host " + a
		}
		return "host " + a + " and host " + b
	}
	switch sel.kind {
	case selEndpoints:
		inSubnet := map[[8]byte]int{}
		for _, e := range eps {
			inSubnet[subnet(e.Addr)]++
		}
		chosen := map[[8]byte][]engine.EndpointID{}
		var order [][8]byte
		sel.each(func(id uint32) {
			if int(id) >= len(eps) {
				return
			}
			k := subnet(eps[id].Addr)
			if chosen[k] == nil {
				order = append(order, k)
			}
			chosen[k] = append(chosen[k], engine.EndpointID(id))
		})
		for _, k := range order {
			ids := chosen[k]
			if len(ids) > 1 && len(ids) == inSubnet[k] {
				add(1, "net "+prefixOf(eps[ids[0]].Addr))
				continue
			}
			for _, id := range ids {
				add(1, "host "+eps[id].Addr.String())
			}
		}
	case selConversations:
		sel.each(func(id uint32) {
			if int(id) < len(convs) {
				c := convs[id]
				add(2, between(eps[c.A].Addr.String(), eps[c.B].Addr.String()))
			}
		})
	case selFlows:
		var bad error
		sel.each(func(id uint32) {
			if int(id) >= len(flows) || bad != nil {
				return
			}
			f := flows[id]
			a, b := eps[f.A].Addr.String(), eps[f.B].Addr.String()
			switch {
			case f.Proto == engine.ProtoICMP:
				add(3, between(a, b)+" and icmp")
			case f.Proto == engine.ProtoOther:
				bad = fmt.Errorf("the filter language has no term for IP protocol %d", f.IPProto)
			case f.APort == 0 && f.BPort == 0:
				bad = errors.New("a flow of later fragments has no ports to filter on")
			default:
				p := strings.ToLower(protoName[f.Proto])
				one := func(sa, sb string, pa, pb uint16) string {
					return fmt.Sprintf("src host %s and %s src port %d and dst host %s and %s dst port %d", sa, p, pa, sb, p, pb)
				}
				add(8, "("+one(a, b, f.APort, f.BPort)+") or ("+one(b, a, f.BPort, f.APort)+")")
			}
		})
		if bad != nil {
			return "", bad
		}
	}
	if len(groups) == 0 {
		return "", errors.New("nothing selected")
	}
	if terms > maxSelectionTerms {
		return "", fmt.Errorf("it needs %d terms and a filter holds at most %d", terms, maxSelectionTerms)
	}
	if len(groups) == 1 {
		return groups[0], nil
	}
	return "(" + strings.Join(groups, ") or (") + ")", nil
}

// maxSelectionTerms is the engine's limit on a filter's terms (D38).
const maxSelectionTerms = 32

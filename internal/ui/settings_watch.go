package ui

import (
	"errors"
	"fmt"
	"image"
	"slices"
	"strconv"
	"strings"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The watch rules in the settings pane (D148(1), D185, D191(2), T4): each a name, a filter, a
// strength and a least packet count; at most watchMost; a rule whose filter detection refuses is
// kept and shown broken, and detection leaves it out until it is fixed.

// watchMost is how many rules detection keeps (detect's maxWatch, T4).
const watchMost = 32

const (
	settingsRuleWideDp = unit.Dp(620) // the least width for a rule's fields on one line
	settingsAddH       = unit.Dp(40)
)

var watchGrades = []string{"low", "medium", "high"}

// watchKind is the watch rules' kind's kept name: the rules are shown under it.
const watchKind = "watch"

// ruleSetting is one watch rule's fields.
type ruleSetting struct {
	name, filter, least widget.Editor
	grade               string
	gradeBtn, del       widget.Clickable
	err                 *engine.FilterError // the filter's fault, or nil
	// As last drawn, in the pane; empty when not: for tests.
	nameAt, filterAt, gradeAt, leastAt, delAt image.Rectangle
}

func newRule(w detect.WatchRule) *ruleSetting {
	r := &ruleSetting{grade: w.Grade}
	r.name.SingleLine, r.filter.SingleLine, r.least.SingleLine = true, true, true
	r.least.Filter = "0123456789"
	r.name.SetText(w.Name)
	r.filter.SetText(w.Filter)
	if w.MinPackets > 0 {
		r.least.SetText(strconv.FormatInt(w.MinPackets, 10))
	}
	r.check()
	return r
}

// check finds the filter's fault, if any: none for an empty filter, a rule not yet written.
func (r *ruleSetting) check() {
	r.err = nil
	whole := r.filter.Text()
	t := strings.TrimSpace(whole)
	if t == "" {
		return
	}
	if err := detect.CheckWatch(t); err != nil {
		var fe *engine.FilterError
		if !errors.As(err, &fe) {
			fe = &engine.FilterError{Msg: err.Error()}
		}
		at := *fe // where it is in the field, spaces before the filter included
		lead := strings.Index(whole, t)
		at.Pos, at.End = at.Pos+lead, at.End+lead
		r.err = &at
	}
}

// rule is the rule its fields ask for.
func (r *ruleSetting) rule() detect.WatchRule {
	n, _ := strconv.ParseInt(strings.TrimSpace(r.least.Text()), 10, 64)
	return detect.WatchRule{Name: strings.TrimSpace(r.name.Text()), Filter: strings.TrimSpace(r.filter.Text()), Grade: r.grade, MinPackets: max(n, 0)}
}

func (r *ruleSetting) editors() []*widget.Editor {
	return []*widget.Editor{&r.name, &r.filter, &r.least}
}

// ruleEvents handles a rule's fields and buttons; it reports whether the rule changed and
// whether it is to be deleted.
func (s *Settings) ruleEvents(gtx layout.Context, r *ruleSetting) (changed, del bool) {
	if r.del.Clicked(gtx) {
		return true, true
	}
	if r.gradeBtn.Clicked(gtx) {
		if gtx.Focused(&r.gradeBtn) {
			s.gradeMenu = r // the menu takes the keyboard: it comes back once closed
		}
		var entries []menuEntry
		for _, g := range watchGrades {
			entries = append(entries, menuEntry{title: gradeTitle(g), mark: choiceMark(r.grade == g), enabled: true, run: func() {
				r.grade = g
				s.v.setFindingsConfig(s.config())
			}})
		}
		s.v.paneMenu(PaneSettings, image.Pt(r.gradeAt.Min.X, r.gradeAt.Max.Y), entries)
	}
	for _, ed := range r.editors() {
		for {
			ev, ok := ed.Update(gtx)
			if !ok {
				break
			}
			if _, ok := ev.(widget.ChangeEvent); ok {
				changed = true
				if ed == &r.filter {
					r.check()
				}
			}
		}
		leaveOnEscape(gtx, ed)
	}
	return changed, false
}

// leaveOnEscape takes the caret out of ed when Escape is pressed in it.
func leaveOnEscape(gtx layout.Context, ed *widget.Editor) {
	for {
		ev, ok := gtx.Event(key.Filter{Focus: ed, Name: key.NameEscape})
		if !ok {
			return
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			gtx.Execute(key.FocusCmd{})
		}
	}
}

func gradeTitle(g string) string {
	return strings.ToUpper(g[:1]) + g[1:]
}

// ruleH is a rule's row height: its fields on one line, or the name, the strength and the least
// packets on a line each; its filter; and its message.
func ruleH(gtx layout.Context, wide bool) int {
	if wide {
		return gtx.Dp(30 + 30 + 20)
	}
	return gtx.Dp(30*4 + 20)
}

// watchNotes say what a rule is and where it is kept (D191(2)): the only place rules are
// explained, so they wrap rather than shorten.
var watchNotes = []string{
	"A rule is a filter: each conversation it matches becomes a finding.",
	"Rules are saved in settings.json with their filters, addresses included.",
}

// watchNoteH is the notes' height wrapped to a pane w wide.
func (s *Settings) watchNoteH(gtx layout.Context, th *Theme, w int) int {
	n := 0
	for _, t := range watchNotes {
		n += len(s.lines(gtx, th, t, w-2*gtx.Dp(12)))
	}
	return gtx.Dp(8) + n*gtx.Dp(settingsLineH)
}

// watchNote draws the notes.
func (s *Settings) watchNote(gtx layout.Context, th *Theme) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	y := gtx.Dp(4)
	for _, t := range watchNotes {
		s.wrapped(gtx, th, t, pad, y, w-2*pad, th.TextMuted)
		y += len(s.lines(gtx, th, t, w-2*pad)) * gtx.Dp(settingsLineH)
	}
}

// addRow holds "Add rule", off at watchMost with why.
func (s *Settings) addRow(gtx layout.Context, th *Theme) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	full := len(s.rules) >= watchMost
	sz := s.button(gtx, th, &s.addRule, "Add rule", pad, gtx.Dp(8), !full)
	s.addAt = image.Rect(pad, gtx.Dp(8), pad+sz.X, gtx.Dp(8)+sz.Y).Add(s.origin)
	if full {
		x := pad + sz.X + gtx.Dp(10)
		s.text(gtx, th, fmt.Sprintf("At most %d rules: delete one to add another.", watchMost), x, gtx.Dp(12), w-pad-x, 12, th.TextMuted, false)
	}
}

// ruleRow draws a rule: its name, strength, least packets and Delete, then its filter, then
// what is wrong with it.
func (s *Settings) ruleRow(gtx layout.Context, th *Theme, r *ruleSetting, wide bool) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	gap := gtx.Dp(8)
	grade := "Strength: " + gradeTitle(r.grade)
	gw := toolButtonWidth(gtx, th, "Strength: Medium") // the widest: the columns line up
	dw := plainButtonWidth(gtx, th, "Delete")
	lw := textWidth(gtx, th, "At least") // the least packets' words, either side of its field
	pw := textWidth(gtx, th, "packets")
	fw := gtx.Dp(64)
	leastW := lw + gap + fw + gap + pw
	line := func(i int) int { return gtx.Dp(30) * i }

	// The name, and Delete at the right.
	nameR := w - pad - dw - gap
	if wide {
		nameR -= gw + gap + leastW + gap
	}
	r.nameAt = s.field(gtx, th, &r.name, "Name", image.Rect(pad, line(0)+gtx.Dp(3), nameR, line(0)+gtx.Dp(27)), nil)
	s.button(gtx, th, &r.del, "Delete", w-pad-dw, line(0)+gtx.Dp(3), true)
	r.delAt = image.Rect(w-pad-dw, line(0)+gtx.Dp(3), w-pad, line(0)+gtx.Dp(27)).Add(s.origin)

	// The strength and the least packets: after the name, or on a line each.
	x, y := nameR+gap, line(0)
	if !wide {
		x, y = pad, line(1)
	}
	if x+gw <= w-pad {
		toolButton(gtx, th, &r.gradeBtn, grade, x, y+gtx.Dp(3))
		r.gradeAt = image.Rect(x, y+gtx.Dp(3), x+toolButtonWidth(gtx, th, grade), y+gtx.Dp(27)).Add(s.origin)
		s.drawn[&r.gradeBtn] = r.gradeAt
		at := s.origin.Add(image.Pt(x+gtx.Dp(8), y+gtx.Dp(7)))
		logText(grade, grade, image.Rectangle{Min: at, Max: at.Add(image.Pt(toolButtonWidth(gtx, th, grade)-gtx.Dp(28), gtx.Dp(16)))}, image.Rectangle{Min: at.Sub(image.Pt(gtx.Dp(8), 0)), Max: at.Add(image.Pt(gw-gtx.Dp(8), gtx.Dp(16)))})
	}
	x += gw + gap
	if !wide {
		x, y = pad, line(2)
	}
	if x+leastW <= w-pad {
		s.text(gtx, th, "At least", x, y+gtx.Dp(7), lw, 12, th.Text, false)
		x += lw + gap
		r.leastAt = s.field(gtx, th, &r.least, "0", image.Rect(x, y+gtx.Dp(3), x+fw, y+gtx.Dp(27)), nil)
		x += fw + gap
		s.text(gtx, th, "packets", x, y+gtx.Dp(7), pw, 12, th.Text, false)
	}

	// The filter, its fault underlined; then what is wrong.
	y = line(1)
	if !wide {
		y = line(3)
	}
	r.filterAt = s.field(gtx, th, &r.filter, "Filter: host 10.0.0.1 and tcp port 443", image.Rect(pad, y+gtx.Dp(3), w-pad, y+gtx.Dp(27)), r.err)
	switch msg, warn := r.message(); {
	case warn: // what to fix: on as many lines as it needs
		s.wrapped(gtx, th, msg, pad, y+gtx.Dp(31), w-2*pad, th.WarmText)
	case msg != "": // a hint: shortened if it must be
		s.text(gtx, th, msg, pad, y+gtx.Dp(31), w-2*pad, 12, th.TextMuted, false)
	}
}

// message is what the rule says under its filter, and whether it is a warning.
func (r *ruleSetting) message() (string, bool) {
	switch {
	case r.err != nil:
		return "! " + r.err.Msg + ": this rule is left out until it is fixed", true
	case strings.TrimSpace(r.filter.Text()) == "":
		return "Type a filter: until then the rule finds nothing.", false
	}
	return "", false
}

// field draws ed in box with hint, its fault underlined in the warning colour when err is set,
// and returns box in the pane's coordinates.
func (s *Settings) field(gtx layout.Context, th *Theme, ed *widget.Editor, hint string, box image.Rectangle, err *engine.FilterError) image.Rectangle {
	if box.Dx() < gtx.Dp(24) {
		return image.Rectangle{}
	}
	fillRect(gtx.Ops, box, th.Surface)
	border, bw := th.Divider, max(gtx.Dp(1), 1)
	switch {
	case err != nil:
		border, bw = th.Playhead, gtx.Dp(2)
	case gtx.Focused(ed):
		border, bw = th.NodeStroke, gtx.Dp(2) // the focus ring
	}
	frame(gtx.Ops, box, bw, border)
	e := material.Editor(th.M, ed, hint)
	e.TextSize, e.Color, e.HintColor, e.SelectionColor = unit.Sp(13), th.Text, th.TextMuted, th.Selection
	st := op.Offset(box.Min.Add(image.Pt(gtx.Dp(6), gtx.Dp(4)))).Push(gtx.Ops)
	g := gtx
	g.Constraints = layout.Exact(image.Pt(max(box.Dx()-gtx.Dp(12), 0), max(box.Dy()-gtx.Dp(6), 0)))
	e.Layout(g)
	if err != nil {
		underlineFault(g, th, ed.Text(), err)
	}
	st.Pop()
	return box.Add(s.origin)
}

// saveFilterAsRule adds the filter in effect as a watch rule and shows it, its name to type.
func (v *View) saveFilterAsRule() {
	s := v.panes[PaneSettings].(*Settings)
	if !s.loaded {
		s.load(v.prefs.settings.Findings.Config)
	}
	s.newRule(detect.WatchRule{Filter: v.filter.String()})
	v.dock.Show(PaneSettings)
	v.focus = PaneSettings
}

// canSaveFilterAsRule reports whether the filter in effect can be a rule, with room for one.
func (v *View) canSaveFilterAsRule() bool {
	return v.filter != nil && detect.CheckWatch(v.filter.String()) == nil && len(v.prefs.settings.Findings.Watch) < watchMost
}

// newRule adds a rule named "Rule n", the least n no rule has, strength medium, scrolled to with
// its name selected.
func (s *Settings) newRule(w detect.WatchRule) {
	for n := 1; w.Name == ""; n++ {
		name := fmt.Sprintf("Rule %d", n)
		if !slices.ContainsFunc(s.rules, func(r *ruleSetting) bool { return strings.TrimSpace(r.name.Text()) == name }) {
			w.Name = name
		}
	}
	w.Grade = "medium"
	r := newRule(w)
	r.name.SetCaret(r.name.Len(), 0)
	s.rules = append(s.rules, r)
	s.reveal, s.focusName = r, true
	s.v.setFindingsConfig(s.config())
}

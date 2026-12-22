package ui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"slices"
	"strconv"
	"strings"

	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
)

// The detection settings pane (D148(5), D172): every detector on or off with its thresholds,
// grouped by family, kept in settings.json as "findings" (S2) and run 1 s after the last edit
// (S3). Overrides only: a value set back to its default leaves the file. It opens tabbed with
// Findings (D207), by command or from Findings' Kinds menu; no layout opens it by itself.

func init() {
	registerPane(PaneSettings, func(v *View) pane {
		s := &Settings{v: v, revealRow: -1}
		for _, d := range detect.Detectors() {
			k := &kindSetting{d: d}
			for _, t := range d.Thresholds {
				vs := &valueSetting{t: t}
				vs.ed.SingleLine, vs.ed.Filter = true, "0123456789."
				k.vals = append(k.vals, vs)
			}
			s.kinds = append(s.kinds, k)
		}
		return s
	})
}

// Settings is the detection settings pane.
type Settings struct {
	v           *View
	first       int             // the first row shown: the pane scrolls by whole rows
	origin      image.Point     // where the row being drawn starts, in the pane: for the text record
	bar         image.Rectangle // the scroll bar's track, as last drawn
	wheel       wheelSteps
	kinds       []*kindSetting // in Detectors' order
	rules       []*ruleSetting // the watch rules, in their order
	loaded      bool           // the fields hold the settings in effect
	resetAll    widget.Clickable
	makeDefault widget.Clickable // opens Windows' Default apps page (D219(3))
	addRule     widget.Clickable
	addAt       image.Rectangle // "Add rule" as last drawn, in the pane: for tests
	small       bool            // said it is too small, last frame
	// A rule just added: scrolled into view next frame, and its name given the caret.
	reveal    *ruleSetting
	focusName bool
	gradeMenu *ruleSetting // whose Strength menu the keyboard opened, while it is open
	// The keyboard (D43): the control Tab moved to, given focus once drawn, and its row, scrolled
	// into view; and where each button was drawn this frame, for the focus ring.
	focusTo   event.Tag
	revealRow int
	drawn     map[event.Tag]image.Rectangle
}

// focusItem is a control Tab reaches, and the row it is on.
type focusItem struct {
	tag event.Tag
	row int
}

// kindSetting is one detector's row: its box, and its thresholds shown when open.
type kindSetting struct {
	d    detect.Detector
	on   bool
	box  widget.Clickable
	fold widget.Clickable
	open bool
	vals []*valueSetting
	// As last drawn, in the pane; empty when not: for tests.
	boxAt, foldAt image.Rectangle
}

// valueSetting is one threshold's field.
type valueSetting struct {
	t     detect.Threshold
	ed    widget.Editor
	reset widget.Clickable
	// As last drawn, in the pane; empty when not: for tests.
	fieldAt, resetAt image.Rectangle
}

const (
	settingsIntroH    = unit.Dp(68)
	settingsButtonRow = unit.Dp(32) // a second button under "Reset all to defaults"
	settingsHeadH     = unit.Dp(34)
	settingsKindH     = unit.Dp(40)
	settingsValueH    = unit.Dp(30) // a threshold on one line; on two in a narrow pane
	settingsTwoH      = unit.Dp(54)
	settingsWideDp    = unit.Dp(460) // the least width for a threshold on one line
	settingsIndent    = unit.Dp(30)
	settingsLineH     = unit.Dp(18) // a line of a wrapped warning
	settingsFieldW    = unit.Dp(72)
)

// settingsFewestDp is the size below which the pane says it is too small (#39): as high as its
// tallest row, a narrow watch rule, as rows are drawn whole.
var settingsFewestDp = image.Pt(280, 150)

func (s *Settings) commands() []command { return nil }
func (s *Settings) reset()              {}
func (s *Settings) stop()               {}

// typing reports whether one of the pane's controls has the keyboard: a field's caret, or a
// button reached by Tab, which Space and Enter press instead of the window's shortcuts (D43).
func (s *Settings) typing(gtx layout.Context) bool {
	if gtx.Focused(&s.resetAll) || gtx.Focused(&s.makeDefault) || gtx.Focused(&s.addRule) {
		return true
	}
	for _, k := range s.kinds {
		if gtx.Focused(&k.box) || gtx.Focused(&k.fold) {
			return true
		}
		for _, vs := range k.vals {
			if gtx.Focused(&vs.ed) || gtx.Focused(&vs.reset) {
				return true
			}
		}
	}
	for _, r := range s.rules {
		if gtx.Focused(&r.gradeBtn) || gtx.Focused(&r.del) {
			return true
		}
		for _, ed := range r.editors() {
			if gtx.Focused(ed) {
				return true
			}
		}
	}
	return false
}

func (s *Settings) fieldAt(pt image.Point) bool {
	for _, k := range s.kinds {
		for _, vs := range k.vals {
			if pt.In(vs.fieldAt) {
				return true
			}
		}
	}
	for _, r := range s.rules {
		if pt.In(r.nameAt) || pt.In(r.filterAt) || pt.In(r.leastAt) {
			return true
		}
	}
	return false
}

// load sets the fields from the settings in effect.
func (s *Settings) load(cfg detect.Config) {
	for _, k := range s.kinds {
		k.on = k.d.On && !slices.Contains(cfg.Off, k.d.Name)
		for _, vs := range k.vals {
			v, ok := cfg.Thresholds[k.d.Name][vs.t.Key]
			if !ok {
				v = vs.t.Default
			}
			vs.ed.SetText(numberText(v, vs.t.Integer))
		}
	}
	s.rules = s.rules[:0]
	for _, w := range cfg.Watch {
		s.rules = append(s.rules, newRule(w))
	}
	s.loaded = true
}

// numberText writes v as a field shows it.
func numberText(v float64, integer bool) string {
	if integer {
		return strconv.FormatFloat(math.Round(v), 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// value is the number vs's text asks for, clamped to its range, and the note saying why it
// differs from the text: the default for a text that isn't a number.
func (vs *valueSetting) value() (float64, string) {
	t := vs.t
	txt := strings.TrimSpace(vs.ed.Text())
	v, err := strconv.ParseFloat(txt, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return t.Default, "Not a number: the default, " + numberText(t.Default, t.Integer) + ", is used"
	}
	c := min(max(v, t.Min), t.Max)
	if t.Integer {
		c = math.Round(c)
	}
	if c != v {
		return c, "Kept to " + numberText(t.Min, t.Integer) + "–" + numberText(t.Max, t.Integer) + ": " + numberText(c, t.Integer) + " is used"
	}
	return c, ""
}

// config is the settings the fields ask for: only what differs from the defaults, and the watch
// rules, broken ones included (T4).
func (s *Settings) config() detect.Config {
	var cfg detect.Config
	for _, r := range s.rules {
		cfg.Watch = append(cfg.Watch, r.rule())
	}
	for _, k := range s.kinds {
		if k.d.On && !k.on {
			cfg.Off = append(cfg.Off, k.d.Name)
		}
		for _, vs := range k.vals {
			v, _ := vs.value()
			if v == vs.t.Default {
				continue
			}
			if cfg.Thresholds == nil {
				cfg.Thresholds = map[string]map[string]float64{}
			}
			if cfg.Thresholds[k.d.Name] == nil {
				cfg.Thresholds[k.d.Name] = map[string]float64{}
			}
			cfg.Thresholds[k.d.Name][vs.t.Key] = v
		}
	}
	return cfg
}

// family is a kind's family: its name up to the first dot.
func family(name string) string {
	f, _, _ := strings.Cut(name, ".")
	return f
}

func (s *Settings) layout(gtx layout.Context, th *Theme) {
	if !s.loaded {
		s.load(s.v.prefs.settings.Findings.Config)
	}
	size := gtx.Constraints.Max
	if s.small = size.X < gtx.Dp(unit.Dp(settingsFewestDp.X)) || size.Y < gtx.Dp(unit.Dp(settingsFewestDp.Y)); s.small {
		hint(gtx, th, "Too small for the settings: make the pane larger.")
		return
	}
	changed := false
	// A button that goes once pressed hands the keyboard on, so Tab goes on from there.
	if s.makeDefault.Clicked(gtx) {
		s.v.makeDefault()
	}
	if s.resetAll.Clicked(gtx) {
		s.load(detect.Config{Watch: s.v.prefs.settings.Findings.Watch})
		changed = true
		if gtx.Focused(&s.resetAll) {
			s.focusTo = &s.kinds[0].box
		}
	}
	for _, k := range s.kinds {
		if k.box.Clicked(gtx) {
			k.on, changed = !k.on, true
		}
		if k.fold.Clicked(gtx) {
			k.open = !k.open
		}
		for _, vs := range k.vals {
			if vs.reset.Clicked(gtx) {
				vs.ed.SetText(numberText(vs.t.Default, vs.t.Integer))
				changed = true
				if gtx.Focused(&vs.reset) {
					s.focusTo = &vs.ed
				}
			}
			for {
				ev, ok := vs.ed.Update(gtx)
				if !ok {
					break
				}
				if _, ok := ev.(widget.ChangeEvent); ok {
					changed = true
				}
			}
			leaveOnEscape(gtx, &vs.ed)
		}
	}
	for i := 0; i < len(s.rules); i++ {
		c, del := s.ruleEvents(gtx, s.rules[i])
		changed = changed || c
		if del {
			if gtx.Focused(&s.rules[i].del) {
				s.focusTo, s.revealRow = &s.addRule, 1<<30 // scrolled to as the last row
			}
			s.rules = slices.Delete(s.rules, i, i+1)
			i--
		}
	}
	if s.addRule.Clicked(gtx) && len(s.rules) < watchMost {
		s.newRule(detect.WatchRule{})
	}
	if changed {
		s.v.setFindingsConfig(s.config())
	}

	// Rows of fixed heights, so each one's place in the pane is known (the text record's).
	type row struct {
		h    int
		draw func(gtx layout.Context)
		tags []event.Tag // the controls on it, in Tab order
	}
	cfg := s.v.prefs.settings.Findings.Config
	var introTags []event.Tag
	if len(cfg.Off) > 0 || len(cfg.Thresholds) > 0 {
		introTags = []event.Tag{&s.resetAll}
	}
	introTags = append(introTags, &s.makeDefault)
	bw := gtx.Dp(tableBarW)
	introH := gtx.Dp(settingsIntroH) + gtx.Dp(settingsButtonRow) + (len(s.lines(gtx, th, settingsIntro, size.X-bw-2*gtx.Dp(12)))-1)*gtx.Dp(settingsLineH)
	rows := []row{{introH, func(gtx layout.Context) { s.intro(gtx, th) }, introTags}}
	two := size.X-bw < gtx.Dp(settingsWideDp)
	valueH := gtx.Dp(settingsValueH)
	if two {
		valueH = gtx.Dp(settingsTwoH)
	}
	noteW := size.X - bw - 2*gtx.Dp(12) - gtx.Dp(settingsIndent) // a threshold's note, under its field
	for _, k := range s.kinds {                                  // as drawn this frame
		k.boxAt, k.foldAt = image.Rectangle{}, image.Rectangle{}
		for _, vs := range k.vals {
			vs.fieldAt, vs.resetAt = image.Rectangle{}, image.Rectangle{}
		}
	}
	for _, r := range s.rules {
		r.nameAt, r.filterAt, r.gradeAt, r.leastAt, r.delAt = image.Rectangle{}, image.Rectangle{}, image.Rectangle{}, image.Rectangle{}, image.Rectangle{}
	}
	s.addAt = image.Rectangle{}
	wide := size.X-bw >= gtx.Dp(settingsRuleWideDp)
	revealAt := -1
	// The rules: under the watch kind, whose family is titled "Watch rules".
	addRules := func() {
		rows = append(rows, row{s.watchNoteH(gtx, th, size.X-bw), func(gtx layout.Context) { s.watchNote(gtx, th) }, nil})
		for _, r := range s.rules {
			if r == s.reveal {
				revealAt = len(rows)
			}
			h := ruleH(gtx, wide)
			if msg, warn := r.message(); warn {
				h += (len(s.lines(gtx, th, msg, size.X-bw-2*gtx.Dp(12))) - 1) * gtx.Dp(settingsLineH)
			}
			rows = append(rows, row{h, func(gtx layout.Context) { s.ruleRow(gtx, th, r, wide) },
				[]event.Tag{&r.name, &r.gradeBtn, &r.least, &r.filter, &r.del}})
		}
		var addTags []event.Tag
		if len(s.rules) < watchMost {
			addTags = []event.Tag{&s.addRule}
		}
		rows = append(rows, row{gtx.Dp(settingsAddH), func(gtx layout.Context) { s.addRow(gtx, th) }, addTags})
	}
	fam := ""
	for _, k := range s.kinds {
		if f := family(k.d.Name); f != fam {
			fam = f
			rows = append(rows, row{gtx.Dp(settingsHeadH), func(gtx layout.Context) { s.heading(gtx, th, detect.FamilyTitle(f)) }, nil})
		}
		kt := []event.Tag{&k.box}
		if len(k.vals) > 0 {
			kt = append(kt, &k.fold)
		}
		rows = append(rows, row{gtx.Dp(settingsKindH), func(gtx layout.Context) { s.kindRow(gtx, th, k) }, kt})
		if k.open {
			for _, vs := range k.vals {
				vt := []event.Tag{&vs.ed}
				if v, note := vs.value(); v != vs.t.Default || note != "" {
					vt = append(vt, &vs.reset)
				}
				h := valueH
				if _, note := vs.value(); note != "" {
					h += len(s.lines(gtx, th, "! "+note, noteW)) * gtx.Dp(settingsLineH)
				}
				rows = append(rows, row{h, func(gtx layout.Context) { s.valueRow(gtx, th, vs, two) }, vt})
			}
		}
		if k.d.Name == watchKind {
			addRules()
		}
	}
	// Rows are drawn whole: one taller than the pane (a long warning, wrapped) can't be shown.
	for _, r := range rows {
		if r.h > size.Y {
			s.small = true
			hint(gtx, th, "Too small for the settings: make the pane larger.")
			return
		}
	}
	// The last first row: the one from which the rest all fit.
	last, rest := len(rows), 0
	for last > 0 && rest+rows[last-1].h <= size.Y {
		last--
		rest += rows[last].h
	}
	s.scrollEvents(gtx, size, len(rows), last)

	// Tab and Shift+Tab go through every control in row order, drawn or not, around the end;
	// the pane scrolls to the one reached (D43). With none of its controls focused, the pane
	// takes Tab while it is the focused pane and the filter field hasn't the caret.
	var items []focusItem
	for i, r := range rows {
		for _, t := range r.tags {
			items = append(items, focusItem{t, i})
		}
	}
	if s.gradeMenu != nil && !s.v.menu.open {
		for _, it := range items {
			if it.tag == event.Tag(&s.gradeMenu.gradeBtn) {
				s.focusTo, s.revealRow = it.tag, it.row
			}
		}
		s.gradeMenu = nil
	}
	cur := -1
	for i, it := range items {
		if gtx.Focused(it.tag) {
			cur = i
		}
	}
	step := func(from int, e key.Event) {
		if e.State != key.Press || len(items) == 0 {
			return
		}
		to := from + 1
		if e.Modifiers.Contain(key.ModShift) {
			to = from - 1
			if from < 0 {
				to = len(items) - 1
			}
		}
		to = (to + len(items)) % len(items)
		s.focusTo, s.revealRow = items[to].tag, items[to].row
	}
	for i, it := range items {
		for {
			ev, ok := gtx.Event(key.Filter{Focus: it.tag, Name: key.NameTab, Optional: key.ModShift})
			if !ok {
				break
			}
			if e, ok := ev.(key.Event); ok {
				step(i, e)
			}
		}
	}
	if cur < 0 && s.v.hasFocus(PaneSettings) && !s.v.filterBar.typing(gtx) {
		for {
			ev, ok := gtx.Event(key.Filter{Name: key.NameTab, Optional: key.ModShift})
			if !ok {
				break
			}
			if e, ok := ev.(key.Event); ok {
				step(-1, e)
			}
		}
	}
	if s.revealRow == 1<<30 {
		s.revealRow = len(rows) - 1
	}
	if r := s.revealRow; r >= 0 && r < len(rows) { // the row reached, in view
		if r < s.first {
			s.first = r
		}
		for s.first < r {
			h := 0
			for _, x := range rows[s.first : r+1] {
				h += x.h
			}
			if h <= size.Y {
				break
			}
			s.first++
		}
	}
	s.revealRow = -1
	if revealAt >= 0 { // a rule just added: in view, and the rows after it as far as they fit
		s.first = min(revealAt, last)
		s.reveal = nil
	}
	s.first = max(min(s.first, last), 0)

	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, s) // the rows are drawn inside it: their controls would keep the wheel from it (#76)
	view := clip.Rect(image.Rect(0, 0, size.X-bw, size.Y)).Push(gtx.Ops)
	s.drawn = map[event.Tag]image.Rectangle{}
	y, shown := 0, 0
	g := gtx
	for _, r := range rows[s.first:] {
		if y+r.h > size.Y {
			break // only whole rows: a cut one would hide half a field
		}
		s.origin = image.Pt(0, y)
		g.Constraints = layout.Exact(image.Pt(size.X-bw, r.h))
		st := op.Offset(s.origin).Push(gtx.Ops)
		r.draw(g)
		st.Pop()
		y += r.h
		shown++
	}
	// The focus ring: round the button that has the keyboard (D43); a field shows it by its
	// border.
	for t, r := range s.drawn {
		if gtx.Focused(t) {
			frame(gtx.Ops, r, gtx.Dp(2), th.NodeStroke)
		}
	}
	view.Pop()
	area.Pop()
	if s.focusTo != nil { // drawn now: it can take the focus
		gtx.Execute(key.FocusCmd{Tag: s.focusTo})
		s.focusTo = nil
	}
	if s.focusName && len(s.rules) > 0 { // after the drawing: the field is known to the router
		gtx.Execute(key.FocusCmd{Tag: &s.rules[len(s.rules)-1].name})
		s.focusName = false
	}

	// The scroll bar, when the rows don't all fit.
	s.bar = image.Rectangle{}
	if last > 0 {
		s.bar = image.Rect(size.X-bw, 0, size.X, size.Y)
		thumbH := max(size.Y*shown/len(rows), gtx.Dp(24))
		ty := (size.Y - thumbH) * s.first / last
		fillRect(gtx.Ops, s.bar, th.Surface)
		fillRect(gtx.Ops, image.Rect(size.X-bw+gtx.Dp(2), ty, size.X-gtx.Dp(2), ty+thumbH), th.Bars)
	}
}

// scrollEvents takes the wheel, a row a notch, and a press on the bar's track pages.
func (s *Settings) scrollEvents(gtx layout.Context, size image.Point, n, last int) {
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: s, Kinds: pointer.Scroll | pointer.Press,
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32}})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch e.Kind {
		case pointer.Scroll:
			s.first += s.wheel.add(e.Scroll.Y, 1)
		case pointer.Press:
			if p := image.Pt(int(e.Position.X), int(e.Position.Y)); p.In(s.bar) && last > 0 {
				page := max(n-last, 1)
				if p.Y < size.Y*s.first/last {
					s.first -= page
				} else {
					s.first += page
				}
			}
		}
		s.first = max(min(s.first, last), 0)
	}
}

// settingsIntro says how the settings apply: an instruction, so wrapped whole, never shortened (#48).
const settingsIntro = "Detection runs again a second after your last change. Saved in settings.json."

// intro says how the settings apply, and holds "Reset all to defaults" and, under it, the
// command that opens Windows' Default apps page (D219(3)).
func (s *Settings) intro(gtx layout.Context, th *Theme) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	n := len(s.lines(gtx, th, settingsIntro, w-2*pad))
	s.wrapped(gtx, th, settingsIntro, pad, pad, w-2*pad, th.TextMuted)
	cfg := s.v.prefs.settings.Findings.Config
	y := pad + gtx.Dp(28) + (n-1)*gtx.Dp(settingsLineH)
	s.button(gtx, th, &s.resetAll, "Reset all to defaults", pad, y, len(cfg.Off) > 0 || len(cfg.Thresholds) > 0)
	s.button(gtx, th, &s.makeDefault, makeDefaultTitle, pad, y+gtx.Dp(settingsButtonRow), true)
}

// heading is a family's title, under a divider.
func (s *Settings) heading(gtx layout.Context, th *Theme, title string) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	fillRect(gtx.Ops, image.Rect(pad, gtx.Dp(8), w-pad, gtx.Dp(9)), th.Divider)
	s.text(gtx, th, title, pad, gtx.Dp(14), w-2*pad, 13, th.Text, true)
}

// kindRow is a detector's box, title and help, with its thresholds' fold on the right.
func (s *Settings) kindRow(gtx layout.Context, th *Theme, k *kindSetting) {
	w, h, pad := gtx.Constraints.Max.X, gtx.Dp(settingsKindH), gtx.Dp(12)
	right := w - pad
	if len(k.vals) > 0 {
		// The fold, saying how many of its values are changed: in words if there's room.
		word := "Thresholds"
		if n := changedValues(k); n > 0 {
			word = fmt.Sprintf("Thresholds (%d changed)", n)
			if toolButtonWidth(gtx, th, word) > w/2 {
				word = fmt.Sprintf("Thresholds (%d)", n)
			}
		}
		fw := toolButtonWidth(gtx, th, word)
		if fw <= w*2/3 {
			right -= fw
			toolButton(gtx, th, &k.fold, word, right, (h-gtx.Dp(24))/2)
			k.foldAt = image.Rect(right, (h-gtx.Dp(24))/2, right+fw, (h+gtx.Dp(24))/2).Add(s.origin)
			s.drawn[&k.fold] = k.foldAt
			at := s.origin.Add(image.Pt(right+gtx.Dp(8), (h-gtx.Dp(24))/2+gtx.Dp(4)))
			logText(word, word, image.Rectangle{Min: at, Max: at.Add(image.Pt(fw-gtx.Dp(28), gtx.Dp(16)))}, image.Rectangle{Min: at.Sub(image.Pt(gtx.Dp(8), 0)), Max: at.Add(image.Pt(fw-gtx.Dp(8), gtx.Dp(16)))})
			right -= gtx.Dp(8)
		}
	}
	// The box and the words are one click target.
	g := gtx
	g.Constraints = layout.Exact(image.Pt(max(right, 0), h))
	s.drawn[&k.box] = image.Rect(pad/2, gtx.Dp(1), right, h-gtx.Dp(1)).Add(s.origin)
	k.box.Layout(g, func(gtx layout.Context) layout.Dimensions {
		if k.box.Hovered() {
			fillRect(gtx.Ops, image.Rectangle{Max: gtx.Constraints.Max}, withAlpha(th.Divider, 0x80))
		}
		mk := gtx.Dp(menuMarkDp)
		drawMark(gtx, image.Rect(pad, gtx.Dp(7), pad+mk, gtx.Dp(7)+mk), boxMark(k.on), th.Text, th.TextMuted)
		k.boxAt = image.Rect(pad, gtx.Dp(7), pad+mk, gtx.Dp(7)+mk).Add(s.origin)
		tx := pad + mk + gtx.Dp(10)
		tw := gtx.Constraints.Max.X - tx
		s.text(gtx, th, k.d.Title, tx, gtx.Dp(3), tw, 13, th.Text, false)
		s.text(gtx, th, k.d.Help, tx, gtx.Dp(21), tw, 11, th.TextMuted, false)
		return layout.Dimensions{Size: gtx.Constraints.Max}
	})
}

// changedValues counts k's thresholds not at their defaults.
func changedValues(k *kindSetting) int {
	n := 0
	for _, vs := range k.vals {
		if v, _ := vs.value(); v != vs.t.Default {
			n++
		}
	}
	return n
}

// valueRow is a threshold's label, field and unit, its default, a reset when changed, and the
// note when the text isn't what is used.
func (s *Settings) valueRow(gtx layout.Context, th *Theme, vs *valueSetting, two bool) {
	w, pad := gtx.Constraints.Max.X, gtx.Dp(12)
	x := pad + gtx.Dp(settingsIndent)
	fw := gtx.Dp(settingsFieldW)
	y := 0 // the field's line
	if two {
		s.text(gtx, th, vs.t.Label, x, gtx.Dp(4), w-pad-x, 12, th.Text, false)
		y = gtx.Dp(24)
	} else {
		lw := gtx.Dp(200)
		s.text(gtx, th, vs.t.Label, x, gtx.Dp(7), lw-gtx.Dp(8), 12, th.Text, false)
		x += lw
	}
	field := image.Rect(x, y+gtx.Dp(3), x+fw, y+gtx.Dp(27))
	if field.Max.X > w-pad {
		return
	}
	vs.fieldAt = field.Add(s.origin)
	v, note := vs.value()
	fillRect(gtx.Ops, field, th.Surface)
	border, bw := th.Divider, max(gtx.Dp(1), 1)
	switch {
	case note != "":
		border, bw = th.Playhead, gtx.Dp(2)
	case gtx.Focused(&vs.ed):
		border, bw = th.NodeStroke, gtx.Dp(2) // the focus ring
	}
	frame(gtx.Ops, field, bw, border)
	e := material.Editor(th.M, &vs.ed, "")
	e.TextSize, e.Color, e.SelectionColor = unit.Sp(12), th.Text, th.Selection
	st := op.Offset(field.Min.Add(image.Pt(gtx.Dp(6), gtx.Dp(5)))).Push(gtx.Ops)
	g := gtx
	g.Constraints = layout.Exact(image.Pt(max(field.Dx()-gtx.Dp(12), 0), max(field.Dy()-gtx.Dp(8), 0)))
	e.Layout(g)
	st.Pop()
	x = field.Max.X + gtx.Dp(6)
	rest := w - pad - x
	after := vs.t.Unit
	if v != vs.t.Default {
		after = strings.TrimSpace(after + " · default " + numberText(vs.t.Default, vs.t.Integer))
	}
	if note != "" { // a warning: under the field, on as many lines as it needs
		nx := pad + gtx.Dp(settingsIndent)
		s.wrapped(gtx, th, "! "+note, nx, y+gtx.Dp(30), w-pad-nx, th.WarmText)
	}
	c := th.TextMuted
	if v != vs.t.Default || note != "" {
		bw := plainButtonWidth(gtx, th, "Reset")
		if bw <= rest/2 {
			s.button(gtx, th, &vs.reset, "Reset", w-pad-bw, y+gtx.Dp(3), true)
			vs.resetAt = image.Rect(w-pad-bw, y+gtx.Dp(3), w-pad, y+gtx.Dp(27)).Add(s.origin)
			rest -= bw + gtx.Dp(8)
		}
	}
	s.text(gtx, th, after, x, y+gtx.Dp(7), rest, 12, c, false)
}

// text draws str at (x, y) at sp, shortened to w with "…" (or not at all), records it, and
// returns its size.
func (s *Settings) text(gtx layout.Context, th *Theme, str string, x, y, w int, sp unit.Sp, c color.NRGBA, bold bool) image.Point {
	measure := func(t string) image.Point { return s.measure(gtx, th, t, sp, bold) }
	t := shorten(str, w, func(t string) int { return measure(t).X })
	if t == "" {
		return image.Point{}
	}
	sz := measure(t)
	label(gtx, th, t, x, y, sp, c, bold)
	at := s.origin.Add(image.Pt(x, y))
	logText(t, str, image.Rectangle{Min: at, Max: at.Add(sz)}, image.Rectangle{Min: at, Max: at.Add(image.Pt(w, sz.Y))})
	return sz
}

// measure is how big t is drawn at sp.
func (s *Settings) measure(gtx layout.Context, th *Theme, t string, sp unit.Sp, bold bool) image.Point {
	l := material.Label(th.M, sp, t)
	l.MaxLines = 1
	if bold {
		l.Font.Weight = font.Bold
	}
	g := gtx
	g.Constraints = layout.Constraints{Max: image.Pt(1<<20, 1<<20)}
	m := op.Record(gtx.Ops)
	d := l.Layout(g)
	m.Stop()
	return d.Size
}

// lines is str wrapped to w at 12 sp.
func (s *Settings) lines(gtx layout.Context, th *Theme, str string, w int) []string {
	return wrap(str, w, func(t string) int { return s.measure(gtx, th, t, 12, false).X })
}

// wrapped draws str at (x, y) in c, wrapped to w on as many lines as it needs, each recorded.
func (s *Settings) wrapped(gtx layout.Context, th *Theme, str string, x, y, w int, c color.NRGBA) {
	for i, l := range s.lines(gtx, th, str, w) {
		s.text(gtx, th, l, x, y+i*gtx.Dp(settingsLineH), w, 12, c, false)
	}
}

// button is plainButton in a row, its words recorded, its place kept for the focus ring.
func (s *Settings) button(gtx layout.Context, th *Theme, c *widget.Clickable, str string, x, y int, enabled bool) image.Point {
	sz := plainButton(gtx, th, c, str, x, y, enabled)
	at := s.origin.Add(image.Pt(x, y))
	if enabled {
		s.drawn[c] = image.Rectangle{Min: at, Max: at.Add(sz)}
	}
	logText(str, str, image.Rect(at.X+gtx.Dp(8), at.Y+gtx.Dp(4), at.X+sz.X-gtx.Dp(8), at.Y+sz.Y-gtx.Dp(4)), image.Rectangle{Min: at, Max: at.Add(sz)})
	return sz
}

// plainButtonWidth is plainButton's width for s.
func plainButtonWidth(gtx layout.Context, th *Theme, s string) int {
	return textWidth(gtx, th, s) + gtx.Dp(16)
}

// plainButton draws a button reading s at (x, y), muted and inert when not enabled, and returns
// its size.
func plainButton(gtx layout.Context, th *Theme, c *widget.Clickable, s string, x, y int, enabled bool) image.Point {
	sz := image.Pt(plainButtonWidth(gtx, th, s), gtx.Dp(24))
	st := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	defer st.Pop()
	draw := func(gtx layout.Context) layout.Dimensions {
		bg, fg := th.Divider, th.Text
		if !enabled {
			bg, fg = th.Surface, th.TextMuted
		} else if c.Hovered() {
			bg = th.Bars
		}
		fillRect(gtx.Ops, image.Rectangle{Max: sz}, bg)
		label(gtx, th, s, gtx.Dp(8), gtx.Dp(4), 12, fg, false)
		return layout.Dimensions{Size: sz}
	}
	if !enabled {
		draw(gtx)
		return sz
	}
	c.Layout(gtx, draw)
	return sz
}

package ui

import (
	"encoding/json"
	"image"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/widget"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// openSettings shows the settings pane in front, with the first two kinds' thresholds open.
func openSettings(t *testing.T, pal Palette, size image.Point) (*harness, *Settings) {
	t.Helper()
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock = newDock()
	h.v.dock.Show(PaneSettings)
	p := h.v.panes[PaneSettings].(*Settings)
	h.frame() // the fields loaded
	p.kinds[0].open, p.kinds[1].open = true, true
	p.kinds[0].vals[0].ed.SetText("40") // changed: its default and Reset show
	p.kinds[2].on = false
	p.v.setFindingsConfig(p.config())
	h.frame()
	h.frame()
	return h, p
}

func TestRenderSettings(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, _ := openSettings(t, pal, image.Pt(1280, 800))
			checkGraphRender(t, "settings", pal, h.screenshot())
		})
	}
}

// The settings at every pane size (#39, D172): every text checked, thresholds open, and too
// small, it says so.
func TestSettingsSmallSizes(t *testing.T) {
	paneSweep(t, PaneSettings, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneSettings].(*Settings)
		p.kinds[0].open, p.kinds[3].open = true, true
		p.kinds[0].vals[0].ed.SetText("2") // under its least: the note shows
		p.config()
		if p.small {
			return sweepTooSmall
		}
		return sweepDrew
	})
}

// settingsRect is where the settings pane is drawn, in window coordinates.
func settingsRect(t *testing.T, h *harness) image.Rectangle {
	t.Helper()
	for _, r := range h.v.dockUI.panes {
		if r.kind == PaneSettings {
			return r.r.Add(image.Pt(0, h.v.barH))
		}
	}
	t.Fatal("no settings pane")
	return image.Rectangle{}
}

// clickSettings clicks at a point local to the settings pane.
func (h *harness) clickSettings(pt image.Point) {
	h.t.Helper()
	at := settingsRect(h.t, h).Min.Add(pt)
	h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
}

// The settings from Findings' Kinds menu to the settings file (D172, S2): a kind's box turns it
// off and on, a threshold typed is kept while it differs from the default, a number out of
// range is kept to it and says so, the window's shortcuts pause while a field has the caret,
// and Reset takes the value back out of the file.
func TestSettingsEdit(t *testing.T) {
	h, f := detected(t, "../../testdata/net-small.pcapng")
	h.clickPane(f.controlAt[1].Add(image.Pt(12, 12)))
	h.chooseEntry("Detection settings…")
	if s := h.v.dock.Root.stackOf(PaneSettings); s == nil || s != h.v.dock.Root.stackOf(PaneFindings) || s.Tabs[s.Active] != PaneSettings || h.v.focus != PaneSettings { // tabbed with Findings (D207)
		t.Fatalf("Detection settings… didn't bring the pane: %s, focus %s", str(h.v.dock.Root), h.v.focus)
	}
	h.frame()
	p := h.v.panes[PaneSettings].(*Settings)
	k := p.kinds[0]
	saved := func() detect.Config { return h.v.prefs.settings.Findings.Config }
	mid := func(r image.Rectangle) image.Point {
		if r.Empty() {
			t.Fatal("not drawn")
		}
		return r.Min.Add(r.Max).Div(2)
	}

	h.clickSettings(mid(k.boxAt))
	if k.on || !slices.Equal(saved().Off, []string{k.d.Name}) || !h.v.findingsDirty {
		t.Fatalf("the box: on %v, off %v, dirty %v", k.on, saved().Off, h.v.findingsDirty)
	}
	h.clickSettings(mid(k.boxAt))
	if !k.on || len(saved().Off) != 0 {
		t.Fatalf("the box again: on %v, off %v", k.on, saved().Off)
	}
	if b, _ := json.Marshal(h.v.prefs.settings); strings.Contains(string(b), `"findings"`) {
		t.Fatalf("defaults written to the file: %s", b)
	}

	// Open the thresholds, and type into the first.
	h.clickSettings(mid(k.foldAt))
	if !k.open {
		t.Fatal("Thresholds didn't open")
	}
	vs := k.vals[0]
	h.clickSettings(mid(vs.fieldAt))
	if !h.focusCtx().Focused(&vs.ed) {
		t.Fatal("the field didn't take the caret")
	}
	playing := h.v.playing
	h.press(key.NameSpace, 0)
	if h.v.playing != playing {
		t.Fatal("Space played while the field had the caret")
	}
	set := func(s string) {
		h.r.Queue(key.EditEvent{Range: key.Range{Start: 0, End: vs.ed.Len()}, Text: s})
		h.frame()
		h.frame()
	}
	set("35")
	if got := saved().Thresholds[k.d.Name][vs.t.Key]; got != 35 {
		t.Fatalf("typed 35, kept %v (%v)", got, saved().Thresholds)
	}
	set("2")
	if got, note := saved().Thresholds[k.d.Name][vs.t.Key], noteOf(vs); got != vs.t.Min || note == "" {
		t.Fatalf("typed 2 under %v: kept %v, note %q", vs.t.Min, got, note)
	}
	set(numberText(vs.t.Default, vs.t.Integer))
	if len(saved().Thresholds) != 0 || noteOf(vs) != "" {
		t.Fatalf("the default typed is still an override: %v, note %q", saved().Thresholds, noteOf(vs))
	}
	set("40")
	h.clickSettings(mid(vs.resetAt))
	if len(saved().Thresholds) != 0 || vs.ed.Text() != numberText(vs.t.Default, vs.t.Integer) {
		t.Fatalf("Reset left %v, the field %q", saved().Thresholds, vs.ed.Text())
	}
}

// The watch rules at every pane size, scrolled to them: a whole rule, a broken one with its
// message, and "Add rule" (#39, D172).
func TestSettingsRulesSmallSizes(t *testing.T) {
	paneSweep(t, PaneSettings, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneSettings].(*Settings)
		if len(p.rules) == 0 {
			p.rules = []*ruleSetting{
				newRule(detect.WatchRule{Name: "Admin hosts", Filter: "host 10.0.0.1 and tcp port 22", Grade: "high", MinPackets: 10}),
				newRule(detect.WatchRule{Name: "Broken", Filter: "host 10.0.0.1 and", Grade: "low"}),
			}
		}
		p.reveal = p.rules[1] // the broken rule at the top, its message and what fits after it
		if p.small {
			return sweepTooSmall
		}
		return sweepDrew
	})
}

// Watch rules from the filter bar to detection (D172, D191(2), T4): "Save filter as watch rule"
// adds the filter in effect as a rule and shows it with its name to type; the name, strength and
// least packets are kept; a filter detection refuses is kept, underlined and said to be left out;
// mended, the rerun finds it; "Add rule" stops at 32 and the command with it; Delete removes one.
func TestWatchRulesEdit(t *testing.T) {
	cc, err := cases.Generate("watch", 1)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := detected(t, caseFile(t, "watch"))
	v := h.v
	saved := func() []detect.WatchRule { return v.prefs.settings.Findings.Watch }
	mid := func(r image.Rectangle) image.Point {
		t.Helper()
		if r.Empty() {
			t.Fatal("not drawn")
		}
		return r.Min.Add(r.Max).Div(2)
	}
	// The rows are tall in the pane's narrow default place: scroll to a button before it.
	add := func() {
		t.Helper()
		p := v.panes[PaneSettings].(*Settings)
		p.first = 1 << 20
		h.frame()
		h.clickSettings(mid(p.addAt))
	}
	del := func(r *ruleSetting) {
		t.Helper()
		p := v.panes[PaneSettings].(*Settings)
		p.reveal = r
		h.frame()
		h.clickSettings(mid(r.delAt))
	}
	expr := cc.Rules[0].Filter
	v.filterBar.setText(expr)
	v.applyFilter()
	h.waitFilter()

	h.run("Save filter as watch rule")
	h.frame()
	p := v.panes[PaneSettings].(*Settings)
	if v.focus != PaneSettings || len(p.rules) != 1 {
		t.Fatalf("focus %s, %d rules", v.focus, len(p.rules))
	}
	r := p.rules[0]
	if w := saved(); len(w) != 1 || w[0].Filter != expr || w[0].Name != "Rule 1" || w[0].Grade != "medium" {
		t.Fatalf("saved %+v", w)
	}
	if !h.focusCtx().Focused(&r.name) {
		t.Fatal("the new rule's name hasn't the caret")
	}
	playing := v.playing
	h.press(key.NameSpace, 0)
	if v.playing != playing {
		t.Fatal("Space played while the name had the caret")
	}
	replace := func(ed *widget.Editor, s string) {
		h.r.Queue(key.EditEvent{Range: key.Range{Start: 0, End: ed.Len()}, Text: s})
		h.frame()
		h.frame()
	}
	replace(&r.name, "Admin watch")
	h.clickSettings(mid(r.gradeAt))
	h.chooseEntry("    High")
	h.clickSettings(mid(r.leastAt))
	replace(&r.least, "2")
	if w := saved()[0]; w.Name != "Admin watch" || w.Grade != "high" || w.MinPackets != 2 {
		t.Fatalf("saved %+v", w)
	}

	h.clickSettings(mid(r.filterAt))
	for _, bad := range []string{expr + " and", "finding"} {
		replace(&r.filter, bad)
		if r.err == nil || saved()[0].Filter != bad {
			t.Fatalf("%q: fault %v, saved %q", bad, r.err, saved()[0].Filter)
		}
	}
	replace(&r.filter, expr)
	if r.err != nil {
		t.Fatalf("mended, still %v", r.err)
	}
	v.settleFindings(time.Now().Add(settleTime))
	deadline := time.Now().Add(10 * time.Second)
	for {
		list, _, _ := v.capture.Findings()
		if slices.ContainsFunc(list, func(f engine.Finding) bool { return f.Kind == kindOf(t, "watch") && f.Rule == 0 }) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no finding from the rule after the rerun")
		}
		h.frame()
		time.Sleep(10 * time.Millisecond)
	}

	add()
	if fresh := p.rules[len(p.rules)-1]; fresh.err != nil || strings.TrimSpace(fresh.name.Text()) != "Rule 1" {
		t.Fatalf("a new rule: name %q, fault %v (an empty filter is no fault)", fresh.name.Text(), fresh.err)
	}
	add()           // Rule 2
	del(p.rules[1]) // Rule 1 deleted
	add()           // takes the least free number again
	var names []string
	for _, r := range p.rules {
		names = append(names, r.name.Text())
	}
	if !slices.Equal(names, []string{"Admin watch", "Rule 2", "Rule 1"}) {
		t.Fatalf("names %v, want each new rule the least free number", names)
	}
	for len(p.rules) < watchMost {
		n := len(p.rules)
		add()
		if len(p.rules) != n+1 {
			t.Fatalf("Add rule at %d rules made %d", n, len(p.rules))
		}
	}
	add()
	if len(p.rules) != watchMost || len(saved()) != watchMost || v.canSaveFilterAsRule() {
		t.Fatalf("at %d: %d rules, %d saved, command on %v", watchMost, len(p.rules), len(saved()), v.canSaveFilterAsRule())
	}
	last := p.rules[watchMost-1]
	del(last)
	if len(p.rules) != watchMost-1 || slices.Contains(p.rules, last) || len(saved()) != watchMost-1 {
		t.Fatalf("Delete left %d rules, %d saved", len(p.rules), len(saved()))
	}
}

func TestRenderSettingsRules(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, p := openSettings(t, pal, image.Pt(1280, 800))
			// Dragged into the Graph's stack: the rules' wide layout, a line each.
			h.v.dock.Move(PaneSettings, h.v.dock.Root.stackOf(PaneGraph), ZoneCentre)
			p.rules = []*ruleSetting{
				newRule(detect.WatchRule{Name: "Admin hosts", Filter: "host 10.0.0.1 and tcp port 22", Grade: "high", MinPackets: 10}),
				newRule(detect.WatchRule{Name: "Broken", Filter: "host 10.0.0.1 and", Grade: "low"}),
			}
			p.first = 1 << 20
			h.frame()
			h.frame()
			checkRender(t, "settings_rules", pal, h.screenshot())
		})
	}
}

// A press on a pane's own field gives it the caret; a press anywhere else in a pane takes the
// caret out of every field, so the window's keys work again (D172(6)).
func TestPaneFieldsCaret(t *testing.T) {
	h, f := detected(t, "../../testdata/net-small.pcapng")
	v := h.v
	paneAt := func(k PaneKind, pt image.Point) {
		t.Helper()
		for _, r := range v.dockUI.panes {
			if r.kind == k {
				at := r.r.Min.Add(image.Pt(0, v.barH)).Add(pt)
				h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
				return
			}
		}
		t.Fatalf("no %s pane", k)
	}
	typing := func() bool { return v.typing(h.focusCtx()) }
	spacePlays := func(where string) {
		t.Helper()
		was := v.playing
		h.press(key.NameSpace, 0)
		if v.playing == was {
			t.Fatalf("%s: Space didn't play", where)
		}
		h.press(key.NameSpace, 0)
	}
	mid := func(r image.Rectangle) image.Point { return r.Min.Add(r.Max).Div(2) }

	paneAt(PaneFindings, mid(f.searchAt))
	if !h.focusCtx().Focused(&f.search) {
		t.Fatal("a press on the search field didn't give it the caret")
	}
	paneAt(PaneFindings, image.Pt(f.searchAt.Min.X+10, f.toolH+10)) // the first finding
	if typing() {
		t.Fatal("a press on a finding left the caret in the search field")
	}
	spacePlays("after a finding")

	v.dock.Show(PaneSettings)
	h.frame()
	p := v.panes[PaneSettings].(*Settings)
	p.kinds[0].open = true
	h.frame()
	paneAt(PaneSettings, mid(p.kinds[0].vals[0].fieldAt))
	if !h.focusCtx().Focused(&p.kinds[0].vals[0].ed) {
		t.Fatal("a press on a threshold didn't give it the caret")
	}
	paneAt(PaneGraph, image.Pt(5, 5))
	if typing() {
		t.Fatal("a press in the Graph left the caret in the threshold")
	}
	spacePlays("after the Graph")
}

// The settings from the keyboard (D42, D43): Tab reaches the Default apps button, then the first
// kind's box, and Space turns it off
// and on without playing; Tab reaches Thresholds and Enter opens them; Tab reaches a field to type
// in, then its Reset, and Enter resets it, handing the keyboard back to the field as the button
// goes; Shift+Tab goes back; Shift+Tab from the first control
// goes round to "Add rule", scrolled into view. The focus ring on Thresholds, in both themes.
func TestSettingsKeyboard(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h := newHarness(t, pal, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
			v := h.v
			v.dock = newDock()
			v.dock.Show(PaneSettings)
			v.focus = PaneSettings
			h.frame()
			h.frame()
			p := v.panes[PaneSettings].(*Settings)
			k := p.kinds[0]
			saved := func() detect.Config { return v.prefs.settings.Findings.Config }
			has := func(tag event.Tag, what string) {
				t.Helper()
				if !h.focusCtx().Focused(tag) {
					t.Fatalf("%s hasn't the keyboard", what)
				}
			}

			h.press(key.NameTab, 0)
			has(&p.makeDefault, `"`+makeDefaultTitle+`", the first control with nothing changed (D219)`)
			h.press(key.NameTab, 0)
			has(&k.box, "the first kind's box")
			h.press(key.NameSpace, 0)
			if k.on || v.playing || !slices.Contains(saved().Off, k.d.Name) {
				t.Fatalf("Space on the box: on %v, playing %v, off %v", k.on, v.playing, saved().Off)
			}
			h.press(key.NameSpace, 0)
			if !k.on {
				t.Fatal("Space again didn't turn it on")
			}
			h.press(key.NameTab, 0)
			has(&k.fold, "Thresholds")
			h.press(key.NameReturn, 0)
			if !k.open {
				t.Fatal("Enter didn't open the thresholds")
			}
			checkGraphRender(t, "settings_keyboard", pal, h.screenshot())
			vs := k.vals[0]
			h.press(key.NameTab, 0)
			has(&vs.ed, "the first threshold")
			h.r.Queue(key.EditEvent{Range: key.Range{Start: 0, End: vs.ed.Len()}, Text: "40"})
			h.frame()
			h.frame()
			if saved().Thresholds[k.d.Name][vs.t.Key] != 40 {
				t.Fatalf("typed 40: %v", saved().Thresholds)
			}
			h.press(key.NameTab, 0)
			has(&vs.reset, "Reset")
			h.press(key.NameReturn, 0)
			if len(saved().Thresholds) != 0 || vs.ed.Text() != numberText(vs.t.Default, vs.t.Integer) {
				t.Fatalf("Enter on Reset left %v, the field %q", saved().Thresholds, vs.ed.Text())
			}
			has(&vs.ed, "the threshold, handed on by Reset as it goes")
			h.press(key.NameTab, key.ModShift)
			has(&k.fold, "Thresholds, by Shift+Tab")
			for range 3 { // the box, the Default apps button, then round the end: Reset all is off with nothing changed
				h.press(key.NameTab, key.ModShift)
			}
			has(&p.addRule, `"Add rule", round the end`)
			if p.addAt.Empty() {
				t.Fatal(`"Add rule" has the keyboard but wasn't scrolled into view`)
			}
		})
	}
}

// A rule's Strength menu opened by keyboard hands it back when it closes, by Escape or by a choice:
// Tab goes on from the button, and the pane stays where it was (#96).
func TestSettingsStrengthMenuKeepsFocus(t *testing.T) {
	h, p := openSettings(t, DarkPalette, image.Pt(1280, 800))
	h.v.focus = PaneSettings
	p.newRule(detect.WatchRule{Filter: "tcp"})
	h.frame()
	h.frame()
	h.frame()
	r := p.rules[0]
	has := func(tag event.Tag, what string) {
		t.Helper()
		if !h.focusCtx().Focused(tag) {
			t.Fatalf("%s hasn't the keyboard", what)
		}
	}
	has(&r.name, "the rule's name")
	for _, choice := range []string{"", "    High"} {
		h.press(key.NameTab, 0)
		has(&r.gradeBtn, "Strength")
		first := p.first
		h.press(key.NameReturn, 0)
		if !h.v.menu.open {
			t.Fatal("Enter on Strength opened no menu")
		}
		if choice == "" {
			h.press(key.NameEscape, 0)
		} else {
			h.chooseEntry(choice)
			h.frame()
		}
		has(&r.gradeBtn, "Strength, its menu closed")
		if h.v.menu.open || p.first != first {
			t.Fatalf("menu open %v, the first row %d, was %d", h.v.menu.open, p.first, first)
		}
		h.press(key.NameTab, 0)
		has(&r.least, "the least packets, after Strength")
		h.press(key.NameTab, key.ModShift)
		h.press(key.NameTab, key.ModShift)
		has(&r.name, "the rule's name again")
	}
	if r.grade != "high" {
		t.Fatalf("the grade is %q after choosing High", r.grade)
	}
}

// A watch rule's fault is marked where it is in the field, spaces before the filter included (#96).
func TestWatchRuleFaultAfterSpaces(t *testing.T) {
	for _, lead := range []string{"", "   "} {
		r := newRule(detect.WatchRule{Filter: lead + "host 10.0.0.1 and prot 5"})
		if r.err == nil {
			t.Fatal("no fault found")
		}
		if got := r.filter.Text()[r.err.Pos:r.err.End]; got != "prot" {
			t.Errorf("with %d spaces before it, %q is marked, want \"prot\"", len(lead), got)
		}
	}
}

// noteOf is what a threshold's field says about its text, if anything.
func noteOf(vs *valueSetting) string {
	_, note := vs.value()
	return note
}

// A warning is never shortened (a kind's help may be): the intro (#48), a broken rule's error, a
// threshold's note and the rules' two notes wrap onto as many lines as they need, at the default narrow place
// and narrower.
func TestSettingsWarningsWhole(t *testing.T) {
	msg := (&ruleSetting{err: &engine.FilterError{Msg: "expression ends too early"}}).message
	want, _ := msg()
	for _, width := range []int{1280, 1200} {
		h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(width, 800), 0.5)
		h.v.dock = newDock()
		h.v.dock.Show(PaneSettings)
		h.frame()
		p := h.v.panes[PaneSettings].(*Settings)
		h.frame()
		p.kinds[0].open = true
		p.kinds[0].vals[0].ed.SetText("2")
		p.rules = []*ruleSetting{newRule(detect.WatchRule{Name: "Broken", Filter: "host 10.0.0.1 and", Grade: "low"})}
		var texts []shownText
		textLog = &texts
		for _, at := range []int{0, 1 << 20} { // the threshold at the top, then the rule at the end
			texts = texts[:0]
			p.first = at
			h.frame()
			var warn, intro []string
			for _, x := range texts {
				if strings.Contains(settingsIntro, x.s) && len(x.s) > 3 { // a line of it, not a unit
					intro = append(intro, x.s)
				}
				if x.s != x.whole && (strings.HasPrefix(x.whole, "!") || strings.Contains(x.whole, "is used") || slices.Contains(watchNotes, x.whole)) {
					t.Errorf("%d px: a warning shortened: %q from %q", width, x.s, x.whole)
				}
				if strings.Contains(want, x.s) && x.s != "" {
					warn = append(warn, x.s)
				}
			}
			if at == 0 && strings.Join(intro, " ") != settingsIntro {
				t.Errorf("%d px: the intro reads %q", width, strings.Join(intro, " "))
			}
			if at != 0 && strings.Join(warn, " ") != want {
				t.Errorf("%d px: the rule's error reads %q, want %q", width, strings.Join(warn, " "), want)
			}
		}
		textLog = nil
		if p.small {
			t.Errorf("%d px: too small", width)
		}
	}
}

package ui

import (
	"encoding/binary"
	"errors"
	"image"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func kindOf(t testing.TB, name string) engine.FindingKind {
	t.Helper()
	k, ok := engine.KindByName(name)
	if !ok {
		t.Fatalf("no kind %q", name)
	}
	return k
}

// standIn serves fs on c as detection would, failing the test if the engine refuses the set (a
// refused set would otherwise look like an empty pane).
func standIn(t testing.TB, c *engine.Capture, fs []engine.Finding, unread ...engine.FindingKind) {
	t.Helper()
	nk := len(engine.Kinds()) + 1
	words := (len(c.Flows()) + 63) / 64
	kf := make([]engine.FlowBits, nk)
	for _, f := range fs {
		for _, id := range f.Flows {
			if kf[f.Kind] == nil {
				kf[f.Kind] = make(engine.FlowBits, words)
			}
			kf[f.Kind].Set(id)
		}
	}
	c.ExpectFindings()
	set := engine.FindingSet{Findings: fs, KindFlows: kf, Omitted: make([]uint32, nk), Unread: unread}
	if len(unread) > 0 {
		set.UnreadErr = "index block 3 is damaged"
	}
	if err := c.SetFindings(set); err != nil {
		t.Fatal(err)
	}
}

// standInFindings is a list on small.pcap: seven findings of six families, one of them context,
// over endpoints, conversations and flows the capture has.
func standInFindings(t testing.TB, c *engine.Capture) []engine.Finding {
	span := c.Span()
	at := func(a, b float64) []engine.Window {
		d := span.End - span.Start
		return []engine.Window{{Start: span.Start + time.Duration(a*float64(d)), End: span.Start + time.Duration(b*float64(d))}}
	}
	flowsOf := func(e engine.EndpointID) []engine.FlowID {
		var ids []engine.FlowID
		for i, f := range c.Flows() {
			if f.A == e || f.B == e {
				ids = append(ids, engine.FlowID(i))
			}
		}
		return ids
	}
	conv := func(i engine.ConversationID) []engine.FlowID {
		cv := c.Conversations()[i]
		var ids []engine.FlowID
		for j, f := range c.Flows() {
			if (f.A == cv.A && f.B == cv.B) || (f.A == cv.B && f.B == cv.A) {
				ids = append(ids, engine.FlowID(j))
			}
		}
		return ids
	}
	return []engine.Finding{
		{Kind: kindOf(t, "scan.port"), Grade: engine.GradeHigh, Subject: engine.Selection{Endpoints: []engine.EndpointID{1}}, Flows: flowsOf(1), Spans: at(0.30, 0.42)},
		{Kind: kindOf(t, "conn.half-open"), Grade: engine.GradeLow, Subject: engine.Selection{Conversations: []engine.ConversationID{3}}, Flows: conv(3), Spans: at(0.55, 0.60)},
		{Kind: kindOf(t, "pattern.long-lived"), Grade: engine.GradeMedium, Subject: engine.Selection{Flows: []engine.FlowID{0}}, Flows: []engine.FlowID{0}, Spans: at(0.05, 0.95)},
		{Kind: kindOf(t, "outlier.fan-out"), Grade: engine.GradeMedium, Subject: engine.Selection{Endpoints: []engine.EndpointID{4}}, Flows: flowsOf(4), Spans: at(0.10, 0.25)},
		{Kind: kindOf(t, "beacon.connection"), Grade: engine.GradeHigh, Subject: engine.Selection{Conversations: []engine.ConversationID{0}}, Flows: conv(0), Spans: at(0.70, 0.90)},
		{Kind: kindOf(t, "header.odd-address"), Grade: engine.GradeLow, Subject: engine.Selection{Endpoints: []engine.EndpointID{6}}, Flows: flowsOf(6), Spans: at(0.15, 0.16)},
		{Kind: kindOf(t, "context.one-way"), Grade: engine.GradeLow, Spans: []engine.Window{span}},
	}
}

// standInWords words findings without detect, so render references don't follow its wording.
func standInWords(t testing.TB) {
	old := describeFinding
	describeFinding = func(f engine.Finding, c *engine.Capture) detect.Description {
		eps := c.Endpoints()
		var subject string
		switch s := f.Subject; {
		case len(s.Endpoints) > 0:
			subject = eps[s.Endpoints[0]].Addr.String()
		case len(s.Conversations) > 0:
			cv := c.Conversations()[s.Conversations[0]]
			subject = eps[cv.A].Addr.String() + " ↔ " + eps[cv.B].Addr.String()
		case len(s.Flows) > 0:
			fl := c.Flows()[s.Flows[0]]
			subject = addrPort(eps[fl.A].Addr.String(), fl.APort) + " → " + addrPort(eps[fl.B].Addr.String(), fl.BPort)
		default:
			subject = "whole capture"
		}
		return detect.Description{Subject: subject, Summary: map[string]string{
			"scan.port":          "reached 41 ports on 3 hosts in 0.3 s, 92 % unanswered; most hosts here reach 3",
			"conn.half-open":     "12 connections opened and never completed",
			"pattern.long-lived": "open for 2.4 s of the capture's 2.5 s",
			"outlier.fan-out":    "talked to 9 hosts; the capture's median is 2",
			"beacon.connection":  "connected every 0.20 s ± 2 %, 9 times",
			"header.odd-address": "sends from a documentation address",
			"context.one-way":    "68 % of flows have no packets back: scans and failures read weaker",
		}[f.Kind.String()]}
	}
	t.Cleanup(func() { describeFinding = old })
}

// findingsHarness opens small.pcap in the default layout, with the stand-in list served.
func findingsHarness(t *testing.T, p Palette, size image.Point) (*harness, *Findings) {
	h := newHarness(t, p, "../../testdata/small.pcap", size, 0.5)
	h.v.dock = newDock()
	standInWords(t)
	standIn(t, h.v.capture, standInFindings(t, h.v.capture))
	h.frame()
	h.frame()
	return h, h.v.panes[PaneFindings].(*Findings)
}

// findingsRect is the Findings pane's rectangle in the window.
func findingsRect(t *testing.T, h *harness) image.Rectangle {
	t.Helper()
	for _, r := range h.v.dockUI.panes {
		if r.kind == PaneFindings {
			return r.r.Add(image.Pt(0, h.v.barH))
		}
	}
	t.Fatal("no Findings pane")
	return image.Rectangle{}
}

// findingAt is a point on row r of the Findings pane.
func findingAt(t *testing.T, h *harness, p *Findings, r int) f32.Point {
	fr := findingsRect(t, h)
	return f32.Pt(float32(fr.Min.X+60), float32(fr.Min.Y+p.bodyTop+(r-p.t.top)*int(findingRowH)+10))
}

func shownTitles(p *Findings) []string {
	var out []string
	for r := range p.shown {
		out = append(out, p.row(r).title)
	}
	return out
}

func TestFindingsStateWords(t *testing.T) {
	done := engine.Progress{Done: true}
	cases := []struct {
		st        engine.FindingsState
		pr        engine.Progress
		described bool
		a, b      string
		bar       float64
	}{
		{engine.FindingsState{Phase: engine.FindingsNone}, done, true, "Detection hasn't run on this capture.", "", -1},
		{engine.FindingsState{Phase: engine.FindingsExpected}, engine.Progress{BytesRead: 62, TotalBytes: 100}, false,
			"Waiting for indexing to end (62 %).", "Findings come once the whole capture is read.", -1},
		{engine.FindingsState{Phase: engine.FindingsExpected}, done, false, "Detecting…", "", -1},
		{engine.FindingsState{Phase: engine.FindingsRunning, Done: 12, Total: 30}, done, false, "Detecting… 40 %", "12 of 30 steps done", 0.4},
		{engine.FindingsState{Phase: engine.FindingsDone}, done, false, "Wording the findings…", "", -1},
		{engine.FindingsState{Phase: engine.FindingsDone}, done, true, "Nothing stood out.", "Every detector that is on ran over the whole capture.", -1},
		{engine.FindingsState{Phase: engine.FindingsDone, Partial: true}, done, true, "Nothing stood out.",
			"Every detector that is on ran over what was read before indexing was cancelled.", -1},
		{engine.FindingsState{Phase: engine.FindingsDone, Unread: []engine.FindingKind{kindOf(t, "scan.port"), kindOf(t, "beacon.connection")}}, done, true, "Nothing stood out.",
			"Partly read: not looked for, as their packets couldn't be read (the log says why): " + detect.KindTitle(kindOf(t, "scan.port")) + ", " + detect.KindTitle(kindOf(t, "beacon.connection")) + ".", -1},
		{engine.FindingsState{Phase: engine.FindingsFailed, Err: errors.New("detect: boom")}, done, true, "Detection failed.", "detect: boom", -1},
		{engine.FindingsState{Phase: engine.FindingsStopped}, done, true, "Detection was stopped.", "", -1},
	}
	for _, c := range cases {
		a, b, bar := stateWords(c.st, c.pr, c.described)
		if a != c.a || b != c.b || bar != c.bar {
			t.Errorf("%+v: %q %q %v, want %q %q %v", c.st, a, b, bar, c.a, c.b, c.bar)
		}
	}
}

// The list in its default order, and each of the choices narrowing it.
func TestFindingsChoices(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	var want []string
	// Strongest first, then by start; context last.
	for _, k := range []string{"scan.port", "beacon.connection", "pattern.long-lived", "outlier.fan-out", "header.odd-address", "conn.half-open", "context.one-way"} {
		want = append(want, detect.KindTitle(kindOf(t, k)))
	}
	if got := shownTitles(p); !slices.Equal(got, want) {
		t.Fatalf("by strength: %q\nwant %q", got, want)
	}

	p.s.choice.minGrade = engine.GradeMedium
	p.s.choice.gen++
	h.frame()
	if got := shownTitles(p); !slices.Equal(got, want[:4]) {
		t.Fatalf("medium and up: %q", got)
	}
	p.s.choice.minGrade = engine.GradeLow
	p.s.choice.gen++

	p.s.choice.hidden[kindOf(t, "scan.port")] = true
	p.s.choice.gen++
	h.frame()
	if got := len(p.shown); got != 6 || p.kindsLabel() != "Kinds: 6 of 7" {
		t.Fatalf("a kind unticked: %d shown, %q", got, p.kindsLabel())
	}
	clear(p.s.choice.hidden)
	p.s.choice.gen++

	for q, n := range map[string]int{"10.0.0.0/30": 5, "fd00::/16": 1, "fd00::1": 1, "beacon": 1, "port beacon": 0, "SCANS": 2, "nonesuch": 0, "": 7} {
		p.search.SetText(q)
		h.frame()
		if len(p.shown) != n {
			t.Errorf("search %q: %d shown, want %d", q, len(p.shown), n)
		}
	}
	p.search.SetText("")

	// In window: only what meets it; the context finding spans the capture.
	span := h.v.capture.Span()
	h.v.seek(span.Start + (span.End-span.Start)*8/10) // inside the window, so it isn't paged back to the playhead
	h.v.setWindow(engine.Window{Start: span.Start + (span.End-span.Start)*7/10, End: span.End})
	p.inWindow.Value = true
	h.frame()
	if got := shownTitles(p); !slices.Equal(got, []string{want[1], want[2], want[6]}) {
		t.Fatalf("in window: %q", got)
	}
	p.inWindow.Value = false

	p.sortBy = sortTime
	h.frame()
	var starts []time.Duration
	for r := range p.shown {
		starts = append(starts, p.row(r).f.Spans[0].Start)
	}
	if !slices.IsSorted(starts) {
		t.Fatalf("by time: %v", starts)
	}
}

// Matching filter: findings without packets in the filter go; context findings stay.
func TestFindingsMatchingFilter(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	p.matching.Value = true
	h.press("F", key.ModShortcut)
	h.typeFilter("host fd00::1")
	h.press(key.NameReturn, 0)
	h.waitFilter()
	deadline := time.Now().Add(5 * time.Second)
	for len(p.shown) != 2 && time.Now().Before(deadline) { // marks are worked out off the frame
		time.Sleep(5 * time.Millisecond)
		h.frame()
	}
	if got := shownTitles(p); len(got) != 2 || got[1] != detect.KindTitle(kindOf(t, "context.one-way")) {
		t.Fatalf("matching host fd00::1: %q", got)
	}
}

// A click selects the finding's subject and moves the playhead to its start; the row stays
// highlighted while that selection holds.
func TestFindingsPick(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	h.click(findingAt(t, h, p, 0), 0) // the port scan
	f := p.row(0).f
	if h.v.sel.kind != selEndpoints || h.v.sel.count() != 1 || !h.v.sel.has(selEndpoints, 1) {
		t.Fatalf("selection %+v", h.v.sel)
	}
	if h.v.playhead != f.Spans[0].Start || h.v.selectedFinding() != f || p.strength(0) != selected {
		t.Fatalf("playhead %v, selected %v", h.v.playhead, h.v.selectedFinding())
	}

	// Enter on the cursor's row picks a conversation finding.
	h.v.focus = PaneFindings
	h.press(key.NameDownArrow, 0)
	h.press(key.NameReturn, 0)
	if h.v.sel.kind != selConversations || h.v.selectedFinding() != p.row(1).f {
		t.Fatalf("enter: %+v", h.v.sel)
	}

	// A new list with the same finding keeps it selected; selecting something else ends it.
	standIn(t, h.v.capture, standInFindings(t, h.v.capture))
	h.frame()
	h.frame()
	if g := h.v.selectedFinding(); g == nil || g.Kind != kindOf(t, "beacon.connection") || p.strength(1) != selected {
		t.Fatalf("after a new list: %v", g)
	}
	h.v.selectOnly(selEndpoints, 3)
	if h.v.selectedFinding() != nil {
		t.Fatal("still selected after another selection")
	}
}

// A right-click picks the finding without moving the playhead; the menu's Copy copies it.
func TestFindingsMenu(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	before := h.v.playhead
	h.rightClick(findingAt(t, h, p, 3))
	if !h.v.menu.open || h.v.selectedFinding() != p.row(3).f || h.v.playhead != before {
		t.Fatalf("menu %v, selected %v, playhead %v", h.v.menu.open, h.v.selectedFinding(), h.v.playhead)
	}
	want := p.row(3).text()
	h.chooseEntry("Copy")
	if _, got, _ := h.r.WriteClipboard(); string(got) != want || !strings.Contains(want, p.row(3).summary) {
		t.Fatalf("copied %q, want %q", got, want)
	}
}

// Opening a capture starts detection before any pane sees it (D190(1)), and it ends.
func TestFindingsDetectionStarts(t *testing.T) {
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	if err := v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	if _, _, st := v.capture.Findings(); st.Phase == engine.FindingsNone {
		t.Fatal("detection not started at open")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, _, st := v.capture.Findings()
		if st.Phase == engine.FindingsDone {
			break
		}
		if st.Phase == engine.FindingsFailed || time.Now().After(deadline) {
			t.Fatalf("phase %v (%v)", st.Phase, st.Err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRenderFindings(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, p := findingsHarness(t, pal, image.Pt(1280, 800))
			h.click(findingAt(t, h, p, 1), 0)
			checkGraphRender(t, "findings", pal, h.screenshot())
			h.press(key.NameEnd, key.ModShortcut) // the cursor to the last row: the context finding
			checkGraphRender(t, "findings_end", pal, h.screenshot())
		})
	}
}

// The Graph rings each finding's subject with its strongest grade: endpoints, a conversation's
// and a flow's two ends; context findings ring nothing. Rings and the Timeline's strip marks
// follow the pane's Strength and Kinds choices (D203).
func TestFindingRings(t *testing.T) {
	h, _ := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	g := &h.v.graph
	c := h.v.capture
	tl := h.v.panes[PaneTimeline].(*Timeline)
	check := func(what string, shows func(engine.Finding) bool, marks int) {
		t.Helper()
		h.v.choice.gen++
		h.frame()
		byNode := map[int32]engine.Grade{}
		for _, f := range standInFindings(t, c) {
			if f.Kind.Context() || !shows(f) {
				continue
			}
			eps := slices.Clone(f.Subject.Endpoints)
			for _, id := range f.Subject.Conversations {
				eps = append(eps, c.Conversations()[id].A, c.Conversations()[id].B)
			}
			for _, id := range f.Subject.Flows {
				eps = append(eps, c.Flows()[id].A, c.Flows()[id].B)
			}
			for _, e := range eps {
				if n := g.cut.nodeOf(e); n >= 0 {
					byNode[n] = max(byNode[n], f.Grade)
				}
			}
		}
		for n, gr := range g.ringGrades() {
			if gr != byNode[int32(n)] {
				t.Errorf("%s: node %d ringed %d, want %d", what, n, gr, byNode[int32(n)])
			}
		}
		got := 0
		for _, gr := range tl.stripM.start {
			got += int(min(gr, 1))
		}
		if got != marks {
			t.Errorf("%s: %d strip marks, want %d", what, got, marks)
		}
	}
	check("every finding", func(engine.Finding) bool { return true }, 6)
	if g.ringGrades()[g.cut.nodeOf(1)] != engine.GradeHigh {
		t.Fatalf("endpoint 1 ringed %d", g.ringGrades()[g.cut.nodeOf(1)])
	}
	scan := kindOf(t, "scan.port")
	h.v.choice.hidden[scan] = true
	check("scans hidden", func(f engine.Finding) bool { return f.Kind != scan }, 5)
	clear(h.v.choice.hidden)
	odd := kindOf(t, "header.odd-address")
	if g.ringGrades()[g.cut.nodeOf(6)] == 0 {
		t.Fatal("fd00::1 not ringed")
	}
	h.v.choice.hidden[odd] = true
	check("odd addresses hidden", func(f engine.Finding) bool { return f.Kind != odd }, 5)
	if g.ringGrades()[g.cut.nodeOf(6)] != 0 {
		t.Fatal("fd00::1 still ringed with its only kind hidden")
	}
	clear(h.v.choice.hidden)
	h.v.choice.minGrade = engine.GradeHigh
	check("high only", func(f engine.Finding) bool { return f.Grade == engine.GradeHigh }, 2)
}

// The Kinds button opens the checklist; ticking a kind hides it and the checklist stays open.
func TestFindingsKindsClick(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	at := findingsRect(t, h).Min.Add(p.kindsAt).Add(image.Pt(12, -13))
	h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
	if !h.v.menu.open {
		t.Fatal("the Kinds button opened no menu")
	}
	h.chooseEntry("✓ " + detect.KindTitle(kindOf(t, "scan.port")))
	if !h.v.menu.open || !p.s.choice.hidden[kindOf(t, "scan.port")] {
		t.Fatalf("menu open %v, hidden %v", h.v.menu.open, p.s.choice.hidden)
	}
	h.press(key.NameEscape, 0)
	if h.v.menu.open || slices.Contains(shownTitles(p), detect.KindTitle(kindOf(t, "scan.port"))) {
		t.Fatalf("menu open %v, shown %v", h.v.menu.open, shownTitles(p))
	}
}

// Ticking kinds by keyboard: after each Enter the checklist, shown again, keeps its place, so ↓
// goes on from there (#96).
func TestFindingsKindsKeepPlace(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	p.kindsMenu()
	h.frame()
	for range 3 {
		h.press(key.NameDownArrow, 0)
	}
	was := h.v.menu.sel
	h.press(key.NameReturn, 0)
	if !h.v.menu.open || h.v.menu.sel != was || h.v.menu.entries[was].mark != markBoxOff {
		t.Fatalf("Enter on entry %d: open %v, on entry %d", was, h.v.menu.open, h.v.menu.sel)
	}
	h.press(key.NameDownArrow, 0)
	h.press(key.NameReturn, 0)
	if h.v.menu.sel != was+1 || h.v.menu.entries[was+1].mark != markBoxOff {
		t.Fatalf("then ↓ and Enter: on entry %d, want %d", h.v.menu.sel, was+1)
	}
}

// A command run with the pane too small to draw its controls does nothing later, once it is larger
// (#96).
func TestFindingsCommandTooSmall(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	big := h.size
	for _, title := range []string{"Findings strength…", "Findings kinds…", "Search findings"} {
		h.size = image.Pt(640, 260)
		h.frame()
		if !p.searchAt.Empty() {
			t.Fatal("the pane isn't too small")
		}
		h.run(title)
		h.size = big
		h.frame()
		h.frame()
		if p.searchAt.Empty() {
			t.Fatal("the pane is still too small")
		}
		if h.v.menu.open || h.focusCtx().Focused(&p.search) {
			t.Errorf("%q acted once the pane was larger", title)
		}
	}
}

// Every Findings control is also a command (D42): search, strength, kinds and both toggles. A
// command brings the pane to the front first: here it starts as a tab behind Details.
func TestFindingsCommands(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	h.v.dock.Move(PaneFindings, h.v.dock.Root.stackOf(PaneDetails), ZoneCentre)
	h.v.dock.Show(PaneDetails)
	h.frame()
	h.run("Findings kinds…")
	h.frame()
	if s := h.v.dock.Root.stackOf(PaneFindings); s.Tabs[s.Active] != PaneFindings || !h.v.menu.open ||
		h.v.menu.titles()[0] != "Show every kind" {
		t.Fatalf("active %v, menu open %v %v", s.Tabs[s.Active], h.v.menu.open, h.v.menu.titles())
	}
	h.press(key.NameEscape, 0)
	h.v.dock.Show(PaneDetails)
	h.frame()
	h.run("Search findings") // gives the search field the caret
	h.frame()
	gtx := h.gtx()
	gtx.Source = h.r.Source()
	if !p.typing(gtx) {
		t.Fatal("no caret in the search field")
	}
	h.press(key.NameEscape, 0)
	if p.typing(gtx) {
		t.Fatal("Escape left the caret in the search field")
	}
	h.run("Findings strength…")
	h.chooseEntry("    high")
	if p.s.choice.minGrade != engine.GradeHigh || len(p.shown) != 2 {
		t.Fatalf("min grade %v, %d shown", p.s.choice.minGrade, len(p.shown))
	}
	h.run("Findings kinds…")
	if !h.v.menu.open {
		t.Fatal("no kinds menu")
	}
	h.press(key.NameEscape, 0)
	h.run("Findings in window only (on or off)")
	h.run("Findings matching filter only (on or off)")
	if !p.inWindow.Value || !p.matching.Value {
		t.Fatalf("in window %v, matching %v", p.inWindow.Value, p.matching.Value)
	}
}

// A rerun's new list keeps the selected finding, re-matched by identity, with the pane closed:
// the Timeline's tint follows it.
func TestFindingsRerunKeepsSelection(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	h.click(findingAt(t, h, p, 1), 0)
	was := *h.v.selectedFinding()
	h.v.dock.Close(PaneFindings)
	h.frame()
	again := slices.Clone(standInFindings(t, h.v.capture))
	slices.Reverse(again)
	standIn(t, h.v.capture, again)
	h.frame()
	f := h.v.selectedFinding()
	if f == nil || !sameFinding(f, &was) {
		t.Fatalf("selected %v after the rerun, want %v", f, was)
	}
	list, _, _ := h.v.view().Findings()
	if !slices.ContainsFunc(list, func(x engine.Finding) bool { return sameFinding(&x, &was) }) ||
		f != &list[slices.IndexFunc(list, func(x engine.Finding) bool { return sameFinding(&x, &was) })] {
		t.Fatal("the selected finding is not in the new list")
	}
}

// Real detection and real wording on a capture with findings, through the pane's off-frame
// wording: every finding gets a row with its words.
func TestFindingsRealDetection(t *testing.T) {
	_, p := detected(t, "../../testdata/net-small.pcapng")
	if len(p.rows.rows) == 0 || len(p.shown) != len(p.rows.rows) {
		t.Fatalf("%d rows, %d shown", len(p.rows.rows), len(p.shown))
	}
	for _, r := range p.rows.rows {
		if r.title == "" || r.subject == "" || r.summary == "" {
			t.Errorf("unworded row %+v", r)
		}
	}
}

// detected opens path with real detection and wording, and frames until the pane shows the list.
func detected(t *testing.T, path string) (*harness, *Findings) {
	t.Helper()
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	if err := v.Open(path); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, v: v, size: image.Pt(1280, 800)}
	p := v.panes[PaneFindings].(*Findings)
	deadline := time.Now().Add(10 * time.Second)
	for {
		h.frame()
		list, _, st := v.capture.Findings()
		if st.Phase == engine.FindingsDone && p.rows != nil && sameList(p.rows.list, list) {
			return h, p
		}
		if st.Phase == engine.FindingsFailed || time.Now().After(deadline) {
			t.Fatalf("phase %v (%v), rows %v", st.Phase, st.Err, p.rows != nil)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// arpOnly writes a capture of ARP alone: 10.0.1.20 changing MAC halfway and 10.0.2.5 asking for
// a /24 in 10 s, so detection's MAC findings have no IP endpoint for a subject.
func arpOnly(t *testing.T) string { return arpCapture(t, false) }

// arpBesideIP is arpOnly with a UDP packet between two other hosts at its start and end, so the
// capture has a span while the MAC findings still have no subject.
func arpBesideIP(t *testing.T) string { return arpCapture(t, true) }

func arpCapture(t *testing.T, ip bool) string {
	var b []byte
	le := binary.LittleEndian
	b = le.AppendUint32(b, 0xa1b2c3d4)
	b = le.AppendUint16(le.AppendUint16(b, 2), 4)
	b = le.AppendUint32(le.AppendUint32(append(b, make([]byte, 8)...), 65535), 1)
	arp := func(at time.Duration, op, m byte, spa, tpa netip.Addr) {
		mac := []byte{2, 0, 0, 0, 0, m}
		d := append(append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac...), 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, op)
		s4, t4 := spa.As4(), tpa.As4()
		d = append(append(append(append(d, mac...), s4[:]...), make([]byte, 6)...), t4[:]...)
		b = le.AppendUint32(le.AppendUint32(b, uint32(1_700_000_000+at/time.Second)), uint32(at%time.Second/time.Microsecond))
		b = append(le.AppendUint32(le.AppendUint32(b, uint32(len(d))), uint32(len(d))), d...)
	}
	udp := func(at time.Duration) {
		d := append([]byte{2, 0, 0, 0, 9, 2, 2, 0, 0, 0, 9, 1}, 0x08, 0x00)
		d = append(d, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 9, 1, 192, 168, 9, 2)
		d = append(d, 0x03, 0xe8, 0x07, 0xd0, 0, 8, 0, 0)
		b = le.AppendUint32(le.AppendUint32(b, uint32(1_700_000_000+at/time.Second)), uint32(at%time.Second/time.Microsecond))
		b = append(le.AppendUint32(le.AppendUint32(b, uint32(len(d))), uint32(len(d))), d...)
	}
	if ip {
		udp(0)
	}
	host, gw := netip.MustParseAddr("10.0.1.20"), netip.MustParseAddr("10.0.1.1")
	for s := time.Duration(0); s <= 200*time.Second; s += 10 * time.Second {
		m := byte(1)
		if s > 100*time.Second {
			m = 2
		}
		arp(s, 2, m, host, gw)
	}
	for i := range 254 {
		arp(20*time.Second+time.Duration(i)*39*time.Millisecond, 1, 0x25, netip.MustParseAddr("10.0.2.5"), netip.AddrFrom4([4]byte{10, 0, 2, byte(i + 1)}))
	}
	if ip {
		udp(210 * time.Second) // after the last ARP frame: pcap needs no order, but it reads easier
	}
	path := filepath.Join(t.TempDir(), "arp.pcap")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A finding with no subject (MAC findings in an ARP-only capture) is worded by its address,
// lit while picked though it selects nothing, ringed nowhere, and copied whole.
func TestFindingsWithoutSubject(t *testing.T) {
	h, p := detected(t, arpOnly(t))
	g := &h.v.graph
	n := 0
	for r := range p.shown {
		row := p.row(r)
		f := row.f
		if len(f.Subject.Endpoints)+len(f.Subject.Conversations)+len(f.Subject.Flows) > 0 {
			continue
		}
		n++
		if row.subject == "" || row.summary == "" {
			t.Fatalf("%s unworded: %+v", row.title, row)
		}
		p.pick(r, true)
		h.frame()
		if h.v.sel.n != 0 || p.strength(r) != selected || p.s.selectedFinding() == nil {
			t.Fatalf("%s picked: %d selected, row %v", row.title, h.v.sel.n, p.strength(r))
		}
		if len(g.ringGrades()) != 0 {
			t.Fatalf("%s picked: a ring with no subject", row.title)
		}
		if !strings.Contains(row.text(), row.subject) {
			t.Fatalf("copy %q lacks %q", row.text(), row.subject)
		}
	}
	if n == 0 {
		t.Fatalf("no finding without a subject among %d", len(p.shown))
	}
	t.Logf("%d of %d findings without a subject", n, len(p.shown))
	h.v.focus = PaneFindings
	h.press(key.Name("F"), key.ModCtrl|key.ModShift)
	h.typeInto(&p.search, "10.0.1.0/24")
	if len(p.shown) != 1 || p.row(0).f.Kind != kindOf(t, "mac.change") {
		t.Fatalf("a subnet search finds %d, want the MAC change of 10.0.1.20", len(p.shown))
	}
}

// Kinds a failed record scan couldn't look for show as a banner over the list, by title, with
// the partly-read one when indexing was also cancelled; the pane's room counts them.
func TestFindingsUnreadBanner(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	sweep := kindOf(t, "mac.sweep")
	standIn(t, h.v.capture, standInFindings(t, h.v.capture), sweep)
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	h.frame()
	texts = texts[:0]
	h.frame()
	want := unreadWords([]engine.FindingKind{sweep})
	found := false
	for _, x := range texts {
		if x.whole == want {
			found = true
			if !strings.Contains(want, detect.KindTitle(sweep)) {
				t.Fatalf("%q doesn't name %s", want, detect.KindTitle(sweep))
			}
		}
	}
	if !found || len(p.shown) == 0 {
		t.Fatalf("no banner %q over %d rows", want, len(p.shown))
	}
	if p.bodyTop != p.toolH+int(findingBanner) { // the harness draws at 1 px a dp
		t.Fatalf("list starts at %d, the toolbar ends at %d: one banner between", p.bodyTop, p.toolH)
	}
}

// Watch rules from the settings reach detection (#27, S3): a change waits 1 s to settle, then
// detection reruns with the rules, and their findings come; Start uses the saved rules.
func TestWatchRulesRerun(t *testing.T) {
	cc, err := cases.Generate("watch", 1)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := detected(t, caseFile(t, "watch"))
	v := h.v
	watchFound := func() int {
		list, _, _ := v.capture.Findings()
		n := 0
		for _, f := range list {
			if f.Kind == kindOf(t, "watch") {
				n++
			}
		}
		return n
	}
	if n := watchFound(); n != 0 {
		t.Fatalf("%d watch findings with no rules", n)
	}
	var cfg detect.Config
	for _, r := range cc.Rules {
		cfg.Watch = append(cfg.Watch, detect.WatchRule{Name: r.Name, Filter: r.Filter, Grade: r.Grade})
	}
	if len(cfg.Watch) == 0 {
		t.Fatal("the watch case has no rules")
	}
	v.setFindingsConfig(cfg)
	t0 := time.Now()
	if at := v.settleFindings(t0); !at.Equal(t0.Add(settleTime)) {
		t.Fatalf("a change waits until %v, want %v", at, t0.Add(settleTime))
	}
	if at := v.settleFindings(t0.Add(settleTime / 2)); at.IsZero() || !v.findingsDirty {
		t.Fatal("reran before the change had settled")
	}
	if at := v.settleFindings(t0.Add(settleTime)); !at.IsZero() || v.findingsDirty {
		t.Fatal("didn't rerun once the change had settled")
	}
	deadline := time.Now().Add(10 * time.Second)
	for watchFound() == 0 {
		if time.Now().After(deadline) {
			_, _, st := v.capture.Findings()
			t.Fatalf("no watch finding after the rerun: phase %v (%v)", st.Phase, st.Err)
		}
		h.frame()
		time.Sleep(10 * time.Millisecond)
	}
	list, _, _ := v.capture.Findings()
	for _, f := range list {
		if f.Kind == kindOf(t, "watch") && int(f.Rule) >= len(cfg.Watch) {
			t.Fatalf("a watch finding names rule %d of %d", f.Rule, len(cfg.Watch))
		}
	}
	// Its row is named by the rule the list was made with: an edit not yet run leaves it.
	p := v.panes[PaneFindings].(*Findings)
	named := func(want string) bool {
		for range 500 {
			h.frame()
			if p.rows != nil {
				for _, r := range p.rows.rows {
					if r.f.Kind == kindWatch && r.title == "Watch rule: "+want {
						return true
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	first := cfg.Watch[0].Name
	if !named(first) {
		t.Fatalf("no row named %q", "Watch rule: "+first)
	}
	edited := clone(cfg)
	edited.Watch[0].Name = "renamed"
	v.setFindingsConfig(edited)
	h.frame()
	if !named(first) {
		t.Fatal("an edit not yet run renamed the rows")
	}
	v.settleFindings(time.Now().Add(settleTime))
	if !named("renamed") {
		t.Fatal("the rerun's rows don't carry the new name")
	}

	// A capture opened after the change starts with the saved rules.
	v.prefs.settings.Findings.Config = cfg
	if err := v.Open(caseFile(t, "watch")); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for watchFound() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no watch finding in a capture opened with the saved rules")
		}
		h.frame()
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFindingsSubjectsWhole: a finding's subject, what a reader scans the list for, is drawn whole
// in the default layout; the title and the time give way first (#48). On net-small, and on the
// capture PULSEMAP_CHECK_CAPTURE names (Neris for the release, where the h:mm:ss.mmm times once
// cut "147.32.84.165" to "147.32.8…"). Narrower windows keep it whole while the title can still
// give way.
func TestFindingsSubjectsWhole(t *testing.T) {
	captures := []string{"../../testdata/net-small.pcapng"}
	if c := os.Getenv("PULSEMAP_CHECK_CAPTURE"); c != "" {
		captures = append(captures, c)
	}
	for _, capture := range captures {
		for _, width := range []int{1280, 1100, 1000} {
			h := detectedIn(t, capture, DarkPalette, image.Pt(width, 800))
			p := h.v.panes[PaneFindings].(*Findings)
			var texts []shownText
			textLog = &texts
			h.frame()
			textLog = nil
			subjects := 0
			for r := p.t.top; r < min(p.t.top+p.t.shown, p.t.n); r++ {
				row := p.row(r)
				for _, x := range texts {
					if x.whole == row.subject && x.room.Min.Y >= x.pane.Min.Y {
						subjects++
						if x.s != x.whole {
							t.Errorf("%s at %d px: subject %q drawn as %q", filepath.Base(capture), width, x.whole, x.s)
						}
						break
					}
				}
			}
			if subjects == 0 {
				t.Fatalf("%s at %d px: no subject drawn", filepath.Base(capture), width)
			}
		}
	}
}

// A rerun's list replaces the one shown (#73): shorter, the cursor's finding gone, or empty, no key
// or click may act on a row that has gone; only reordered, with a filter or not, the cursor stays
// on its finding.
func TestFindingsRerunCursor(t *testing.T) {
	last := func(t *testing.T) (*harness, *Findings) {
		h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
		h.v.focus = PaneFindings
		h.frame()
		h.press(key.NameEnd, key.ModShortcut)
		if p.t.cursor != 6 {
			t.Fatalf("the cursor is on row %d, want the last, 6", p.t.cursor)
		}
		return h, p
	}
	t.Run("shorter", func(t *testing.T) {
		h, p := last(t)
		standIn(t, h.v.capture, standInFindings(t, h.v.capture)[:2])
		h.frame()
		if len(p.shown) != 2 || p.t.cursor != 0 {
			t.Fatalf("%d rows, the cursor on %d", len(p.shown), p.t.cursor)
		}
	})
	t.Run("empty", func(t *testing.T) {
		h, p := last(t)
		pt := findingAt(t, h, p, 1)
		standIn(t, h.v.capture, nil)
		h.frame()
		h.press(key.NameReturn, 0)
		h.press("C", key.ModShortcut)
		h.press(key.NameF10, key.ModShift)
		h.rightClick(pt)
		if h.v.menu.open || h.v.selectedFinding() != nil {
			t.Fatal("a finding that has gone was acted on")
		}
		standIn(t, h.v.capture, standInFindings(t, h.v.capture))
		h.frame()
		if len(p.shown) != 7 {
			t.Fatalf("%d rows once findings came again", len(p.shown))
		}
	})
	t.Run("reordered", func(t *testing.T) {
		h, p := last(t)
		h.press(key.NameHome, key.ModShortcut)
		for range 2 {
			h.press(key.NameDownArrow, 0)
		}
		was := *p.row(p.t.cursor).f
		fs := standInFindings(t, h.v.capture)
		for i := range fs { // its grade now the lowest, the others' the highest: another row
			fs[i].Grade = engine.GradeHigh
			if sameFinding(&fs[i], &was) {
				fs[i].Grade = engine.GradeLow
			}
		}
		slices.Reverse(fs)
		standIn(t, h.v.capture, fs)
		h.frame()
		if got := p.row(p.t.cursor).f; !sameFinding(got, &was) || p.t.cursor == 2 {
			t.Fatalf("the cursor went from %v to %v, row %d", was.Kind, got.Kind, p.t.cursor)
		}
	})
	// With "Matching filter" on, a new list's marks are all false until they are worked out.
	t.Run("marks to come", func(t *testing.T) {
		h, p := last(t)
		f, err := engine.ParseFilter("udp")
		if err != nil {
			t.Fatal(err)
		}
		h.v.setFilter(f)
		h.waitFilter()
		h.press(key.NameHome, key.ModShortcut)
		h.press(key.NameDownArrow, 0)
		was := p.row(1).f
		p.matching.Value = true
		p.choose(make([]bool, 7))
		if len(p.shown) != 1 {
			t.Fatalf("%d rows before the marks came, want the context finding's", len(p.shown))
		}
		p.choose([]bool{true, true, true, true, true, true, false})
		if got := p.row(p.t.cursor).f; got != was {
			t.Fatalf("the cursor went from %v to %v", was.Kind, got.Kind)
		}
	})
}

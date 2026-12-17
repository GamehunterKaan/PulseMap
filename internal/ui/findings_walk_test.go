package ui

import (
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/widget"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Hand check 1 of the Findings window (M3 track C), automated: the window's own frame and event
// path, as cmd/pulsemap drives it, with real detection and real wording. It runs on pmgen's
// net-small in the gate and, when PULSEMAP_CHECK_CAPTURE names one, on a capture outside the
// repo (the Neris capture). PULSEMAP_CHECK_PNG names a folder for a picture of each step.
func TestFindingsWalkthrough(t *testing.T) {
	t.Run("net-small", func(t *testing.T) { walkFindings(t, "../../testdata/net-small.pcapng") })
	t.Run("PULSEMAP_CHECK_CAPTURE", func(t *testing.T) {
		path := os.Getenv("PULSEMAP_CHECK_CAPTURE")
		if path == "" {
			t.Skip("PULSEMAP_CHECK_CAPTURE names no capture")
		}
		walkFindings(t, path)
	})
}

func walkFindings(t *testing.T, path string) {
	// 1. Placement: a layout saved before Findings existed gets it above Details, 60/40; Reset
	// layout gives the default.
	dir := t.TempDir()
	m2 := newDock()
	m2.Close(PaneFindings)
	b, _ := json.Marshal(layoutFile{Version: prefsVersion, Dock: m2.Root, Closed: []PaneKind{}})
	if err := os.WriteFile(filepath.Join(dir, layoutName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	v.UseConfigDir(dir)
	h := &harness{t: t, v: v, size: image.Pt(1920, 1116)}
	shot := walkPictures(t, h, path)
	h.frame()
	if got := str(v.dock.Root); got != defaultStr {
		t.Fatalf("an M2 layout became %s\nwant %s", got, defaultStr)
	}
	v.dock.Close(PaneFindings)
	h.frame()
	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("reset layout")
	h.press(key.NameReturn, 0)
	if got := str(v.dock.Root); got != defaultStr {
		t.Fatalf("Reset layout gave %s", got)
	}
	shot("01-layout")

	// 2. Open: detection runs once indexing ends; every finding gets a worded row, strongest first.
	if err := v.Open(path); err != nil {
		t.Fatal(err)
	}
	v.capture.Wait()
	p := v.panes[PaneFindings].(*Findings)
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(10 * time.Millisecond) {
		h.frame()
		list, _, st := v.capture.Findings()
		if st.Phase == engine.FindingsDone && p.rows != nil && sameList(p.rows.list, list) {
			break
		}
		if st.Phase == engine.FindingsFailed || time.Now().After(deadline) {
			t.Fatalf("detection: phase %v (%v), worded %v", st.Phase, st.Err, p.rows != nil)
		}
	}
	v.playing, v.started = false, true
	v.seek(v.capture.Span().Start)
	v.graph.settle(v.capture)
	h.frame()
	c := v.capture
	list, _, _ := c.Findings()
	if len(list) == 0 || len(p.shown) != len(list) {
		t.Fatalf("%d findings, %d rows shown", len(list), len(p.shown))
	}
	top := engine.GradeLow
	for i := range list {
		if !list[i].Kind.Context() {
			top = max(top, list[i].Grade)
		}
	}
	if f := p.row(0).f; f.Grade != top || f.Kind.Context() {
		t.Fatalf("first row %s grade %d, the strongest is %d", detect.KindTitle(f.Kind), f.Grade, top)
	}
	checkRings(t, h, func(*engine.Finding) bool { return true })
	t.Logf("%s: %d findings, strongest grade %d", filepath.Base(path), len(list), top)
	shot("02-open")

	// 3. Pick: search for the strongest endpoint finding and click it; its subject is selected
	// and ringed, the playhead goes to its start and the Timeline tints its span.
	ti := slices.IndexFunc(list, func(f engine.Finding) bool {
		return !f.Kind.Context() && f.Grade == top && len(f.Subject.Endpoints) > 0
	})
	if ti < 0 {
		t.Fatal("no endpoint finding of the strongest grade")
	}
	target := &list[ti]
	ep := target.Subject.Endpoints[0]
	addr := c.Endpoints()[ep].Addr
	h.press("F", key.ModShortcut|key.ModShift) // the caret to the search field
	query := strings.ToLower(detect.KindTitle(target.Kind)) + " " + addr.String()
	h.typeInto(&p.search, query)
	if p.search.Text() != query {
		t.Fatalf("typed %q into the search field, it holds %q", query, p.search.Text())
	}
	r := slices.IndexFunc(p.shown, func(i int) bool { return p.rows.rows[i].f == target })
	if r < 0 {
		t.Fatalf("%q doesn't find the target", query)
	}
	h.click(findingAt(t, h, p, r), 0)
	if f := v.selectedFinding(); f != target {
		t.Fatalf("selected %v, want %s %s", f, detect.KindTitle(target.Kind), addr)
	}
	if !v.sel.has(selEndpoints, uint32(ep)) || v.sel.n != len(target.Subject.Endpoints) {
		t.Fatalf("selection %d endpoints, has the subject %v", v.sel.n, v.sel.has(selEndpoints, uint32(ep)))
	}
	if v.playhead != target.Spans[0].Start {
		t.Fatalf("playhead %v, the finding starts at %v", v.playhead, target.Spans[0].Start)
	}
	if g := v.graph.ringGrades(); g[v.graph.cut.nodeOf(ep)] != top {
		t.Fatalf("the subject's node ringed %d, want %d", g[v.graph.cut.nodeOf(ep)], top)
	}
	shot("03-pick")

	// 4. Search: an address finds at least every finding about it; a subnet exactly those with an
	// address in it; a kind's title every finding of that kind. Escape leaves the field and
	// Ctrl+Shift+F comes back to it.
	search := func(q string) []int {
		t.Helper()
		h.press("F", key.ModShortcut|key.ModShift) // the caret to the search field
		p.search.SetText("")
		h.typeInto(&p.search, q)
		if p.search.Text() != q {
			t.Fatalf("typed %q into the search field, it holds %q", q, p.search.Text())
		}
		return slices.Clone(p.shown)
	}
	about := func(pf netip.Prefix) (n int) {
		for i := range p.rows.rows {
			if slices.ContainsFunc(subjectAddrs(c, p.rows.rows[i].f), pf.Contains) {
				n++
			}
		}
		return n
	}
	if got, want := len(search(addr.String())), about(netip.PrefixFrom(addr, addr.BitLen())); got < want || want == 0 || got == len(list) && want < len(list) {
		t.Fatalf("%s: %d rows, %d findings are about it", addr, got, want)
	}
	shot("04a-search-address")
	cidr := netip.PrefixFrom(addr, min(16, addr.BitLen())).Masked()
	if got, want := len(search(cidr.String())), about(cidr); got != want || want == 0 {
		t.Fatalf("%s: %d rows, want %d", cidr, got, want)
	}
	shot("04b-search-subnet")
	title := detect.KindTitle(target.Kind)
	shown := search(strings.ToLower(title))
	if len(shown) == len(list) && kindCount(list, target.Kind) < len(list) {
		t.Fatalf("%q narrowed nothing", title)
	}
	for i := range p.rows.rows {
		if p.rows.rows[i].f.Kind == target.Kind && !slices.Contains(shown, i) {
			t.Fatalf("%q misses a %s finding", title, title)
		}
	}
	shot("04c-search-kind")
	h.press(key.NameEscape, 0)
	if p.typing(h.focusCtx()) {
		t.Fatal("Escape left the caret in the search field")
	}
	h.press("F", key.ModShortcut|key.ModShift)
	if !p.typing(h.focusCtx()) {
		t.Fatal("Ctrl+Shift+F didn't give the search field the caret")
	}
	p.search.SetText("")
	h.press(key.NameEscape, 0)
	h.frame()
	if len(p.shown) != len(list) {
		t.Fatalf("an empty search shows %d of %d", len(p.shown), len(list))
	}

	// 5. Strength and kinds, from their buttons; the rings and the Timeline's marks follow (D203).
	h.clickPane(p.controlAt[0].Add(image.Pt(12, 12)))
	h.chooseEntry("    high")
	for _, i := range p.shown {
		if p.rows.rows[i].f.Grade != engine.GradeHigh {
			t.Fatal("a weaker finding shows with Strength: high")
		}
	}
	checkRings(t, h, func(f *engine.Finding) bool { return f.Grade == engine.GradeHigh })
	shot("05a-strength-high")
	h.clickPane(p.controlAt[0].Add(image.Pt(12, 12)))
	h.chooseEntry("    any")
	counts := map[engine.FindingKind]int{}
	for i := range list {
		counts[list[i].Kind]++
	}
	most := target.Kind
	for k, n := range counts {
		if n > counts[most] || n == counts[most] && k < most {
			most = k
		}
	}
	h.clickPane(p.controlAt[1].Add(image.Pt(12, 12)))
	h.chooseEntry("✓ " + detect.KindTitle(most))
	if !v.menu.open {
		t.Fatal("the kinds checklist closed after a tick")
	}
	if len(p.shown) != len(list)-counts[most] {
		t.Fatalf("%s hidden: %d shown, want %d", detect.KindTitle(most), len(p.shown), len(list)-counts[most])
	}
	checkRings(t, h, func(f *engine.Finding) bool { return f.Kind != most })
	checkMarks(t, h)
	shot("05b-kind-hidden")
	h.press(key.NameEscape, 0)
	h.clickPane(p.controlAt[1].Add(image.Pt(12, 12)))
	h.chooseEntry("Show every kind")
	h.press(key.NameEscape, 0)
	if len(p.shown) != len(list) || v.menu.open {
		t.Fatalf("every kind: %d shown, menu open %v", len(p.shown), v.menu.open)
	}

	// 6. The toggles: "Matching filter" keeps the findings with packets in the filter; "In window"
	// those that meet the window, zoomed in by the wheel.
	h.press("F", key.ModShortcut)
	h.typeFilter("host " + addr.String())
	h.press(key.NameReturn, 0)
	h.waitFilter()
	h.clickPane(p.controlAt[3].Add(image.Pt(6, 12)))
	if !p.matching.Value {
		t.Fatal("the Matching filter toggle didn't tick")
	}
	var marks []bool
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		h.frame()
		var l []engine.Finding
		l, marks, _ = v.view().Findings()
		if sameList(l, list) && len(marks) == len(list) && slices.Equal(marks, p.shownMark) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the filter's marks never came")
		}
	}
	want := 0
	for i := range list {
		if marks[i] || list[i].Kind.Context() {
			want++
		}
	}
	if len(p.shown) != want || !slices.ContainsFunc(p.shown, func(i int) bool { return p.rows.rows[i].f == target }) {
		t.Fatalf("matching host %s: %d shown, want %d, target shown %v", addr, len(p.shown), want,
			slices.ContainsFunc(p.shown, func(i int) bool { return p.rows.rows[i].f == target }))
	}
	shot("06a-matching-filter")
	h.clickPane(p.controlAt[3].Add(image.Pt(6, 12)))
	h.press("F", key.ModShortcut)
	v.filterBar.editor.SetText("")
	h.press(key.NameReturn, 0) // Enter on an empty field clears the filter
	h.frame()
	if v.filter != nil || p.matching.Value {
		t.Fatalf("filter %v, matching %v", v.filter, p.matching.Value)
	}
	_, act := timelineAreas(t, h)
	h.wheel(float32(act.Min.X+act.Dx()/4), float32(act.Min.Y+act.Dy()/2), 0, -120*6, 0)
	win := v.window()
	if span := c.Span(); win.End-win.Start >= (span.End-span.Start)/2 {
		t.Fatalf("the wheel didn't zoom: window %v of %v", win, span)
	}
	h.clickPane(p.controlAt[2].Add(image.Pt(6, 12)))
	want = 0
	for i := range list {
		if inWindow(list[i].Spans, win) {
			want++
		}
	}
	if !p.inWindow.Value || len(p.shown) != want || want == 0 {
		t.Fatalf("in window: ticked %v, %d shown, want %d of %d", p.inWindow.Value, len(p.shown), want, len(list))
	}
	t.Logf("in window %v: %d of %d findings", win, want, len(list))
	shot("06b-in-window")
	h.clickPane(p.controlAt[2].Add(image.Pt(6, 12)))
	v.wholeCapture()
	h.frame()

	// 7. The command list holds every Findings control.
	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("findings")
	var titles []string
	for _, i := range v.palette.rows {
		titles = append(titles, v.commands[i].title)
	}
	for _, want := range []string{"Search findings", "Findings strength…", "Findings kinds…",
		"Findings in window only (on or off)", "Findings matching filter only (on or off)",
		"Sort findings by strength", "Sort findings by time", "Sort findings by kind"} {
		if !slices.Contains(titles, want) {
			t.Fatalf("the command list for \"findings\" lacks %q: %q", want, titles)
		}
	}
	shot("07-commands")
	h.press(key.NameEscape, 0)
	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("findings strength…")
	h.press(key.NameReturn, 0)
	if !v.menu.open || !slices.Contains(v.menu.titles(), "✓ any") {
		t.Fatalf("Findings strength… opened %v %q", v.menu.open, v.menu.titles())
	}
	h.press(key.NameEscape, 0)

	// 8. Sort by time from the footer: earliest first, context findings last.
	h.clickPane(p.sortAt.Add(image.Pt(10, 8)))
	h.chooseEntry("    Sort by time")
	var last time.Duration
	for n, i := range p.shown {
		f := p.rows.rows[i].f
		if f.Kind.Context() {
			continue
		}
		if s := f.Spans[0].Start; s < last {
			t.Fatalf("by time: row %d starts at %v, before %v", n, s, last)
		} else {
			last = s
		}
	}
	shot("08-sort-time")
	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("sort findings by strength")
	h.press(key.NameReturn, 0)

	// 9. Keys and menus: ↓ ↓ Enter picks the third row (the last, with fewer); Ctrl+C copies it; a
	// right-click picks a row without moving the playhead and its menu copies it.
	h.click(findingAt(t, h, p, p.t.top), 0) // a visible row: the pane has the keys
	h.press(key.NameHome, key.ModShortcut)
	n := min(2, len(p.shown)-1)
	for range n {
		h.press(key.NameDownArrow, 0)
	}
	h.press(key.NameReturn, 0)
	third := p.row(n)
	if v.selectedFinding() != third.f || v.playhead != third.f.Spans[0].Start && !third.f.Kind.Context() {
		t.Fatalf("↓×%d Enter: selected %p, row %d is %s (%p); cursor %d top %d; playhead %v",
			n, v.selectedFinding(), n, third.title, third.f, p.t.cursor, p.t.top, v.playhead)
	}
	h.press("C", key.ModShortcut)
	if _, got, _ := h.r.WriteClipboard(); string(got) != third.text() {
		t.Fatalf("Ctrl+C copied %q, want %q", got, third.text())
	}
	before := v.playhead
	rr := min(4, len(p.shown)-1)
	h.rightClick(findingAt(t, h, p, rr))
	if !v.menu.open || v.selectedFinding() != p.row(rr).f || v.playhead != before || !slices.Contains(v.menu.titles(), "Copy") {
		t.Fatalf("right-click: menu %v %q, selected row %v, playhead moved %v", v.menu.open, v.menu.titles(),
			v.selectedFinding() == p.row(rr).f, v.playhead != before)
	}
	shot("09-menu")
	h.chooseEntry("Copy")
	if _, got, _ := h.r.WriteClipboard(); string(got) != p.row(rr).text() {
		t.Fatalf("the menu copied %q", got)
	}

	// 10. The light theme: the findings' colour is crimson.
	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("theme: light")
	h.press(key.NameReturn, 0)
	h.click(findingAt(t, h, p, p.t.top), 0)
	if v.th.Finding != rgb(0xc8283c) {
		t.Fatalf("light theme: findings in %v", v.th.Finding)
	}
	shot("10-light")
}

// kindCount is how many findings of list are of kind k.
func kindCount(list []engine.Finding, k engine.FindingKind) (n int) {
	for i := range list {
		if list[i].Kind == k {
			n++
		}
	}
	return n
}

// walkPictures returns what writes a picture of a step to PULSEMAP_CHECK_PNG, if set.
func walkPictures(t *testing.T, h *harness, capture string) func(step string) {
	out := os.Getenv("PULSEMAP_CHECK_PNG")
	name := strings.TrimSuffix(filepath.Base(capture), filepath.Ext(capture))
	return func(step string) {
		if out == "" {
			return
		}
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(out, fmt.Sprintf("%s-%s.png", name, step)))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, h.screenshot()); err != nil {
			t.Fatal(err)
		}
	}
}

// checkRings checks every node's ring against the findings shows lets through: the strongest
// grade among those whose subject holds one of its endpoints (D192(2), D203).
func checkRings(t *testing.T, h *harness, shows func(*engine.Finding) bool) {
	t.Helper()
	h.frame()
	g, c := &h.v.graph, h.v.capture
	list, _, _ := c.Findings()
	want := map[int32]engine.Grade{}
	for i := range list {
		f := &list[i]
		if f.Kind.Context() || !shows(f) {
			continue
		}
		for _, e := range subjectEndpoints(c, f) {
			if n := g.cut.nodeOf(e); n >= 0 {
				want[n] = max(want[n], f.Grade)
			}
		}
	}
	for n, gr := range g.ringGrades() {
		if gr != want[int32(n)] {
			t.Fatalf("node %d ringed %d, want %d", n, gr, want[int32(n)])
		}
	}
}

func subjectEndpoints(c *engine.Capture, f *engine.Finding) []engine.EndpointID {
	eps := slices.Clone(f.Subject.Endpoints)
	for _, id := range f.Subject.Conversations {
		eps = append(eps, c.Conversations()[id].A, c.Conversations()[id].B)
	}
	for _, id := range f.Subject.Flows {
		eps = append(eps, c.Flows()[id].A, c.Flows()[id].B)
	}
	return eps
}

func subjectAddrs(c *engine.Capture, f *engine.Finding) []netip.Addr {
	var out []netip.Addr
	for _, e := range subjectEndpoints(c, f) {
		out = append(out, c.Endpoints()[e].Addr)
	}
	return out
}

// typeInto types s at the end of ed, which has the caret.
func (h *harness) typeInto(ed *widget.Editor, s string) {
	for _, r := range s {
		n := ed.Len()
		h.r.Queue(key.EditEvent{Range: key.Range{Start: n, End: n}, Text: string(r)})
		h.frame()
	}
	h.frame()
}

// clickPane clicks at a point local to the Findings pane.
func (h *harness) clickPane(pt image.Point) {
	h.t.Helper()
	at := findingsRect(h.t, h).Min.Add(pt)
	h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
}

// focusCtx is a context that reads the router's keyboard focus.
func (h *harness) focusCtx() layout.Context {
	gtx := h.gtx()
	gtx.Source = h.r.Source()
	return gtx
}

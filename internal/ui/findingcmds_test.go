package ui

import (
	"image"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// pickKind picks the first shown finding for which want holds, failing when none does.
func pickKind(t *testing.T, h *harness, p *Findings, want func(f *engine.Finding) bool) *engine.Finding {
	t.Helper()
	for r := range p.shown {
		if f := p.row(r).f; want(f) {
			p.pick(r, true)
			h.frame()
			if p.s.selectedFinding() == nil {
				t.Fatalf("%s picked but not the selected finding", p.row(r).title)
			}
			return p.s.selectedFinding()
		}
	}
	t.Fatalf("no finding to pick among %d", len(p.shown))
	return nil
}

// "Filter to this finding" (D191(8)): it puts `finding <kind> and host A and host B` in the filter field
// and applies it, as if typed; the view then holds the finding's flows, and only flows of
// findings of that kind, so others of that kind on those hosts show too. Not on a context
// finding, which has no flows.
func TestFilterToFinding(t *testing.T) {
	h, p := detected(t, caseFile(t, "scan"))
	f := pickKind(t, h, p, func(f *engine.Finding) bool {
		return f.Kind.String() == "scan.port" && len(f.Subject.Conversations) > 0 && f.More == 0
	})
	want := findingFilter(h.v.capture, f, nil)
	if !strings.HasPrefix(want, "finding scan.port and host ") || strings.Count(want, " and host ") != 2 { // a conversation's two ends
		t.Fatalf("filter %q", want)
	}
	kind := f.Kind
	mine := slices.Clone(f.Flows)
	h.run("Filter to this finding")
	h.waitFilter()
	if h.v.filter == nil || h.v.filter.String() != want || h.v.filterBar.editor.Text() != want {
		t.Fatalf("filter %v, field %q, want %q", h.v.filter, h.v.filterBar.editor.Text(), want)
	}
	if a, b := h.v.filterBar.editor.Selection(); a != 0 || b != 0 {
		t.Fatalf("the caret at %d-%d: the field doesn't show the filter from its start", a, b)
	}
	ofKind := map[engine.FlowID]bool{}
	list, _, _ := h.v.capture.Findings()
	for _, g := range list {
		if g.Kind == kind {
			for _, id := range g.Flows {
				ofKind[id] = true
			}
		}
	}
	shown := map[engine.FlowID]bool{}
	for _, fa := range h.v.fview.FlowActivity(h.v.fview.Span()) {
		shown[fa.Flow] = true
		if !ofKind[fa.Flow] {
			t.Fatalf("flow %d shown, in no %s finding", fa.Flow, kind)
		}
	}
	for _, id := range mine {
		if !shown[id] {
			t.Fatalf("the finding's flow %d isn't shown (%d shown)", id, len(shown))
		}
	}

	// A context finding offers no filter.
	for r := range p.shown {
		if g := p.row(r).f; g.Kind.Context() {
			p.pick(r, true)
			h.frame()
			for i := range h.v.commands {
				if h.v.commands[i].title == "Filter to this finding" && h.v.commands[i].available() {
					t.Fatalf("%s offers a filter", p.row(r).title)
				}
			}
			break
		}
	}
}

// findingFilter names one host plainly, a conversation's two ends both, several endpoints in
// brackets, the kind alone past a filter's 32 terms (D38) or with no subject, and a watch rule's
// finding by the rule's own filter.
func TestFindingFilterHosts(t *testing.T) {
	h, _ := detected(t, caseFile(t, "scan"))
	c := h.v.capture
	k := kindOf(t, "scan.sweep")
	eps := func(n int) []engine.EndpointID {
		var ids []engine.EndpointID
		for i := range min(n, len(c.Endpoints())) {
			ids = append(ids, engine.EndpointID(i))
		}
		return ids
	}
	f := &engine.Finding{Kind: k, Flows: []engine.FlowID{0}}
	if got := findingFilter(c, f, nil); got != "finding scan.sweep" {
		t.Fatalf("no subject: %q", got)
	}
	f.Subject.Endpoints = eps(2)
	got := findingFilter(c, f, nil)
	if !strings.HasPrefix(got, "finding scan.sweep and (host ") || strings.Count(got, " or ") != 1 {
		t.Fatalf("two hosts: %q", got)
	}
	if _, err := engine.ParseFilter(got); err != nil {
		t.Fatalf("%q: %v", got, err)
	}
	f.Subject = engine.Selection{Conversations: []engine.ConversationID{0}}
	conv := c.Conversations()[0]
	if got := findingFilter(c, f, nil); got != "finding scan.sweep and host "+c.Endpoints()[conv.A].Addr.String()+" and host "+c.Endpoints()[conv.B].Addr.String() {
		t.Fatalf("a conversation: %q", got)
	}
	watch := &engine.Finding{Kind: kindOf(t, "watch"), Rule: 1, Flows: []engine.FlowID{0}}
	rules := []detect.WatchRule{{Name: "a", Filter: "tcp"}, {Name: "b", Filter: "udp port 53"}}
	if got := findingFilter(c, watch, rules); got != "udp port 53" {
		t.Fatalf("a watch rule's: %q", got)
	}
	if got := findingFilter(c, watch, rules[:1]); got != "" {
		t.Fatalf("a rule no longer served: %q", got)
	}
	f.Subject = engine.Selection{}
	if len(c.Endpoints()) > findingFilterHosts {
		f.Subject.Endpoints = eps(findingFilterHosts)
		if _, err := engine.ParseFilter(findingFilter(c, f, nil)); err != nil {
			t.Fatalf("%d hosts: %v", findingFilterHosts, err)
		}
		f.Subject.Endpoints = eps(findingFilterHosts + 1)
		if got := findingFilter(c, f, nil); got != "finding scan.sweep" {
			t.Fatalf("%d hosts: %q", findingFilterHosts+1, got)
		}
	}
}

// "Copy Wireshark filter" (D191(1)) copies a MAC finding's ARP frames as a Wireshark filter, and
// is offered only for a finding that has them.
func TestCopyWiresharkFilter(t *testing.T) {
	if got := wiresharkFrames([]uint64{3, 5, 12}); got != "frame.number in {3 5 12}" {
		t.Fatalf("%q", got)
	}
	h, p := detected(t, arpOnly(t))
	f := pickKind(t, h, p, func(f *engine.Finding) bool { return len(f.Frames) > 0 })
	h.run("Copy Wireshark filter")
	var text string
	for deadline := time.Now().Add(5 * time.Second); text == ""; {
		if time.Now().After(deadline) {
			t.Fatal("never reached the clipboard")
		}
		h.frame()
		if _, b, ok := h.r.WriteClipboard(); ok {
			text = string(b)
		}
	}
	if text != wiresharkFrames(f.Frames) {
		t.Fatalf("clipboard %q, want %q", text, wiresharkFrames(f.Frames))
	}
	// From the command list with Findings behind Detection settings in its stack (D207): copied
	// all the same, through the window.
	h.v.dock.Show(PaneSettings)
	h.frame()
	if r := h.v.dock.Root; r.stackOf(PaneSettings) != r.stackOf(PaneFindings) {
		t.Fatal("the settings aren't tabbed with Findings")
	}
	h.r.WriteClipboard() // read and forget the first copy
	h.run("Copy Wireshark filter")
	h.frame()
	if _, b, ok := h.r.WriteClipboard(); !ok || string(b) != text {
		t.Fatalf("with Findings behind: clipboard %q (%v)", b, ok)
	}

	h2, p2 := detected(t, caseFile(t, "scan"))
	pickKind(t, h2, p2, func(f *engine.Finding) bool { return len(f.Frames) == 0 })
	for i := range h2.v.commands {
		if h2.v.commands[i].title == "Copy Wireshark filter" && h2.v.commands[i].available() {
			t.Fatal("offered for a finding with no ARP frames")
		}
	}
}

// Export from a MAC finding with an IP endpoint writes its ARP frames besides the endpoint's
// packets (D191(1)); the same endpoint selected otherwise writes no ARP frame; a MAC finding with
// no subject exports its ARP frames alone, as "Export selected packets…".
func TestExportFindingFrames(t *testing.T) {
	h, p := detected(t, caseFile(t, "mac"))
	f := pickKind(t, h, p, func(f *engine.Finding) bool { return len(f.Frames) > 0 && len(f.Subject.Endpoints) > 0 })
	dst := filepath.Join(t.TempDir(), "out.pcap")
	h.v.hooks.pickSave = func(uintptr, string) (string, error) { return dst, nil }
	ip := shownPackets(h)
	h.run("Export selected packets…")
	h.waitExport()
	c, err := engine.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	st := c.Stats()
	if st.IP != ip || st.NonIP == 0 || st.NonIP > int64(len(f.Frames)) {
		t.Fatalf("%d IP packets (%d shown) and %d others; the finding has %d ARP frames (bar %q)", st.IP, ip, st.NonIP, len(f.Frames), h.v.notice.text)
	}
	c.Close()

	h.v.selectOnly(selEndpoints, uint32(f.Subject.Endpoints[0]))
	h.frame()
	if st := exported(t, h, dst, "Export selected packets…"); st.IP != ip || st.NonIP != 0 {
		t.Fatalf("the endpoint alone: %d IP packets, %d others", st.IP, st.NonIP)
	}

	for _, capture := range []string{arpOnly(t), arpBesideIP(t)} { // with no IP packet too
		h, p = detected(t, capture)
		dst = filepath.Join(t.TempDir(), "arp.pcap")
		h.v.hooks.pickSave = func(uintptr, string) (string, error) { return dst, nil }
		f = pickKind(t, h, p, func(f *engine.Finding) bool { return len(f.Frames) > 0 && len(f.Subject.Endpoints) == 0 })
		for i := range h.v.commands {
			if h.v.commands[i].title == "Export shown packets…" && h.v.commands[i].available() {
				t.Fatal(`"Export shown packets…" offered while the frames are what is selected`)
			}
		}
		if st := exported(t, h, dst, "Export selected packets…"); st.IP != 0 || st.NonIP == 0 || st.NonIP > int64(len(f.Frames)) {
			t.Fatalf("frames alone: %d IP packets, %d others of %d frames", st.IP, st.NonIP, len(f.Frames))
		}
	}
}

// exported runs the export command title to dst and reads back what was written.
func exported(t *testing.T, h *harness, dst, title string) engine.Stats {
	t.Helper()
	h.run(title)
	h.waitExport()
	c, err := engine.Open(dst)
	if err != nil {
		t.Fatalf("%v (bar %q)", err, h.v.notice.text)
	}
	defer c.Close()
	c.Wait()
	return c.Stats()
}

// While detection reruns, a `finding` filter in effect says "updating…" in the filter field
// (D197(1)); text typed and not yet applied says so instead; another filter says nothing.
func TestFilterUpdating(t *testing.T) {
	h, _ := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	v, f := h.v, &h.v.filterBar
	apply := func(s string) {
		f.setText(s)
		v.applyFilter()
		h.waitFilter()
	}
	apply("finding scan")
	if got := f.hint(v, f.pending(v)); got != "" {
		t.Fatalf("findings done: %q", got)
	}
	v.capture.ExpectFindings()
	h.frame()
	if got := f.hint(v, f.pending(v)); got != "updating…" {
		t.Fatalf("a rerun: %q", got)
	}
	f.setText("finding scan and")
	if got := f.hint(v, f.pending(v)); got != "" || f.err == nil {
		t.Fatalf("a fault, with its \"!\": hint %q", got)
	}
	f.setText("finding scan and tcp")
	if got := f.hint(v, f.pending(v)); got == "updating…" || got == "" {
		t.Fatalf("typed, not applied: %q", got)
	}
	apply("tcp")
	if got := f.hint(v, f.pending(v)); got != "" {
		t.Fatalf("no finding term: %q", got)
	}
}

// A finding's right-click menu holds the finding commands that apply: "Filter to this finding"
// for one with flows, "Copy Wireshark filter" for one with ARP frames. One with no subject still
// opens its menu: with ARP frames, the export commands too, which export those frames.
func TestFindingMenuCommands(t *testing.T) {
	h, p := detected(t, caseFile(t, "scan"))
	h.rightClick(findingAt(t, h, p, 0))
	got := h.v.menu.titles()
	if !slices.Contains(got, "Filter to this finding") || slices.Contains(got, "Copy Wireshark filter") || !slices.Contains(got, "Export selected packets…") {
		t.Fatalf("%s: %q", p.row(0).title, got)
	}
	h.press(key.NameEscape, 0)

	h, p = detected(t, arpOnly(t))
	r := -1
	for i := range p.shown {
		if f := p.row(i).f; len(f.Frames) > 0 && len(f.Subject.Endpoints) == 0 {
			r = i
			break
		}
	}
	if r < 0 {
		t.Fatal("no MAC finding without a subject")
	}
	h.rightClick(findingAt(t, h, p, r))
	got = h.v.menu.titles()
	want := []string{"Copy Wireshark filter", "Export selected packets…", "Export without decryption secrets…", "Open in Wireshark", "Copy"}
	if !h.v.menu.open || !slices.Equal(got, want) {
		t.Fatalf("%s: menu %v %q, want %q", p.row(r).title, h.v.menu.open, got, want)
	}
}

// Findings not kept in the index cache (C8) are said in the footer only when the cache is in use:
// opened uncached, the bar already says so. Through a cache they are kept, and nothing is said.
func TestFindingsNotKept(t *testing.T) {
	const said = "not saved: detection runs again next time"
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	_, _, st := h.v.capture.Findings()
	if !st.NotKept || strings.Contains(p.footNote(st), said) {
		t.Fatalf("uncached: not kept %v, footer %q", st.NotKept, p.footNote(st))
	}
	p.cached = func() bool { return true }
	if !strings.Contains(p.footNote(st), said) {
		t.Fatalf("cached, not kept: footer %q", p.footNote(st))
	}

	dir := t.TempDir() // made first, so removed after the view closes
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	v.UseCacheDir(dir)
	if err := v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	h = &harness{t: t, v: v, size: image.Pt(1280, 800)}
	p = v.panes[PaneFindings].(*Findings)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		h.frame()
		var list []engine.Finding
		if list, _, st = v.capture.Findings(); st.Phase == engine.FindingsDone && !st.NotKept && p.rows != nil && sameList(p.rows.list, list) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("through the cache: phase %v, not kept %v", st.Phase, st.NotKept)
		}
	}
	if !p.cached() || strings.Contains(p.footNote(st), said) {
		t.Fatalf("kept: cached %v, footer %q", p.cached(), p.footNote(st))
	}
}

// Filtering to a two-endpoint finding and clearing the filter fit the Graph to its endpoints again,
// even once the user has zoomed or panned (#41). With PULSEMAP_CHECK_CAPTURE it runs on that
// capture too; PULSEMAP_CHECK_PNG takes a picture of each state.
func TestFilterRefitsGraph(t *testing.T) {
	captures := []string{caseFile(t, "scan")}
	if c := os.Getenv("PULSEMAP_CHECK_CAPTURE"); c != "" {
		captures = append(captures, c)
	}
	for _, capture := range captures {
		h, p := detected(t, capture)
		g := &h.v.graph
		pics := walkPictures(t, h, capture)
		now := time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC) // after the harness's frames: easing needs time to pass
		frames := func(n int) {
			for range n {
				now = now.Add(16 * time.Millisecond)
				h.frameAt(now)
			}
		}
		// settle draws frames until the view has fitted and every drawn endpoint lies in the pane.
		settle := func(state string, want func(drawn int) bool) int {
			t.Helper()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				frames(1)
				drawn, out := graphInPane(g)
				if out == 0 && want(drawn) && !g.manual && math.Abs(float64(g.scale/g.fitScale-1)) < 0.01 {
					pics("refit-" + state)
					return drawn
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s, %s: %d of %d drawn endpoints outside the pane (scale %.1f, fitted %.1f)",
						filepath.Base(capture), state, out, drawn, g.scale, g.fitScale)
				}
			}
		}
		zoomAway := func() {
			t.Helper()
			g.zoomAt(f32.Pt(20, 20), 3)
			g.pan(0.4, 0.3)
			frames(5)
			if _, out := graphInPane(g); out == 0 {
				t.Fatal("zoomed and panned, yet every endpoint is in the pane: the check would prove nothing")
			}
		}

		pickKind(t, h, p, func(f *engine.Finding) bool { // first: its frame is dated before these
			return len(f.Subject.Conversations) == 1 && findingFilter(h.v.capture, f, nil) != ""
		})
		settle("start", func(n int) bool { return n > 2 })
		zoomAway()
		for i := range h.v.commands { // not h.run: its frame is dated before these
			if h.v.commands[i].title == "Filter to this finding" {
				h.v.commands[i].run()
			}
		}
		for deadline := time.Now().Add(10 * time.Second); h.v.filter == nil || !h.v.fview.Progress().Done; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the filter never applied")
			}
			frames(1)
		}
		settle("filtered", func(n int) bool { return n == 2 })
		zoomAway()
		h.v.clearFilter()
		settle("cleared", func(n int) bool { return n > 2 })
	}
}

// graphInPane counts the Graph's drawn nodes, and those of them outside its pane.
func graphInPane(g *Graph) (drawn, out int) {
	for i := range g.scr {
		if !g.visible(int32(i)) {
			continue
		}
		drawn++
		if p := g.scr[i]; p.X < 0 || p.Y < 0 || p.X > float32(g.size.X) || p.Y > float32(g.size.Y) {
			out++
		}
	}
	return drawn, out
}

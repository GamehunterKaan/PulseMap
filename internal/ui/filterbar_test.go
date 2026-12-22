package ui

import (
	"image"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// typeFilter types s at the end of the filter field, which has the caret.
func (h *harness) typeFilter(s string) {
	for _, r := range s {
		n := h.v.filterBar.editor.Len()
		h.r.Queue(key.EditEvent{Range: key.Range{Start: n, End: n}, Text: string(r)})
		h.frame()
	}
	h.frame()
}

// waitFilter waits for the filter's pass to catch up, then draws a frame.
func (h *harness) waitFilter() {
	h.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !h.v.fview.Progress().Done; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			h.t.Fatal("the filter's pass never caught up")
		}
	}
	h.frame()
}

// The filter bar (D120, S6): Ctrl+F gives it the caret, it takes Space, each keystroke parses,
// Enter applies only a valid filter, every pane's counts then go through it, ↑ recalls, Enter on
// an empty field clears, and Escape leaves the field without clearing the selection.
func TestFilterBar(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	all := h.v.capture.Activity(h.v.capture.Span(), 1)[0].Packets
	h.press("F", key.ModShortcut)
	h.press(key.NameSpace, 0)
	h.typeFilter("tcp and host 10.0.0")
	if h.v.playing {
		t.Fatal("Space toggled playback while the filter field had the caret")
	}
	f := &h.v.filterBar
	if f.err == nil || f.err.Pos != len("tcp and host ") {
		t.Fatalf("error %+v for %q", f.err, f.editor.Text())
	}
	h.press(key.NameReturn, 0)
	if h.v.filter != nil {
		t.Fatal("Enter applied a filter that doesn't parse")
	}
	h.typeFilter(".1")
	if f.err != nil {
		t.Fatalf("still an error: %+v", f.err)
	}
	h.press(key.NameReturn, 0)
	if h.v.filter == nil || h.v.filter.String() != "tcp and host 10.0.0.1" || h.v.view() == h.v.capture.View {
		t.Fatal("Enter didn't apply the filter")
	}
	fv := h.v.fview
	h.press(key.NameReturn, 0)
	if h.v.fview != fv {
		t.Fatal("Enter on the filter in effect started another pass")
	}
	h.waitFilter()
	h.frame()
	want := h.v.view().Activity(h.v.capture.Span(), 1)[0].Packets
	var got int64
	for _, fa := range h.v.totals().flows {
		got += fa.Packets
	}
	if want == 0 || want >= all || got != want || h.v.totals().filter != h.v.filter {
		t.Fatalf("filtered: %d packets in the shared count, %d in the view, %d in all", got, want, all)
	}

	// Escape leaves the field; the selection stays, and Space plays again.
	h.v.selectOnly(selEndpoints, 0)
	h.press(key.NameEscape, 0)
	if h.v.filterBar.typing(layout.Context{Source: h.r.Source()}) || h.v.sel.count() != 1 {
		t.Fatalf("Escape in the field: typing %v, %d selected", h.v.filterBar.typing(layout.Context{Source: h.r.Source()}), h.v.sel.count())
	}
	h.press(key.NameSpace, 0)
	if !h.v.playing {
		t.Fatal("Space doesn't play once the field is left")
	}
	h.v.playing = false

	// Clearing the text and pressing Enter clears the filter; ↑ brings it back.
	h.press("F", key.ModShortcut)
	h.v.filterBar.setText("")
	h.press(key.NameReturn, 0)
	if h.v.filter != nil || h.v.view() != h.v.capture.View {
		t.Fatal("Enter on an empty field didn't clear the filter")
	}
	h.press(key.NameUpArrow, 0)
	if got := f.editor.Text(); got != "tcp and host 10.0.0.1" {
		t.Fatalf("↑ recalled %q", got)
	}
	h.press(key.NameReturn, 0)
	h.run("Clear filter")
	if h.v.filter != nil || f.editor.Text() != "" {
		t.Fatal("Clear filter")
	}
}

// Headless render check: the filter field with an error, its token underlined and the message
// below; and with a filter in effect.
func TestRenderFilterBar(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.press("F", key.ModShortcut)
			h.typeFilter("tcp and hots 10.0.0.1")
			checkGraphRender(t, "filter_error", p, h.screenshot())
			h.v.filterBar.setText("udp")
			h.press(key.NameReturn, 0)
			h.waitFilter()
			h.press(key.NameEscape, 0)
			checkGraphRender(t, "filter_applied", p, h.screenshot())
		})
	}
}

// "Filter to selection" (D89(5)): the expression matches exactly the selection's packets, a
// whole subnet is one net term, and a selection past 32 terms leaves the filter alone and says why.
func TestFilterToSelection(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	all := h.v.totals()
	eps, convs, flows := h.v.capture.Endpoints(), h.v.capture.Conversations(), h.v.capture.Flows()
	run := func(k selKind, ids ...uint32) string {
		t.Helper()
		h.v.clearFilter()
		h.v.selectOnly(k, ids...)
		h.run("Filter to selection")
		if h.v.fview == nil {
			t.Fatalf("no filter for %v: note %q", ids, h.v.filterBar.note)
		}
		h.waitFilter()
		for range 100 {
			if tot := h.v.totals(); tot != nil && tot.filter == h.v.filter && tot.done {
				break
			}
			h.frame()
			time.Sleep(time.Millisecond)
		}
		return h.v.filter.String()
	}
	sum := func(fa []engine.FlowActivity) (n int64) {
		for _, a := range fa {
			n += a.Packets
		}
		return n
	}

	// Endpoints: the busiest alone.
	busy := all.endpoints[0]
	for _, e := range all.endpoints {
		if e.Packets > busy.Packets {
			busy = e
		}
	}
	if expr := run(selEndpoints, uint32(busy.Endpoint)); expr != "host "+eps[busy.Endpoint].Addr.String() {
		t.Errorf("one endpoint: %q", expr)
	}
	if got := sum(h.v.totals().flows); got != busy.Packets {
		t.Errorf("one endpoint: %d packets, want %d", got, busy.Packets)
	}

	// Endpoints: a whole IPv6 subnet is one net term.
	var v6 []uint32
	for _, e := range eps {
		if e.Addr.Is6() {
			v6 = append(v6, uint32(e.ID))
		}
	}
	if expr := run(selEndpoints, v6...); expr != "net "+prefixOf(eps[v6[0]].Addr) {
		t.Errorf("a subnet: %q", expr)
	}

	// Conversations and flows: exactly the selected ones, with their packets.
	cs := []uint32{uint32(all.convs[0].Conv), uint32(all.convs[3].Conv)}
	run(selConversations, cs...)
	if got := h.v.totals().convs; len(got) != 2 || uint32(got[0].Conv) != cs[0] || uint32(got[1].Conv) != cs[1] ||
		got[0].Packets != all.convs[0].Packets || got[1].Packets != all.convs[3].Packets {
		t.Errorf("two conversations: %+v", got)
	}
	var fs []uint32
	want := map[engine.FlowID]int64{}
	for _, a := range all.flows {
		if f := flows[a.Flow]; f.Proto != engine.ProtoOther && (f.APort != 0 || f.Proto == engine.ProtoICMP) && len(fs) < 4 {
			fs = append(fs, uint32(a.Flow))
			want[a.Flow] = a.Packets
		}
	}
	run(selFlows, fs...)
	got := h.v.totals().flows
	if len(got) != len(fs) {
		t.Fatalf("%d flows: %+v", len(fs), got)
	}
	for _, a := range got {
		if want[a.Flow] != a.Packets {
			t.Errorf("flow %d: %d packets, want %d", a.Flow, a.Packets, want[a.Flow])
		}
	}

	// Too many terms: 17 conversations need 34.
	h.v.clearFilter()
	var many []uint32
	for _, c := range convs[:17] {
		many = append(many, uint32(c.ID))
	}
	h.v.selectOnly(selConversations, many...)
	h.run("Filter to selection")
	if h.v.filter != nil || h.v.filterBar.note != "Can't filter to the selection: it needs 34 terms and a filter holds at most 32" {
		t.Errorf("17 conversations: filter %v, note %q", h.v.filter, h.v.filterBar.note)
	}
	h.press("F", key.ModShortcut)
	h.typeFilter("u")
	if h.v.filterBar.note != "" {
		t.Error("the note outlived an edit")
	}
}

// A filter that matches nothing says so in the Timeline and the bar, a window with no match says
// that, and a replaced filter's view is released.
func TestFilterEmptyResult(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	apply := func(expr string) *engine.View {
		t.Helper()
		h.v.filterBar.setText(expr)
		h.v.applyFilter()
		h.waitFilter()
		return h.v.fview
	}
	tl := h.v.panes[PaneTimeline].(*Timeline)

	// A host in the capture: bars, and its count in the bar.
	host := h.v.capture.Endpoints()[h.v.totals().endpoints[0].Endpoint].Addr.String()
	first := apply("host " + host)
	n, ok := h.v.matched()
	want := first.Activity(h.v.capture.Span(), 1)[0].Packets
	if !ok || n != want || n == 0 || tl.emptyNote() != "" {
		t.Fatalf("host %s: matched %d %v, want %d; note %q", host, n, ok, want, tl.emptyNote())
	}

	// A window where it has no packets.
	span := h.v.capture.Span()
	b := first.Activity(span, 2000)
	gap := slices.Index(b, engine.Bucket{})
	if gap < 0 {
		t.Fatal("no gap in the host's activity")
	}
	step := (span.End - span.Start) / 2000
	h.v.setWindow(engine.Window{Start: span.Start + time.Duration(gap)*step, End: span.Start + time.Duration(gap+1)*step})
	h.frame()
	if got := tl.emptyNote(); got != "No matching packets in the window" {
		t.Errorf("an empty window: %q", got)
	}
	h.v.wholeCapture()

	// Nothing matches: the Timeline says what, the bar says 0, the first filter's pass stopped.
	apply("tcp and host 192.0.2.99")
	h.frame()
	if n, ok := h.v.matched(); !ok || n != 0 {
		t.Errorf("no match: matched %d %v", n, ok)
	}
	if got := tl.emptyNote(); got != "No packets match tcp and host 192.0.2.99" {
		t.Errorf("no match: %q", got)
	}
	if got := first.Activity(span, 1)[0].Packets; got != 0 {
		t.Errorf("the replaced view still answers %d packets: not released", got)
	}
}

func TestRenderFilterEmpty(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.v.filterBar.setText("tcp and host 192.0.2.99")
			h.v.applyFilter()
			h.waitFilter()
			h.frame()
			checkRender(t, "filter_empty", p, h.screenshot())
		})
	}
}

// typingPane is a pane whose own text field has the caret while on is set.
type typingPane struct {
	*Details
	on bool
}

func (p *typingPane) typing(layout.Context) bool { return p.on }
func (p *typingPane) fieldAt(image.Point) bool   { return false }

// A pane's own text field pauses the window's shortcuts while it has the caret, as the filter
// field does, but only while the pane is open.
func TestPaneTypingPausesShortcuts(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	tp := &typingPane{Details: h.v.panes[PaneDetails].(*Details), on: true}
	h.v.panes[PaneDetails] = tp
	h.v.dock.Show(PaneDetails)
	h.frame()
	h.press(key.NameSpace, 0)
	if h.v.playing {
		t.Fatal("Space played while a pane's field had the caret")
	}
	tp.on = false
	h.frame() // a key goes by the last frame's filters
	h.press(key.NameSpace, 0)
	if !h.v.playing {
		t.Fatal("Space didn't play once the field let go")
	}
	h.press(key.NameSpace, 0)
	tp.on = true
	h.v.dock.Close(PaneDetails)
	h.frame()
	h.press(key.NameSpace, 0)
	if !h.v.playing {
		t.Fatal("a closed pane's field paused the shortcuts")
	}
}

// Text typed but not applied says so (D135): a hint in the field and no applied border, until
// Enter; an emptied field says Enter clears; an error or the filter in effect shows no hint.
func TestFilterPending(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	f := &h.v.filterBar
	check := func(want string) {
		t.Helper()
		if got := f.pending(h.v); got != want {
			t.Fatalf("text %q, filter %v: hint %q, want %q", f.editor.Text(), h.v.filter, got, want)
		}
	}
	check("")
	h.press("F", key.ModShortcut)
	h.typeFilter("udp")
	check("Enter to apply") // the product owner's case: typed, not applied
	h.press(key.NameEscape, 0)
	check("Enter to apply") // still said with the caret gone
	h.press("F", key.ModShortcut)
	h.press(key.NameReturn, 0)
	h.waitFilter()
	check("")
	f.setText("  udp ")
	check("")
	f.setText("udp and port 53")
	check("Enter to apply")
	f.setText("udp and")
	check("") // an error says its own thing
	f.setText("")
	check("Enter to clear")
	h.v.applyFilter()
	check("")
	if h.v.filter != nil {
		t.Fatal("Enter on an empty field left a filter")
	}
}

func TestRenderFilterPending(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.v.filterBar.setText("udp")
			h.frame()
			checkGraphRender(t, "filter_pending", p, h.screenshot())
		})
	}
}

// A conversation or an ICMP flow of an address with itself (a loopback capture) is filtered to, and
// excluded, exactly (#97): "host a and host a" is every packet of a.
func TestFilterToAnAddressWithItself(t *testing.T) {
	h := newHarness(t, DarkPalette, udpCapture(t, [2]string{"127.0.0.1", "127.0.0.1"}, [2]string{"127.0.0.1", "127.0.0.53"}, [2]string{"127.0.0.53", "127.0.0.1"}), image.Pt(1280, 640), 0)
	for _, c := range h.v.capture.Conversations() {
		if c.A == c.B {
			h.v.selectOnly(selConversations, uint32(c.ID))
		}
	}
	for _, c := range []struct {
		command string
		want    int64
	}{{"Filter to selection", 1}, {"Exclude from filter", 2}} {
		h.v.clearFilter()
		h.run(c.command)
		h.waitFilter()
		if n, ok := h.v.matched(); !ok || n != c.want {
			t.Errorf("%s: %q matches %d packets (%v), want %d", c.command, h.v.filter, n, ok, c.want)
		}
	}

	var sel selection
	sel.kind = selFlows
	sel.ids.set(0)
	eps := []engine.Endpoint{{Addr: netip.MustParseAddr("127.0.0.1")}}
	if expr, err := selectionFilter(&sel, eps, nil, []engine.Flow{{Proto: engine.ProtoICMP}}); err != nil || expr != "src host 127.0.0.1 and dst host 127.0.0.1 and icmp" {
		t.Errorf("an ICMP flow with itself: %q, %v", expr, err)
	}
}

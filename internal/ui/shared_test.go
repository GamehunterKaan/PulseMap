package ui

import (
	"context"
	"image"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// openShared opens a capture into a shared state and indexes it fully.
func openShared(t *testing.T, path string) *shared {
	t.Helper()
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Wait()
	s := &shared{}
	s.resetShared()
	s.capture = c
	return s
}

// settled refreshes until the count running, if any, has arrived.
func (s *shared) settled(t *testing.T, now time.Time) {
	t.Helper()
	s.refreshShared(now)
	for deadline := time.Now().Add(10 * time.Second); s.scan.running; {
		if time.Now().After(deadline) {
			t.Fatal("the count never arrived")
		}
		time.Sleep(time.Millisecond)
		s.refreshShared(now)
	}
}

func TestSelectionModel(t *testing.T) {
	var s shared
	gen := s.sel.gen
	moved := func() bool { g := gen; gen = s.sel.gen; return g != gen }

	s.selectOnly(selEndpoints, 3, 5)
	if s.sel.kind != selEndpoints || s.sel.count() != 2 || !s.sel.has(selEndpoints, 5) || !moved() {
		t.Fatalf("select: %+v", s.sel)
	}
	if s.sel.has(selFlows, 5) {
		t.Fatal("an endpoint ID counted as a flow")
	}
	s.toggleSelected(selEndpoints, 3) // Ctrl+click takes it out
	s.toggleSelected(selEndpoints, 9) // and adds
	if s.sel.count() != 2 || s.sel.has(selEndpoints, 3) || !s.sel.has(selEndpoints, 9) || !moved() {
		t.Fatalf("toggle: %+v", s.sel)
	}
	s.addToSelection(selEndpoints, 9, 200) // a range; 9 is already in
	var got []uint32
	s.sel.each(func(id uint32) { got = append(got, id) })
	if len(got) != 3 || got[0] != 5 || got[1] != 9 || got[2] != 200 || s.sel.count() != 3 {
		t.Fatalf("add: %v", got)
	}
	s.toggleSelected(selFlows, 7) // another kind replaces
	if s.sel.kind != selFlows || s.sel.count() != 1 || s.sel.has(selEndpoints, 5) {
		t.Fatalf("another kind: %+v", s.sel)
	}
	s.toggleSelected(selFlows, 7)
	if s.sel.kind != selNone || s.sel.count() != 0 {
		t.Fatalf("last one out: %+v", s.sel)
	}
	s.selectOnly(selConversations, 1)
	moved()
	s.clearSelection()
	if s.sel.kind != selNone || s.sel.count() != 0 || !moved() {
		t.Fatalf("clear: %+v", s.sel)
	}
	s.clearSelection()
	if moved() {
		t.Fatal("clearing an empty selection moved it")
	}
}

func TestSharedWindow(t *testing.T) {
	var none shared
	if none.window() != (engine.Window{}) || none.view() != nil {
		t.Fatal("no capture: want an empty window and no view")
	}
	s := openShared(t, "../../testdata/small.pcap")
	span := s.capture.Span()
	if s.window() != span || s.view() != s.capture.View {
		t.Fatalf("window %v, want the capture's span %v", s.window(), span)
	}
	mid := span.Start + (span.End-span.Start)/2
	s.setWindow(engine.Window{Start: mid, End: span.End + time.Hour}) // clamped
	if w := s.window(); w != (engine.Window{Start: mid, End: span.End}) {
		t.Fatalf("clamped window %v", w)
	}
	s.setWindow(engine.Window{Start: span.Start - time.Hour, End: span.End + time.Hour})
	if s.zoomed || s.window() != span {
		t.Fatal("a window covering the capture isn't the whole capture")
	}
	s.setWindow(engine.Window{Start: mid, End: span.End})
	s.wholeCapture()
	if s.window() != span {
		t.Fatal("wholeCapture")
	}
}

// The shared count equals the engine's own answers for the window, and a selection lights what
// carries its packets there (D89(3), E2.3a).
func TestSharedTotalsAndHighlight(t *testing.T) {
	s := openShared(t, "../../testdata/small.pcap")
	s.scan.still = true
	now := time.Unix(0, 0)
	check := func(w engine.Window) *windowTotals {
		t.Helper()
		tot := s.totals()
		if tot == nil || tot.window != w {
			t.Fatalf("totals for %v: %+v", w, tot)
		}
		want := s.capture.ConversationActivity(w)
		if len(want) == 0 || len(tot.convs) != len(want) {
			t.Fatalf("%d conversations, engine %d", len(tot.convs), len(want))
		}
		for i := range want {
			if tot.convs[i] != want[i] {
				t.Fatalf("conversation %d: %+v, engine %+v", i, tot.convs[i], want[i])
			}
			if c, ok := tot.conv(want[i].Conv); !ok || c != want[i] {
				t.Fatal("conv lookup")
			}
		}
		var pk, epPk int64
		for _, f := range tot.flows {
			pk += f.Packets
			if g, ok := tot.flow(f.Flow); !ok || g != f {
				t.Fatal("flow lookup")
			}
		}
		for _, e := range tot.endpoints {
			epPk += e.Packets
			if g, ok := tot.endpoint(e.Endpoint); !ok || g != e {
				t.Fatal("endpoint lookup")
			}
		}
		if pk != s.capture.Activity(w, 1)[0].Packets || epPk != 2*pk {
			t.Fatalf("flows hold %d packets, endpoints %d; the window %d", pk, epPk, s.capture.Activity(w, 1)[0].Packets)
		}
		return tot
	}
	s.refreshShared(now)
	tot := check(s.capture.Span())

	// Select the busiest endpoint: its conversations, flows and partners carry its packets.
	busiest := tot.endpoints[0]
	for _, e := range tot.endpoints {
		if e.Packets > busiest.Packets {
			busiest = e
		}
	}
	s.selectOnly(selEndpoints, uint32(busiest.Endpoint))
	if s.strength(selEndpoints, uint32(busiest.Endpoint)) != selected {
		t.Fatal("a selected endpoint isn't selected at once")
	}
	s.refreshShared(now)
	convs, flows := s.capture.Conversations(), s.capture.Flows()
	lit := 0
	for _, ca := range tot.convs {
		c := convs[ca.Conv]
		mine := c.A == busiest.Endpoint || c.B == busiest.Endpoint
		want := notSelected
		if mine {
			want, lit = carriesSelected, lit+1
		}
		if got := s.strength(selConversations, uint32(c.ID)); got != want {
			t.Fatalf("conversation %d: %d, want %d", c.ID, got, want)
		}
		other := c.A
		if other == busiest.Endpoint {
			other = c.B
		}
		if mine && s.strength(selEndpoints, uint32(other)) != carriesSelected {
			t.Fatalf("partner %d isn't lit", other)
		}
	}
	if lit == 0 || lit == len(tot.convs) {
		t.Fatalf("%d of %d conversations lit: the capture doesn't test the rule", lit, len(tot.convs))
	}
	for _, fa := range tot.flows {
		f := flows[fa.Flow]
		mine := f.A == busiest.Endpoint || f.B == busiest.Endpoint
		if got := s.strength(selFlows, uint32(f.ID)); (got == carriesSelected) != mine {
			t.Fatalf("flow %d: %d", f.ID, got)
		}
	}

	// A narrower window is counted again.
	span := s.capture.Span()
	w := engine.Window{Start: span.Start, End: span.Start + (span.End-span.Start)/3}
	s.setWindow(w)
	s.refreshShared(now)
	check(w)
	if s.strength(selEndpoints, uint32(busiest.Endpoint)) != selected {
		t.Fatal("the selection didn't survive a window change")
	}
	s.clearSelection()
	if s.strength(selEndpoints, uint32(busiest.Endpoint)) != notSelected {
		t.Fatal("cleared")
	}
}

// Off the frame: a new window is counted once it has been still for scanSettle, one count at a
// time, and the panes keep the last count meanwhile.
func TestSharedCountSettles(t *testing.T) {
	s := openShared(t, "../../testdata/small.pcap")
	t0 := time.Unix(1000, 0)
	s.settled(t, t0)
	first := s.totals()
	if first == nil || first.window != s.capture.Span() {
		t.Fatal("no first count")
	}
	span := s.capture.Span()
	w := engine.Window{Start: span.Start, End: span.Start + (span.End-span.Start)/2}
	s.setWindow(w)
	if at := s.refreshShared(t0); s.scan.running || at != t0.Add(scanSettle) || s.totals() != first {
		t.Fatalf("counted before the window settled: again at %v", at)
	}
	s.settled(t, t0.Add(scanSettle))
	if s.totals() == first || s.totals().window != w {
		t.Fatal("the settled window wasn't counted")
	}
	// Only the selection changes: the window isn't scanned again.
	tot := s.totals()
	s.selectOnly(selEndpoints, 0)
	s.settled(t, t0.Add(time.Second))
	if s.totals() != tot || s.derived.selGen != s.sel.gen {
		t.Fatal("a selection change rescanned, or wasn't worked out")
	}
	// A count made from tables read after the capture closed (empty) doesn't fail.
	in := deriveIn{ctx: context.Background(), c: s.capture, view: s.view(), window: w, kind: selEndpoints, ids: s.sel.ids.clone(), selGen: s.sel.gen}
	s.capture.Close()
	derive(in)
	in.totals = tot
	derive(in)

	// A new capture forgets it all.
	s.resetShared()
	if s.totals() != nil || s.sel.count() != 0 || s.zoomed {
		t.Fatal("reset")
	}
}

// Escape clears a selection, but not while a tab is being dragged (the drag's Escape).
func TestEscapeClearsSelection(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.v.selectOnly(selEndpoints, 0)
	h.frame()
	h.press(key.NameEscape, 0)
	if h.v.sel.count() != 0 {
		t.Fatal("Escape didn't clear the selection")
	}

	h.v.selectOnly(selEndpoints, 0)
	before := str(h.v.dock.Root)
	h.drag(tabCentre(t, h, PaneGraph), f32.Pt(700, 400), false)
	h.r.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	h.frame()
	h.pointer(pointer.Release, 700, 400)
	if got := str(h.v.dock.Root); got != before || h.v.sel.count() != 1 {
		t.Fatalf("Escape during a drag: layout %s, %d selected; want the drag cancelled and the selection kept", got, h.v.sel.count())
	}
}

// A count that finishes after its filter was replaced is dropped: its view was released, so it
// would show nothing.
func TestSharedDropsStaleCount(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	s := &h.v.shared
	before := s.derived
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	s.scan.running, s.scan.cancel = true, func() {}
	s.scan.out <- &derived{totals: &windowTotals{filter: f}}
	s.scan.still = false // no new count on the frame goroutine
	s.refreshShared(time.Now())
	if s.derived != before {
		t.Fatal("a count for another filter replaced the shown one")
	}
}

// A running count of an old filter is cancelled once the new one has settled, and dropped.
func TestSharedCancelsStaleCount(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	s := &h.v.shared
	before := s.derived
	cancelled := false
	s.scan.running, s.scan.cancel = true, func() { cancelled = true }
	s.scan.runWin, s.scan.runFilter = s.window(), nil
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	s.setFilter(f)
	now := time.Now()
	s.refreshShared(now) // sees the new filter
	s.refreshShared(now.Add(scanSettle / 2))
	if cancelled {
		t.Fatal("cancelled before the filter settled")
	}
	s.refreshShared(now.Add(scanSettle))
	if !cancelled {
		t.Fatal("the old filter's count wasn't cancelled once the new one settled")
	}
	s.scan.out <- nil // what a cancelled count sends
	s.scan.still = false
	s.refreshShared(now.Add(scanSettle))
	if s.derived != before || s.scan.running && s.scan.runFilter != f {
		t.Fatal("a cancelled count replaced the shown one")
	}
}

// A packet an address sends to itself is one packet of that endpoint, as it is of the conversation
// and the capture (D312).
func TestEndpointWithItselfCountedOnce(t *testing.T) {
	h := newHarness(t, DarkPalette, udpCapture(t, [2]string{"127.0.0.1", "127.0.0.1"}, [2]string{"127.0.0.1", "127.0.0.53"}, [2]string{"127.0.0.1", "127.0.0.1"}), image.Pt(800, 500), 0)
	for _, e := range h.v.totals().endpoints {
		addr, want := h.v.capture.Endpoints()[e.Endpoint].Addr.String(), int64(3)
		if addr == "127.0.0.53" {
			want = 1
		}
		if e.Packets != want {
			t.Errorf("%s: %d packets, want %d", addr, e.Packets, want)
		}
	}
}

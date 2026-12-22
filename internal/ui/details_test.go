package ui

import (
	"image"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// utcClock shows clock times in UTC for the test, so they don't depend on the machine's zone.
func utcClock(t *testing.T) {
	z := clockZone
	clockZone = time.UTC
	t.Cleanup(func() { clockZone = z })
}

// openDetails opens small.pcap with the Details pane shown.
func openDetails(t *testing.T, pal Palette, size image.Point) (*harness, *Details) {
	t.Helper()
	utcClock(t)
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock.Show(PaneDetails)
	h.frame()
	h.frame()
	return h, h.v.panes[PaneDetails].(*Details)
}

// line finds the first line with label, or heading text; ok false if there is none.
func (p *Details) line(label string) (detailLine, bool) {
	for _, l := range p.doc.lines {
		if l.label == label || l.head && l.text == label {
			return l, true
		}
	}
	return detailLine{}, false
}

func (p *Details) items() (out []detailLine) {
	for _, l := range p.doc.lines {
		if l.kind != selNone {
			out = append(out, l)
		}
	}
	return out
}

// detailsLineAt is the middle of line i in window coordinates.
func detailsLineAt(t *testing.T, h *harness, p *Details, i int) f32.Point {
	t.Helper()
	for _, dp := range h.v.dockUI.panes {
		if dp.kind == PaneDetails {
			r := dp.r.Add(image.Pt(0, dockTop))
			return f32.Pt(float32(r.Min.X+40), float32(r.Min.Y+(i-p.top)*int(detailsRowH)+int(detailsRowH)/2))
		}
	}
	t.Fatal("no Details pane drawn")
	return f32.Point{}
}

func TestDetailsCapture(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	if l, ok := p.line("Capture"); !ok || !l.head {
		t.Fatalf("nothing selected: %+v", p.doc.lines)
	}
	if l, _ := p.line("File"); l.text != "small.pcap" {
		t.Errorf("File %q", l.text)
	}
	if l, _ := p.line("Filter"); l.text != "none" {
		t.Errorf("Filter %q", l.text)
	}
	var packets, bytes int64
	for _, a := range h.v.totals().flows {
		packets, bytes = packets+a.Packets, bytes+a.Bytes
	}
	if l, _ := p.line("Traffic"); l.text != totals(packets, bytes) {
		t.Errorf("Traffic %q, want %q", l.text, totals(packets, bytes))
	}
	start := h.v.capture.Start()
	if l, _ := p.line("Starts"); l.text != clockText(start) || !strings.HasSuffix(l.text, "+00:00") {
		t.Errorf("Starts %q", l.text)
	}
	if l, _ := p.line("From"); !strings.HasPrefix(l.text, "0:00.000 · ") {
		t.Errorf("From %q", l.text)
	}

	// A filter is named, and the traffic is what it lets through.
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	h.v.capture.Wait()
	for range 50 {
		if h.frame(); h.v.view().Progress().Done && p.doc.tot != nil && p.doc.tot.filter == f {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if l, _ := p.line("Filter"); l.text != "udp" {
		t.Errorf("Filter %q after udp", l.text)
	}
}

func TestDetailsEndpointAndDrillDown(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	tot := h.v.totals()
	busy := tot.endpoints[0]
	for _, e := range tot.endpoints {
		if e.Packets > busy.Packets {
			busy = e
		}
	}
	h.v.selectOnly(selEndpoints, uint32(busy.Endpoint))
	h.frame()
	if l, _ := p.line("Address"); l.text != h.v.capture.Endpoints()[busy.Endpoint].Addr.String() {
		t.Fatalf("Address %q", l.text)
	}
	if l, _ := p.line("Shown"); l.text != totals(busy.Packets, busy.Bytes) {
		t.Errorf("Shown %q", l.text)
	}
	items := p.items()
	if len(items) == 0 || len(items) > detailsBusy {
		t.Fatalf("%d busiest conversations", len(items))
	}
	convs := h.v.capture.Conversations()
	last := int64(1 << 62)
	for _, it := range items {
		c := convs[it.id]
		a, _ := tot.conv(engine.ConversationID(it.id))
		if it.kind != selConversations || c.A != busy.Endpoint && c.B != busy.Endpoint || a.Packets > last {
			t.Fatalf("busiest conversations: %+v", items)
		}
		last = a.Packets
	}

	// A click on a conversation selects it; Details then shows it.
	first := slices.Index(p.doc.lines, items[0])
	h.click(detailsLineAt(t, h, p, first), 0)
	if !h.v.sel.has(selConversations, items[0].id) || h.v.sel.count() != 1 {
		t.Fatalf("click: selection %v", h.v.sel)
	}
	if _, ok := p.line("Conversation"); !ok {
		t.Fatalf("after the click: %+v", p.doc.lines)
	}
	if l, _ := p.line("Protocols"); l.text == "" {
		t.Error("no protocols")
	}
	ca, _ := tot.conv(engine.ConversationID(items[0].id))
	if l, _ := p.line("B → A"); l.text != totals(ca.FromB.Packets, ca.FromB.Bytes) || ca.FromA.Packets+ca.FromB.Packets != ca.Packets {
		t.Errorf("B → A %q", l.text)
	}
	for _, it := range p.items()[2:] {
		if it.kind != selFlows || h.v.capture.Flows()[it.id].Conv != engine.ConversationID(items[0].id) {
			t.Fatalf("busiest flows: %+v", p.items())
		}
	}

	// The keyboard: ↓ goes to the first item (A), Enter selects that endpoint.
	h.v.focus = PaneDetails
	h.press(key.NameDownArrow, 0)
	h.press(key.NameReturn, 0)
	c := convs[items[0].id]
	if !h.v.sel.has(selEndpoints, uint32(c.A)) {
		t.Fatalf("↓ Enter: selection %v", h.v.sel)
	}

	// Ctrl+C copies the pane as text.
	h.press("C", key.ModShortcut)
	h.frame()
	_, b, ok := h.r.WriteClipboard()
	if !ok || !strings.Contains(string(b), "Address\t"+h.v.capture.Endpoints()[c.A].Addr.String()+"\n") {
		t.Fatalf("copied %q", b)
	}
}

func TestDetailsFlow(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	fa := h.v.totals().flows[0]
	h.v.selectOnly(selFlows, uint32(fa.Flow))
	h.frame()
	f := h.v.capture.Flows()[fa.Flow]
	if l, _ := p.line("Protocol"); l.text != protoText(f) {
		t.Errorf("Protocol %q", l.text)
	}
	if l, _ := p.line("Conversation"); l.kind != selConversations || l.id != uint32(f.Conv) {
		t.Errorf("Conversation %+v", l)
	}
	if l, _ := p.line("Shown"); l.text != totals(fa.Packets, fa.Bytes) {
		t.Errorf("Shown %q", l.text)
	}
	if l, _ := p.line("A → B"); l.text != totals(fa.FromA.Packets, fa.FromA.Bytes) || fa.FromA.Packets+fa.FromB.Packets != fa.Packets {
		t.Errorf("A → B %q", l.text)
	}
	start := h.v.capture.Start()
	if l, _ := p.line("First seen"); l.text != timeText(start, fa.First, h.v.capture.Span()) {
		t.Errorf("First seen %q", l.text)
	}
	if l, _ := p.line("Last seen"); l.text != timeText(start, fa.Last, h.v.capture.Span()) || fa.Last < fa.First {
		t.Errorf("Last seen %q", l.text)
	}
}

func TestDetailsSeveral(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	tot := h.v.totals()
	convs := h.v.capture.Conversations()

	// Both ends of a conversation: its packets count once.
	c := convs[tot.convs[0].Conv]
	h.v.selectOnly(selEndpoints, uint32(c.A), uint32(c.B))
	h.frame()
	var want, sum ranked
	for _, a := range tot.convs {
		if x := convs[a.Conv]; x.A == c.A || x.B == c.A || x.A == c.B || x.B == c.B {
			want.packets, want.bytes = want.packets+a.Packets, want.bytes+a.Bytes
		}
	}
	for _, id := range []engine.EndpointID{c.A, c.B} {
		e, _ := tot.endpoint(id)
		sum.packets += e.Packets
	}
	if l, _ := p.line("2 endpoints selected"); !l.head {
		t.Fatalf("lines %+v", p.doc.lines)
	}
	if l, _ := p.line("Shown"); l.text != totals(want.packets, want.bytes) || want.packets >= sum.packets {
		t.Errorf("Shown %q, want %q (endpoints' sum %d)", l.text, totals(want.packets, want.bytes), sum.packets)
	}

	// A filter that hides one of them: Details says so (D89(4)).
	f, err := engine.ParseFilter("host " + h.v.capture.Endpoints()[c.A].Addr.String() + " and not host " + h.v.capture.Endpoints()[c.B].Addr.String())
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	for range 100 {
		if h.frame(); p.doc.tot != nil && p.doc.tot.filter == f && p.doc.tot.done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(p.text(), "1 of 2 have no packets in the window and filter.") {
		t.Errorf("hidden: %q", p.text())
	}
}

// A selection outrunning the tables (made before a reopen) falls back to the capture.
func TestDetailsStaleSelection(t *testing.T) {
	h, _ := openDetails(t, DarkPalette, image.Pt(1000, 800))
	var ids bitset
	ids.set(uint32(len(h.v.capture.Endpoints()) + 5))
	lines := buildDetails(detailsIn{tot: h.v.totals(), kind: selEndpoints, ids: ids, n: 1,
		eps: h.v.capture.Endpoints(), convs: h.v.capture.Conversations(), flows: h.v.capture.Flows(), start: h.v.capture.Start()})
	if len(lines) == 0 || lines[0].text != "Capture" {
		t.Fatalf("lines %+v", lines)
	}
}

func TestTimeText(t *testing.T) {
	utcClock(t)
	start := time.Date(2026, 3, 4, 10, 0, 59, 500_000_000, time.UTC)
	short := engine.Window{End: 10 * time.Minute}
	if s := timeText(start, 1500*time.Millisecond, short); s != "0:01.500 · 10:01:01.000 +00:00" {
		t.Errorf("timeText %q", s)
	}
	// An hour or longer: every offset of the capture h:mm:ss.mmm, short or long (D216).
	long := engine.Window{End: 4*time.Hour + 45*time.Minute + 6*time.Second}
	for d, want := range map[time.Duration]string{
		4*time.Minute + 3555*time.Millisecond: "0:04:03.555",
		long.End:                              "4:45:06.000",
		0:                                     "0:00:00.000",
	} {
		if s := formatOffset(d, long); s != want {
			t.Errorf("formatOffset(%v) on a 4:45 h capture = %q, want %q", d, s, want)
		}
	}
	if s := formatOffset(59*time.Minute+59*time.Second, short); s != "59:59.000" {
		t.Errorf("formatOffset on a short capture = %q", s)
	}
	// Before the capture's first packet, in one stamped out of order (D301).
	for _, c := range []struct {
		d    time.Duration
		span engine.Window
		want string
	}{
		{-5 * time.Second, engine.Window{Start: -5 * time.Second, End: time.Minute}, "-0:05.000"},
		{-61*time.Second - 7*time.Millisecond, engine.Window{Start: -2 * time.Minute}, "-1:01.007"},
		{-400 * time.Microsecond, engine.Window{Start: -time.Second}, "0:00.000"},
		{-5 * time.Second, engine.Window{Start: -5 * time.Second, End: time.Hour}, "-0:00:05.000"},
		{-90 * time.Minute, engine.Window{Start: -90 * time.Minute, End: time.Second}, "-1:30:00.000"}, // long by its start
		{5 * time.Second, engine.Window{Start: -90 * time.Minute, End: time.Minute}, "0:00:05.000"},
	} {
		if s := formatOffset(c.d, c.span); s != c.want {
			t.Errorf("formatOffset(%v) in %v = %q, want %q", c.d, c.span, s, c.want)
		}
	}
	clockZone = time.FixedZone("", 3*3600)
	if s := clockText(start); s != "2026-03-04 13:00:59.500 +03:00" {
		t.Errorf("clockText %q", s)
	}
}

// TestRenderDetails: one endpoint's summary, in the default layout's Details column.
func TestRenderDetails(t *testing.T) {
	for _, pal := range palettes {
		t.Run(pal.Name, func(t *testing.T) {
			utcClock(t)
			h := newHarness(t, pal, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
			h.v.dock = newDock()
			h.v.dock.Close(PaneFindings) // Details with its whole column, as M2 drew it
			h.frame()
			tot := h.v.totals()
			busy := tot.endpoints[0]
			for _, e := range tot.endpoints {
				if e.Packets > busy.Packets {
					busy = e
				}
			}
			h.v.selectOnly(selEndpoints, uint32(busy.Endpoint))
			h.frame()
			h.frame()
			checkGraphRender(t, "details_endpoint", pal, h.screenshot())
		})
	}
}

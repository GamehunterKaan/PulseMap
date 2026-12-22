package ui

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"image"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// openFlows opens small.pcap with the Flows pane in front.
func openFlows(t *testing.T, pal Palette, size image.Point) (*harness, *Flows) {
	t.Helper()
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock.Show(PaneFlows)
	h.frame()
	h.frame()
	p := h.v.panes[PaneFlows].(*Flows)
	if p.t.shown < 8 {
		t.Fatalf("only %d rows fit", p.t.shown)
	}
	return h, p
}

// flowsRect is the Flows pane's content in window coordinates.
func flowsRect(t *testing.T, h *harness) image.Rectangle {
	t.Helper()
	for _, p := range h.v.dockUI.panes {
		if p.kind == PaneFlows {
			return p.r.Add(image.Pt(0, dockTop))
		}
	}
	t.Fatal("no Flows pane drawn")
	return image.Rectangle{}
}

// rowAt is a point in row r (counted from the top shown) of the Flows table, in column col.
func rowAt(t *testing.T, h *harness, p *Flows, r, col int) f32.Point {
	t.Helper()
	fr := flowsRect(t, h)
	x := 0
	for _, c := range flowColumns[:col] {
		x += int(c.width)
	}
	return f32.Pt(float32(fr.Min.X+x+10), float32(fr.Min.Y+int(tableHeadH)+r*int(tableRowH)+int(tableRowH)/2))
}

// click presses and releases the primary button at pt with mods held.
func (h *harness) click(pt f32.Point, mods key.Modifiers) {
	for _, k := range []pointer.Kind{pointer.Press, pointer.Release} {
		h.r.Queue(pointer.Event{Kind: k, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: pt, Modifiers: mods})
		h.frame()
	}
	h.frame()
}

// flowCompare orders two rows of the shown order by column col, as the pane's sort should.
func flowCompare(p *Flows, col int, a, b engine.FlowActivity) int {
	fa, fb := p.flows[a.Flow], p.flows[b.Flow]
	switch col {
	case flowProto:
		return cmp.Compare(protoName[fa.Proto], protoName[fb.Proto])
	case flowA:
		return cmp.Or(p.eps[fa.A].Addr.Compare(p.eps[fb.A].Addr), cmp.Compare(fa.APort, fb.APort))
	case flowB:
		return cmp.Or(p.eps[fa.B].Addr.Compare(p.eps[fb.B].Addr), cmp.Compare(fa.BPort, fb.BPort))
	case flowPackets:
		return cmp.Compare(a.Packets, b.Packets)
	case flowFromA:
		return cmp.Compare(a.FromA.Packets, b.FromA.Packets)
	case flowFromB:
		return cmp.Compare(a.FromB.Packets, b.FromB.Packets)
	case flowResent, flowZeroWin, flowDupACK:
		na, _, _ := p.health.count(&fa, a.Flow, col)
		nb, _, _ := p.health.count(&fb, b.Flow, col)
		return cmp.Compare(na, nb)
	case flowFirst:
		return cmp.Compare(a.First, b.First)
	case flowDuration:
		return cmp.Compare(a.Last-a.First, b.Last-b.First)
	}
	return cmp.Compare(a.Bytes, b.Bytes)
}

func checkOrder(t *testing.T, p *Flows, col int, desc bool) {
	t.Helper()
	o := p.shown
	if o.col != col || o.desc != desc {
		t.Fatalf("shown sorted by %d desc=%v, want %d desc=%v", o.col, o.desc, col, desc)
	}
	for r := 1; r < len(o.order); r++ {
		a, b := p.row(r-1), p.row(r)
		c := flowCompare(p, col, a, b)
		if desc {
			c = -c
		}
		if c > 0 || c == 0 && a.Flow >= b.Flow {
			t.Fatalf("column %d desc=%v: row %d (%+v) before row %d (%+v)", col, desc, r-1, a, r, b)
		}
	}
}

// Every flow with packets in the window, once, most packets first (D89(6)).
func TestFlowsListsEveryFlow(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1000, 960))
	want := h.v.capture.FlowActivity(h.v.capture.Span())
	if len(want) == 0 || len(p.shown.order) != len(want) {
		t.Fatalf("%d rows, %d flows in the window", len(p.shown.order), len(want))
	}
	seen := map[engine.FlowID]bool{}
	for r := range p.shown.order {
		seen[p.row(r).Flow] = true
	}
	for _, fa := range want {
		if !seen[fa.Flow] {
			t.Fatalf("flow %d missing", fa.Flow)
		}
	}
	checkOrder(t, p, flowPackets, true)
	if c := p.cell(0, flowA); c == "" || p.cell(0, flowProto) == "" {
		t.Fatalf("row 0: %q", c)
	}
	// Packets each way add up and match the engine's; first seen and duration are the flow's
	// over the whole capture (D124).
	byID := map[engine.FlowID]engine.FlowActivity{}
	for _, fa := range want {
		byID[fa.Flow] = fa
	}
	lopsided := false
	for r := range p.shown.order {
		got, w := p.row(r), byID[p.row(r).Flow]
		if got.FromA.Packets+got.FromB.Packets != got.Packets || got.FromA != w.FromA || got.FromB != w.FromB ||
			got.First != w.First || got.Last != w.Last || got.First > got.Last || got.Last >= h.v.capture.Span().End {
			t.Fatalf("row %d: %+v, engine %+v", r, got, w)
		}
		lopsided = lopsided || got.FromA.Packets != got.FromB.Packets
	}
	if !lopsided {
		t.Fatal("no flow sends more one way than the other: the columns could be swapped unseen")
	}
	r := 0
	if p.cell(r, flowFromA) != strconv.FormatInt(p.row(r).FromA.Packets, 10) || p.cell(r, flowFirst) != formatOffset(p.row(r).First, h.v.capture.Span()) ||
		p.cell(r, flowDuration) != formatOffset(p.row(r).Last-p.row(r).First, h.v.capture.Span()) {
		t.Fatalf("row 0's cells: %q %q %q", p.cell(r, flowFromA), p.cell(r, flowFirst), p.cell(r, flowDuration))
	}
}

// A header click sorts by that column; a second click turns it round. Every column sorts.
func TestFlowsSort(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1000, 960))
	head := rowAt(t, h, p, 0, flowBytes)
	head.Y -= float32(tableRowH)
	h.click(head, 0)
	checkOrder(t, p, flowBytes, true)
	h.click(head, 0)
	checkOrder(t, p, flowBytes, false)
	for c := range flowColumns {
		for _, desc := range []bool{false, true} {
			p.sortCol, p.desc = c, desc
			h.frame()
			checkOrder(t, p, c, desc)
		}
	}
	if addrPort("2001:db8::1", 443) != "[2001:db8::1]:443" || addrPort("10.0.0.1", 0) != "10.0.0.1" {
		t.Fatal("addrPort")
	}
}

// A click selects a flow, Ctrl+click adds or removes, Shift+click takes a range, a click on
// empty space clears (D89(1)); the selected rows and their conversations are highlighted (D89(3)).
func TestFlowsClickSelects(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(2200, 900)) // wide enough for every column and space past them
	h.click(rowAt(t, h, p, 1, flowA), 0)
	f1 := uint32(p.row(1).Flow)
	if h.v.sel.kind != selFlows || h.v.sel.count() != 1 || !h.v.sel.has(selFlows, f1) {
		t.Fatalf("click: %+v", h.v.sel)
	}
	if h.v.strength(selFlows, f1) != selected || h.v.strength(selConversations, uint32(p.flows[f1].Conv)) != carriesSelected {
		t.Fatal("highlight")
	}
	h.click(rowAt(t, h, p, 3, flowA), key.ModShortcut)
	h.click(rowAt(t, h, p, 4, flowA), key.ModShortcut)
	h.click(rowAt(t, h, p, 3, flowA), key.ModShortcut)
	if h.v.sel.count() != 2 || h.v.sel.has(selFlows, uint32(p.row(3).Flow)) || !h.v.sel.has(selFlows, uint32(p.row(4).Flow)) {
		t.Fatalf("Ctrl+click: %d selected", h.v.sel.count())
	}
	h.click(rowAt(t, h, p, 1, flowA), 0)
	h.click(rowAt(t, h, p, 4, flowA), key.ModShift)
	if h.v.sel.count() != 4 {
		t.Fatalf("Shift+click rows 1–4: %d selected", h.v.sel.count())
	}
	fr := flowsRect(t, h)
	h.click(f32.Pt(float32(fr.Max.X-int(tableBarW)-5), float32(fr.Min.Y+40)), 0) // past the last column
	if h.v.sel.count() != 0 {
		t.Fatal("a click on empty space kept the selection")
	}
}

// The keyboard: the arrows, Page keys and Ctrl+Home/End move the cursor, Shift extends, Enter
// selects, Ctrl+C copies the selected rows; Home still rewinds window-wide.
func TestFlowsKeyboard(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1000, 960))
	h.v.focus = PaneFlows
	for range 3 {
		h.press(key.NameDownArrow, 0)
	}
	h.press(key.NameReturn, 0)
	if p.t.cursor != 3 || h.v.sel.count() != 1 || !h.v.sel.has(selFlows, uint32(p.row(3).Flow)) {
		t.Fatalf("cursor %d, %d selected", p.t.cursor, h.v.sel.count())
	}
	h.press(key.NameDownArrow, key.ModShift)
	h.press(key.NameDownArrow, key.ModShift)
	if h.v.sel.count() != 3 {
		t.Fatalf("Shift+↓ twice from row 3: %d selected", h.v.sel.count())
	}
	h.press("C", key.ModShortcut)
	var text string
	for deadline := time.Now().Add(5 * time.Second); text == ""; {
		if time.Now().After(deadline) {
			t.Fatal("Ctrl+C never reached the clipboard")
		}
		time.Sleep(time.Millisecond)
		h.frame()
		if _, b, ok := h.r.WriteClipboard(); ok {
			text = string(b)
		}
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 4 || lines[0]+"\n" != flowsCopyHeader || strings.Count(lines[1], "\t") != 11 || !strings.HasPrefix(lines[1], p.cell(3, flowProto)+"\t"+p.cell(3, flowA)+"\t") {
		t.Fatalf("copied %q", text)
	}
	h.press(key.NamePageDown, 0)
	if p.t.cursor != 5+p.t.page() {
		t.Fatalf("PageDown: cursor %d", p.t.cursor)
	}
	h.press(key.NameEnd, key.ModShortcut)
	if n := len(p.shown.order); p.t.cursor != n-1 || p.t.top != n-p.t.shown {
		t.Fatalf("Ctrl+End: cursor %d top %d of %d", p.t.cursor, p.t.top, n)
	}
	h.press(key.NameHome, key.ModShortcut)
	if p.t.cursor != 0 || p.t.top != 0 {
		t.Fatal("Ctrl+Home")
	}
	h.press(key.NameHome, 0)
	if h.v.playhead != h.v.capture.Span().Start {
		t.Fatal("Home didn't rewind with Flows focused")
	}
}

// The wheel scrolls, the thumb dragged to the bottom shows the last row exactly, and a new sort
// keeps the cursor on its flow.
func TestFlowsScroll(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1000, 960))
	mid := rowAt(t, h, p, 2, flowA)
	h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: mid, Scroll: f32.Pt(0, 120)})
	h.frame()
	if p.t.top != tableWheel {
		t.Fatalf("a wheel notch: top %d", p.t.top)
	}
	fr := flowsRect(t, h)
	th := p.t.thumb.Add(fr.Min)
	from := f32.Pt(float32(th.Min.X+th.Dx()/2), float32(th.Min.Y+2))
	h.drag(from, f32.Pt(from.X, float32(fr.Max.Y+50)), true)
	if n := len(p.shown.order); p.t.top != n-p.t.shown {
		t.Fatalf("thumb at the bottom: top %d, want %d", p.t.top, n-p.t.shown)
	}
	h.v.focus = PaneFlows
	h.press(key.NameHome, key.ModShortcut)
	for range 5 {
		h.press(key.NameDownArrow, 0)
	}
	keep := p.row(p.t.cursor).Flow
	p.sortBy(flowA)
	h.frame()
	if p.shown.col != flowA || p.row(p.t.cursor).Flow != keep {
		t.Fatal("the cursor left its flow when the order changed")
	}
	if p.t.cursor < p.t.top || p.t.cursor >= p.t.top+p.t.shown {
		t.Fatal("the cursor's row is out of view")
	}
}

// The cursor and the Shift anchor moved while a sort runs stay on the flows they are on when its
// order lands, the cursor's where it is on screen (#75).
func TestFlowsCursorMovedDuringSort(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1280, 1000))
	h.v.focus = PaneFlows
	h.frame()
	p.sortBy(flowBytes)
	p.sort(h.v.totals()) // at once in tests: held back as if it still ran
	o := <-p.sorted
	h.click(rowAt(t, h, p, 2, flowA), 0)
	h.click(rowAt(t, h, p, 5, flowA), key.ModShift)
	anchor, cursor := p.row(2).Flow, p.row(5).Flow
	if p.shown.col == flowBytes || p.t.cursor != 5 || p.t.anchor != 2 {
		t.Fatalf("while sorting: by column %d, cursor %d, anchor %d", p.shown.col, p.t.cursor, p.t.anchor)
	}
	p.sorted <- o
	h.frame()
	if p.shown.col != flowBytes {
		t.Fatal("the new order didn't land")
	}
	if got := p.row(p.t.cursor).Flow; got != cursor {
		t.Errorf("the cursor went from flow %d to %d", cursor, got)
	}
	if got := p.row(p.t.anchor).Flow; got != anchor {
		t.Errorf("the anchor went from flow %d to %d", anchor, got)
	}
	if p.t.cursor < p.t.top || p.t.cursor >= p.t.top+p.t.shown {
		t.Error("the cursor's row is out of view")
	}
}

// A flow first seen before the capture's first packet (SPEC 2.1) sorts before the others (#96).
func TestFlowsSortNegativeFirstSeen(t *testing.T) {
	fa := []engine.FlowActivity{{Flow: 0, First: 5}, {Flow: 1, First: -5}, {Flow: 2, First: 1}}
	for _, c := range []struct {
		desc bool
		want []uint32
	}{{false, []uint32{1, 2, 0}}, {true, []uint32{0, 2, 1}}} {
		if got := sortFlows(fa, make([]engine.Flow, 3), nil, nil, flowFirst, c.desc); !slices.Equal(got, c.want) {
			t.Errorf("first seen 5, -5, 1, descending %v: order %v, want %v", c.desc, got, c.want)
		}
	}
}

// Rows copied off the frame reach the clipboard with Flows behind another tab, and never over
// something copied after them; of two copies the later one counts (#96).
func TestFlowsCopyWhileHidden(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1280, 1000))
	made := make(chan struct{}, 8)
	p.wake = func() { made <- struct{}{} }
	copied := func() string {
		h.frame()
		_, b, _ := h.r.WriteClipboard()
		return string(b)
	}
	p.copyRows()
	h.v.dock.Show(PaneTimeline)
	<-made
	if got := copied(); !strings.HasPrefix(got, flowsCopyHeader) {
		t.Fatalf("with Flows hidden the clipboard got %q", got)
	}

	p.copyRows()
	<-made
	other := "something else"
	h.v.toClipboard = &other
	if got := copied(); got != other {
		t.Fatalf("copied last %q, the clipboard got %q", other, got)
	}
	h.v.dock.Show(PaneFlows)
	if got := copied(); got != "" && got != other {
		t.Fatalf("the rows copied before came over %q: %q", other, got)
	}

	p.copyRows() // the first flow's, not yet taken when the second's is asked for
	<-made
	p.t.cursor = 1
	p.copyRows()
	<-made
	f := p.flows[p.row(1).Flow]
	if got, want := copied(), "\t"+addrPort(p.eps[f.A].Addr.String(), f.APort)+"\t"; !strings.Contains(got, want) {
		t.Fatalf("the second copy, of %q, was dropped: %q", want, got)
	}
}

func TestRenderFlows(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			// The Flows pane in the main stack, where it has room.
			h := newHarness(t, pal, "../../testdata/small.pcap", image.Pt(1280, 640), 0.5)
			h.v.dock.Move(PaneFlows, h.v.dock.Root.stackOf(PaneGraph), ZoneCentre)
			h.frame()
			h.frame()
			p := h.v.panes[PaneFlows].(*Flows)
			h.click(rowAt(t, h, p, 1, flowA), 0)
			h.click(rowAt(t, h, p, 2, flowA), key.ModShortcut)
			h.v.focus = PaneFlows
			h.press(key.NameDownArrow, 0)
			h.press(key.NameDownArrow, 0)
			checkRender(t, "flows", pal, h.screenshot())
		})
	}
}

// The table scrolls sideways (D206, #40): in the default layout at 1280 px the Flows columns are
// wider than the pane, so a sideways bar shows; Shift+wheel (Gio gives it as Scroll.X) reaches
// the last column, header and cells together, with every text whole or shortened with "…"; the
// moved header still sorts by the column under the pointer, a row click still picks its row, and
// a click on the bar's track pages back.
func TestFlowsScrollSideways(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
	h.v.dock = newDock()
	h.v.dock.Show(PaneFlows)
	h.frame()
	h.frame()
	p := h.v.panes[PaneFlows].(*Flows)
	fr := flowsRect(t, h)
	shot := walkPictures(t, h, "flows-1280")
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	draw := func() {
		texts = texts[:0]
		h.frame()
	}
	header := func(title string) bool {
		for _, x := range texts {
			if x.whole == title && x.s == title {
				return true
			}
		}
		return false
	}
	draw()
	if p.t.colsW <= p.t.viewW || p.t.htrack.Empty() {
		t.Fatalf("columns %d wide in %d: want them wider, with a sideways bar (%v)", p.t.colsW, p.t.viewW, p.t.htrack)
	}
	if header("Duration") {
		t.Fatal("Duration shows before scrolling: the test no longer needs the scroll")
	}
	checkTexts(t, "unscrolled", texts)
	shot("01-left")

	mid := f32.Pt(float32(fr.Min.X+fr.Dx()/2), float32(fr.Min.Y+fr.Dy()/2))
	for n := 0; p.t.left < p.t.colsW-p.t.viewW; n++ {
		if n > 100 {
			t.Fatalf("Shift+wheel stuck at %d of %d", p.t.left, p.t.colsW-p.t.viewW)
		}
		h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: mid, Modifiers: key.ModShift, Scroll: f32.Pt(120, 0)})
		draw()
		checkTexts(t, fmt.Sprintf("scrolled %d", p.t.left), texts) // columns cut at the left edge too
	}
	top := p.t.top
	draw()
	if !header("Duration") || !header("First seen") || p.t.top != top {
		t.Fatalf("scrolled to the end: Duration %v, First seen %v, rows moved %d → %d", header("Duration"), header("First seen"), top, p.t.top)
	}
	checkTexts(t, "scrolled", texts)
	shot("02-right")

	// The last column's header sorts by it; a row click picks the row under it.
	last := fr.Min.X + p.t.viewW - 20
	h.click(f32.Pt(float32(last), float32(fr.Min.Y+int(tableHeadH)/2)), 0)
	h.frame()
	if p.sortCol != flowDuration {
		t.Fatalf("a click on the scrolled header sorted by column %d, want Duration", p.sortCol)
	}
	h.click(f32.Pt(float32(last), float32(fr.Min.Y+int(tableHeadH)+2*int(tableRowH)+5)), 0)
	if p.t.cursor != p.t.top+2 {
		t.Fatalf("a click on row 2 of the scrolled table put the cursor at %d (top %d)", p.t.cursor, p.t.top)
	}

	// A click on the track left of the thumb pages back, to the start.
	for n := 0; p.t.left > 0; n++ {
		if n > 10 {
			t.Fatalf("the track's clicks stuck at %d", p.t.left)
		}
		at := fr.Min.Add(image.Pt(p.t.htrack.Min.X+2, (p.t.htrack.Min.Y+p.t.htrack.Max.Y)/2))
		h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
	}
	draw()
	if !header("Protocol") {
		t.Fatal("back at the start, no Protocol header")
	}
}

// caseFile writes pmgen's case family fam (seed 1) as a pcap in a temp folder.
func caseFile(t *testing.T, fam string) string {
	t.Helper()
	cc, err := cases.Generate(fam, 1)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), fam+".pcap")
	fh, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	w := pcapgo.NewWriterNanos(fh)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := cc.Write(w); err != nil {
		t.Fatal(err)
	}
	return path
}

// The TCP-health columns (D206, D171): each TCP flow's counts over the whole capture, both ways
// summed, blank for other protocols; a sort by one made before the counts came is redone when
// they come; where the counts can't be trusted the TCP cells say "—" and the footer says why.
func TestFlowsHealthColumns(t *testing.T) {
	h := newHarness(t, DarkPalette, caseFile(t, "health"), image.Pt(2200, 900), 0.5)
	h.v.dock.Show(PaneFlows)
	h.frame()
	h.frame()
	p := h.v.panes[PaneFlows].(*Flows)
	facts := h.v.capture.FlowFacts()
	if facts == nil || !p.health.reliable {
		t.Fatalf("health case: facts %v, reliable %v", facts != nil, p.health.reliable)
	}
	cols := []int{flowResent, flowZeroWin, flowDupACK}
	some := [3]bool{}
	for r := range p.shown.order {
		fa := p.row(r)
		f := p.flows[fa.Flow]
		for i, col := range cols {
			want := ""
			if f.Proto == engine.ProtoTCP {
				var n int
				for _, d := range facts[fa.Flow].Health {
					n += int([]uint16{d.Resent, d.ZeroWindow, d.DupACK}[i])
				}
				want = strconv.Itoa(n)
				some[i] = some[i] || n > 0
			}
			if got := p.cell(r, col); got != want {
				t.Fatalf("row %d (%s) %s: %q, want %q", r, protoName[f.Proto], flowColumns[col].title, got, want)
			}
		}
	}
	if some != [3]bool{true, true, true} {
		t.Fatalf("the health case shows no count in some column: %v", some)
	}

	// Sorted by Resent before the counts came, then they come: the order is redone.
	real := p.health
	p.health, p.healthAt = &flowHealth{reliable: true}, h.v.capture.Changes()
	p.sortBy(flowResent)
	h.frame()
	if p.shown.col != flowResent || p.shown.health == real {
		t.Fatalf("sorted by %d with the real counts before they came", p.shown.col)
	}
	p.health, p.healthAt = nil, 0
	h.frame()
	h.frame()
	checkOrder(t, p, flowResent, true)
	if n, _, _ := p.health.count(&p.flows[p.row(0).Flow], p.row(0).Flow, flowResent); n == 0 {
		t.Fatal("sorted by Resent, the first row has none")
	}

	// Out of time order: the counts can't be trusted.
	h = newHarness(t, DarkPalette, caseFile(t, "context.out-of-order"), image.Pt(2200, 900), 0.5)
	h.v.dock.Show(PaneFlows)
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	h.frame()
	texts = texts[:0]
	h.frame()
	p = h.v.panes[PaneFlows].(*Flows)
	if p.health.reliable {
		t.Fatal("the out-of-order case's health counts were judged reliable")
	}
	tcp := 0
	for r := range p.shown.order {
		want := ""
		if p.flows[p.row(r).Flow].Proto == engine.ProtoTCP {
			want = "—"
			tcp++
		}
		for _, col := range cols {
			if got := p.cell(r, col); got != want {
				t.Fatalf("row %d %s: %q, want %q", r, flowColumns[col].title, got, want)
			}
		}
	}
	note := false
	for _, x := range texts {
		note = note || strings.Contains(x.whole, "TCP health not shown (—)")
	}
	if tcp == 0 || !note {
		t.Fatalf("%d TCP rows; footer says why: %v", tcp, note)
	}
}

// zeroWindows writes a capture of one TCP flow whose A sends 65,535 zero-window ACKs, each with
// its own IP ID (so none is a repeat): its zero-window count saturates.
func zeroWindows(t *testing.T) string {
	var b []byte
	le, be := binary.LittleEndian, binary.BigEndian
	b = le.AppendUint32(b, 0xa1b2c3d4)
	b = le.AppendUint16(le.AppendUint16(b, 2), 4)
	b = le.AppendUint32(le.AppendUint32(append(b, make([]byte, 8)...), 65535), 1)
	for i := range math.MaxUint16 {
		d := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00}
		d = append(d, 0x45, 0, 0, 40)
		d = be.AppendUint16(d, uint16(i))
		d = append(d, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2)
		d = be.AppendUint16(be.AppendUint16(d, 50000), 443)
		d = be.AppendUint32(be.AppendUint32(d, 1000), 2000)
		d = append(d, 5<<4, 0x10, 0, 0, 0, 0, 0, 0) // ACK, window 0
		at := time.Duration(i) * time.Millisecond
		b = le.AppendUint32(le.AppendUint32(b, uint32(1_700_000_000+at/time.Second)), uint32(at%time.Second/time.Microsecond))
		b = append(le.AppendUint32(le.AppendUint32(b, uint32(len(d))), uint32(len(d))), d...)
	}
	path := filepath.Join(t.TempDir(), "zero-windows.pcap")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The health columns in the default layout at 1280 px (D206): scrolled until all three show
// whole, every text checked; a saturated count shows "+"; pictures with PULSEMAP_CHECK_PNG.
func TestFlowsHealthAt1280(t *testing.T) {
	for _, c := range []struct{ name, path string }{
		{"health", caseFile(t, "health")},
		{"out-of-order", caseFile(t, "context.out-of-order")},
		{"zero-windows", zeroWindows(t)},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, DarkPalette, c.path, image.Pt(1280, 800), 1)
			h.v.dock = newDock()
			h.v.dock.Show(PaneFlows)
			h.frame()
			h.frame()
			p := h.v.panes[PaneFlows].(*Flows)
			fr := flowsRect(t, h)
			var texts []shownText
			textLog = &texts
			t.Cleanup(func() { textLog = nil })
			whole := func(s string) bool {
				for _, x := range texts {
					if x.whole == s && x.s == s {
						return true
					}
				}
				return false
			}
			mid := f32.Pt(float32(fr.Min.X+fr.Dx()/2), float32(fr.Min.Y+fr.Dy()/2))
			for n := 0; ; n++ {
				texts = texts[:0]
				h.frame()
				if whole("Resent or out of order") && whole("Zero windows") && whole("Duplicate ACKs") {
					break
				}
				if n > 50 || p.t.left >= p.t.colsW-p.t.viewW {
					t.Fatalf("the health columns never all showed: scrolled %d of %d", p.t.left, p.t.colsW-p.t.viewW)
				}
				h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: mid, Modifiers: key.ModShift, Scroll: f32.Pt(120, 0)})
			}
			checkTexts(t, c.name, texts)
			if c.name == "zero-windows" && (len(p.shown.order) != 1 || p.cell(0, flowZeroWin) != "65535+") {
				t.Fatalf("%d rows; zero windows %q, want 65535+", len(p.shown.order), p.cell(0, flowZeroWin))
			}
			walkPictures(t, h, "flows-1280")("health-" + c.name)
		})
	}
}

// TestFlowsNoCellsWithoutHeader: where a column's header can't be drawn, not even shortened, its
// cells aren't either; a column of values without its name misleads (#48). At 1280 px net-small's
// next column after B→A was a sliver showing "0"s under no header.
func TestFlowsNoCellsWithoutHeader(t *testing.T) {
	for w := 1200; w <= 1320; w += 6 {
		h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(w, 800), 0.5)
		h.v.dock = newDock()
		h.v.dock.Show(PaneFlows)
		h.frame()
		h.frame()
		p := h.v.panes[PaneFlows].(*Flows)
		var texts []shownText
		textLog = &texts
		h.frame()
		textLog = nil
		var heads []image.Rectangle
		for _, x := range texts {
			if x.pane == (image.Rectangle{}) || x.room.Min.Y != x.pane.Min.Y {
				continue
			}
			heads = append(heads, x.room)
		}
		for _, x := range texts {
			if x.pane == (image.Rectangle{}) || x.room.Min.Y < x.pane.Min.Y+p.t.hh {
				continue
			}
			if !slices.ContainsFunc(heads, func(r image.Rectangle) bool { return r.Min.X == x.room.Min.X }) {
				t.Fatalf("%d px: cell %q at x %d drawn under no header", w, x.s, x.room.Min.X)
			}
		}
	}
}

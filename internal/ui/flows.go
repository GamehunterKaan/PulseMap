package ui

import (
	"cmp"
	"fmt"
	"image"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"gioui.org/io/clipboard"
	"gioui.org/io/key"
	"gioui.org/layout"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The Flows pane (D89(6)): every flow with packets in the window and filter, in a table that
// draws only the rows in view, sorted off the frame. A click selects flows (D89(1)); the
// keyboard moves a row cursor; Ctrl+C copies rows as text.

func init() {
	registerPane(PaneFlows, func(v *View) pane {
		p := &Flows{s: &v.shared, wake: v.redraw, focused: func() bool { return v.hasFocus(PaneFlows) }}
		p.reset()
		return p
	})
}

// The columns. Packets each way, first seen and duration join when the engine gives them (E2, E3).
const (
	flowProto = iota
	flowA
	flowB
	flowPackets
	flowBytes
	flowFromA    // packets sent by the flow's A
	flowFromB    // packets sent by its B
	flowResent   // TCP: segments resent or out of order, both ways, the whole capture (D191(3))
	flowZeroWin  // TCP: zero windows, both ways, the whole capture
	flowDupACK   // TCP: duplicate ACKs, both ways, the whole capture
	flowFirst    // its first packet, as a capture offset, over the whole capture (D124)
	flowDuration // from its first packet to its last, over the whole capture (D124)
)

var flowColumns = []column{
	flowProto:    {title: "Protocol", width: 72},
	flowA:        {title: "A", width: 250},
	flowB:        {title: "B", width: 250},
	flowPackets:  {title: "Packets", width: 96, right: true},
	flowBytes:    {title: "Bytes", width: 96, right: true},
	flowFromA:    {title: "A→B", width: 80, right: true},
	flowFromB:    {title: "B→A", width: 80, right: true},
	flowResent:   {title: "Resent or out of order", width: 160, right: true},
	flowZeroWin:  {title: "Zero windows", width: 104, right: true},
	flowDupACK:   {title: "Duplicate ACKs", width: 116, right: true},
	flowFirst:    {title: "First seen", width: 96, right: true},
	flowDuration: {title: "Duration", width: 96, right: true},
}

// Flows is the Flows pane.
type Flows struct {
	s       *shared
	wake    func()
	focused func() bool
	small   bool // the pane said it is too small, last frame
	t       table

	sortCol int
	desc    bool

	shown   flowOrder      // what is drawn: one count, in one order
	sorting bool           // an order is being made
	sorted  chan flowOrder // the order made off the frame

	copied chan string // rows copied off the frame, for the clipboard

	health   *flowHealth // the TCP health counts, as of healthAt
	healthAt uint64      // the capture's Changes() when health was taken

	flows []engine.Flow     // the capture's tables, as of this frame
	eps   []engine.Endpoint //
}

// flowOrder is a count's flows in one order: indices into totals.flows.
type flowOrder struct {
	totals *windowTotals
	col    int
	desc   bool
	order  []uint32
	health *flowHealth // the health counts a health column was sorted by
}

// flowHealth is the capture's TCP health counts at one moment (D206, D171): facts nil until
// indexing has ended; reliable is detect.HealthReliable, judged once per snapshot, not per cell.
// Never changed once made, so an order or a copy off the frame can read it.
type flowHealth struct {
	facts    []engine.FlowFacts
	reliable bool
}

// healthCol is whether col is one of the health columns.
func healthCol(col int) bool { return col == flowResent || col == flowZeroWin || col == flowDupACK }

// count is flow id's count in health column col, both ways summed, and whether either way
// saturated at 65,535; ok is false where the cell is blank (not TCP, or before indexing has
// ended) or "—" (the counts can't be trusted).
func (h *flowHealth) count(f *engine.Flow, id engine.FlowID, col int) (n uint64, full, ok bool) {
	if h == nil || h.facts == nil || !h.reliable || f.Proto != engine.ProtoTCP || int(id) >= len(h.facts) {
		return 0, false, false
	}
	for _, d := range h.facts[id].Health {
		v := d.Resent
		switch col {
		case flowZeroWin:
			v = d.ZeroWindow
		case flowDupACK:
			v = d.DupACK
		}
		n += uint64(v)
		full = full || v == math.MaxUint16
	}
	return n, full, true
}

// text is flow id's health cell: blank, "—", or the count with "+" when a way saturated.
func (h *flowHealth) text(f *engine.Flow, id engine.FlowID, col int) string {
	n, full, ok := h.count(f, id, col)
	switch {
	case ok && full:
		return strconv.FormatUint(n, 10) + "+"
	case ok:
		return strconv.FormatUint(n, 10)
	case h != nil && h.facts != nil && f.Proto == engine.ProtoTCP:
		return "—"
	}
	return ""
}

// refreshHealth takes a new health snapshot when the capture has changed and its facts came or
// went; the order is redone when it was sorted by a health column.
func (p *Flows) refreshHealth() {
	ch := p.s.capture.Changes()
	if p.health != nil && ch == p.healthAt {
		return
	}
	p.healthAt = ch
	facts := p.s.capture.FlowFacts()
	if p.health != nil && (facts == nil) == (p.health.facts == nil) && len(facts) == len(p.health.facts) {
		return
	}
	h := &flowHealth{facts: facts, reliable: true}
	if facts != nil {
		h.reliable = detect.HealthReliable(p.s.capture)
	}
	p.health = h
}

// reset forgets the previous capture; an order or copy still being made lands in the old
// channels and is dropped.
func (p *Flows) reset() {
	*p = Flows{s: p.s, wake: p.wake, focused: p.focused, t: table{cols: flowColumns},
		sortCol: flowPackets, desc: true, sorted: make(chan flowOrder, 1), copied: make(chan string, 1)}
}

func (p *Flows) stop() {}

func (p *Flows) layout(gtx layout.Context, th *Theme) {
	if p.s.capture == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	p.flows, p.eps = p.s.capture.Flows(), p.s.capture.Endpoints()
	select {
	case s := <-p.copied:
		gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(s))})
	default:
	}
	p.receive()
	p.refreshHealth()
	// Below room for the header, two rows and the footer, or the protocol and some of A, say so
	// (#39).
	size := gtx.Constraints.Max
	if p.small = size.X < gtx.Dp(flowColumns[flowProto].width+80) || size.Y < 4*gtx.Dp(tableRowH); p.small {
		hint(gtx, th, "Too small for the flows: make the pane larger.")
		return
	}
	tot := p.s.totals()
	if tot == nil {
		hint(gtx, th, "Counting the window…")
		return
	}
	stale := healthCol(p.sortCol) && p.shown.health != p.health
	if !p.sorting && (p.shown.totals != tot || p.shown.col != p.sortCol || p.shown.desc != p.desc || stale) {
		p.sort(tot)
		p.receive()
	}
	if p.shown.totals == nil {
		hint(gtx, th, "Sorting the flows…")
		return
	}

	footH := gtx.Dp(tableRowH)
	tg := gtx
	tg.Constraints = layout.Exact(image.Pt(size.X, max(size.Y-footH, 0)))
	p.t.onRow, p.t.onEmpty, p.t.onHeader = p.click, p.s.clearSelection, p.sortBy
	p.t.layout(tg, th, tableView{
		n:        len(p.shown.order),
		cell:     p.cell,
		strength: func(r int) strength { return p.s.strength(selFlows, uint32(p.row(r).Flow)) },
		sortCol:  p.shown.col,
		desc:     p.shown.desc,
		focused:  p.focused(),
	})

	// Footer: how many, and whether a new order is coming.
	fillRect(gtx.Ops, image.Rect(0, size.Y-footH, size.X, size.Y), th.Surface)
	note := counted(len(p.shown.order), "flow", "flows") + " in the window"
	if p.sorting {
		note += " · sorting…"
	}
	if p.health.facts != nil && !p.health.reliable {
		note += " · TCP health not shown (—): many packets are out of time order or captured twice"
	}
	p.t.text.fitPaint(gtx, note, gtx.Dp(tablePad), size.Y-footH, size.X-2*gtx.Dp(tablePad), footH, false, th.TextMuted)
}

// row is the count of the flow drawn at row r.
func (p *Flows) row(r int) engine.FlowActivity { return p.shown.totals.flows[p.shown.order[r]] }

func (p *Flows) cell(r, col int) string {
	fa := p.row(r)
	f := p.flows[fa.Flow]
	switch col {
	case flowProto:
		return protoName[f.Proto]
	case flowA:
		return addrPort(p.eps[f.A].Addr.String(), f.APort)
	case flowB:
		return addrPort(p.eps[f.B].Addr.String(), f.BPort)
	case flowPackets:
		return strconv.FormatInt(fa.Packets, 10)
	case flowBytes:
		return sizeText(fa.Bytes)
	case flowFromA:
		return strconv.FormatInt(fa.FromA.Packets, 10)
	case flowFromB:
		return strconv.FormatInt(fa.FromB.Packets, 10)
	case flowResent, flowZeroWin, flowDupACK:
		return p.health.text(&f, fa.Flow, col)
	case flowFirst:
		return formatOffset(fa.First, p.s.capture.Span())
	case flowDuration:
		return formatOffset(fa.Last-fa.First, p.s.capture.Span())
	}
	return ""
}

// addrPort writes address:port, with IPv6 in brackets; a protocol without ports shows the
// address alone.
func addrPort(addr string, port uint16) string {
	if port == 0 {
		return addr
	}
	if strings.Contains(addr, ":") {
		addr = "[" + addr + "]"
	}
	return addr + ":" + strconv.Itoa(int(port))
}

// sort orders tot's flows by the asked column off the frame (S21: about 0.7 s at the flow cap).
func (p *Flows) sort(tot *windowTotals) {
	col, desc, flows, eps, hl := p.sortCol, p.desc, p.flows, p.eps, p.health
	job := func() flowOrder {
		return flowOrder{totals: tot, col: col, desc: desc, order: sortFlows(tot.flows, flows, eps, hl, col, desc), health: hl}
	}
	p.sorting = true
	if p.s.scan.still { // tests: on the frame goroutine, at once
		p.sorted <- job()
		return
	}
	out, wake := p.sorted, p.wake
	go func() {
		out <- job()
		if wake != nil {
			wake()
		}
	}()
}

// rowOf is the row of id's flow in o, −1 if it isn't there: one pass over the order.
func (o *flowOrder) rowOf(id engine.FlowID) int {
	i, ok := slices.BinarySearchFunc(o.totals.flows, id, func(fa engine.FlowActivity, id engine.FlowID) int { return cmp.Compare(fa.Flow, id) })
	if !ok {
		return -1
	}
	return slices.Index(o.order, uint32(i))
}

// receive shows an order that has arrived, with the cursor's flow kept where it was on screen and
// the anchor on its own: the flows they are on now, not when the sort began (#75).
func (p *Flows) receive() {
	select {
	case o := <-p.sorted:
		p.sorting = false
		if n := len(p.shown.order); p.t.cursor < n && p.t.anchor < n {
			if keep := o.rowOf(p.row(p.t.cursor).Flow); keep >= 0 {
				anchor := o.rowOf(p.row(p.t.anchor).Flow)
				p.t.top += keep - p.t.cursor
				p.t.cursor, p.t.anchor = keep, keep
				if anchor >= 0 {
					p.t.anchor = anchor
				}
			}
		}
		p.shown = o
	default:
	}
}

// protoRank sorts protocols by name: ICMP, Other, TCP, UDP.
var protoRank = [4]uint64{engine.ProtoICMP: 0, engine.ProtoOther: 1, engine.ProtoTCP: 2, engine.ProtoUDP: 3}

// sortFlows returns the indices of fa in column col's order, ties in flow ID order.
func sortFlows(fa []engine.FlowActivity, flows []engine.Flow, eps []engine.Endpoint, hl *flowHealth, col int, desc bool) []uint32 {
	key := make([]uint64, len(fa))
	var rank []uint32
	if col == flowA || col == flowB {
		// Rank the endpoints by address once, so each comparison is two integers.
		ids := make([]uint32, len(eps))
		for i := range ids {
			ids[i] = uint32(i)
		}
		slices.SortFunc(ids, func(a, b uint32) int { return eps[a].Addr.Compare(eps[b].Addr) })
		rank = make([]uint32, len(eps))
		for r, id := range ids {
			rank[id] = uint32(r)
		}
	}
	for i, a := range fa {
		f := &flows[a.Flow]
		switch col {
		case flowProto:
			key[i] = protoRank[f.Proto]
		case flowA:
			key[i] = uint64(rank[f.A])<<16 | uint64(f.APort)
		case flowB:
			key[i] = uint64(rank[f.B])<<16 | uint64(f.BPort)
		case flowPackets:
			key[i] = uint64(a.Packets)
		case flowBytes:
			key[i] = uint64(a.Bytes)
		case flowFromA:
			key[i] = uint64(a.FromA.Packets)
		case flowFromB:
			key[i] = uint64(a.FromB.Packets)
		case flowResent, flowZeroWin, flowDupACK:
			key[i], _, _ = hl.count(f, a.Flow, col) // blank and "—" sort as 0
		case flowFirst:
			key[i] = uint64(a.First)
		case flowDuration:
			key[i] = uint64(a.Last - a.First)
		}
		if desc {
			key[i] = ^key[i]
		}
	}
	order := make([]uint32, len(fa))
	for i := range order {
		order[i] = uint32(i)
	}
	// fa is in flow ID order, so the index breaks ties by ID.
	slices.SortFunc(order, func(a, b uint32) int { return cmp.Or(cmp.Compare(key[a], key[b]), cmp.Compare(a, b)) })
	return order
}

// sortBy sorts by col; the column already sorted by turns round. Numbers start with the most.
func (p *Flows) sortBy(col int) {
	if col == p.sortCol {
		p.desc = !p.desc
		return
	}
	p.sortCol, p.desc = col, flowColumns[col].right
}

// click selects the flow at row r: alone, Ctrl adds or removes it, Shift takes the range from
// the anchor (D89(1)).
func (p *Flows) click(r int, mods key.Modifiers) {
	switch {
	case mods.Contain(key.ModShortcut):
		p.s.toggleSelected(selFlows, uint32(p.row(r).Flow))
		p.t.cursor, p.t.anchor = r, r
	case mods.Contain(key.ModShift):
		p.t.cursor = r
		p.selectRange()
	default:
		p.s.selectOnly(selFlows, uint32(p.row(r).Flow))
		p.t.cursor, p.t.anchor = r, r
	}
}

// selectRange selects the rows from the anchor to the cursor.
func (p *Flows) selectRange() {
	a, b := min(p.t.anchor, p.t.cursor), max(p.t.anchor, p.t.cursor)
	ids := make([]uint32, 0, b-a+1)
	for r := a; r <= b; r++ {
		ids = append(ids, uint32(p.row(r).Flow))
	}
	p.s.selectOnly(selFlows, ids...)
}

// copyRows puts the selected flows' rows, in the order shown, on the clipboard as tab-separated
// text with a header; with no flow selected, the cursor's row. Exact numbers, for a spreadsheet.
// Many rows take a while, so the text is made off the frame.
// flowsCopyHeader is Copy's first line: the columns in table order.
const flowsCopyHeader = "Protocol\tA\tB\tPackets\tBytes\tA→B packets\tB→A packets\tResent or out of order\tZero windows\tDuplicate ACKs\tFirst seen (s)\tDuration (s)\n"

func (p *Flows) copyRows() {
	o, flows, eps := p.shown, p.flows, p.eps
	rows := []int{p.t.cursor}
	if p.s.sel.kind == selFlows {
		rows = rows[:0]
		for r, i := range o.order {
			if p.s.sel.has(selFlows, uint32(o.totals.flows[i].Flow)) {
				rows = append(rows, r)
			}
		}
	}
	out, wake, hl := p.copied, p.wake, p.health
	go func() {
		var b strings.Builder
		b.WriteString(flowsCopyHeader)
		for _, r := range rows {
			fa := o.totals.flows[o.order[r]]
			f := flows[fa.Flow]
			health := func(col int) string { // the cell, empty for "—"
				if s := hl.text(&f, fa.Flow, col); s != "—" {
					return s
				}
				return ""
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%.9f\t%.9f\n", protoName[f.Proto], addrPort(eps[f.A].Addr.String(), f.APort),
				addrPort(eps[f.B].Addr.String(), f.BPort), fa.Packets, fa.Bytes, fa.FromA.Packets, fa.FromB.Packets,
				health(flowResent), health(flowZeroWin), health(flowDupACK), fa.First.Seconds(), (fa.Last - fa.First).Seconds())
		}
		select {
		case out <- b.String():
		default: // a copy not yet taken: this one is dropped
		}
		if wake != nil {
			wake()
		}
	}()
}

func (p *Flows) commands() []command {
	ctrl := key.ModShortcut
	hasRows := func() bool { return len(p.shown.order) > 0 }
	move := func(title string, k key.Name, mods key.Modifiers, delta func() int) []command {
		return []command{
			{title: title + " (Flows)", keys: []key.Filter{{Name: k, Required: mods}}, ok: hasRows, focused: true,
				run: func() { p.t.move(delta(), false) }},
			{title: "Select to " + strings.ToLower(title) + " (Flows)", keys: []key.Filter{{Name: k, Required: mods | key.ModShift}}, ok: hasRows, focused: true,
				run: func() { p.t.move(delta(), true); p.selectRange() }},
		}
	}
	var cmds []command
	cmds = append(cmds, move("Previous row", key.NameUpArrow, 0, func() int { return -1 })...)
	cmds = append(cmds, move("Next row", key.NameDownArrow, 0, func() int { return 1 })...)
	cmds = append(cmds, move("Page up", key.NamePageUp, 0, func() int { return -p.t.page() })...)
	cmds = append(cmds, move("Page down", key.NamePageDown, 0, func() int { return p.t.page() })...)
	// Home and End move the playhead window-wide; with Ctrl they go to the table's ends.
	cmds = append(cmds, move("First row", key.NameHome, ctrl, func() int { return -p.t.n })...)
	cmds = append(cmds, move("Last row", key.NameEnd, ctrl, func() int { return p.t.n })...)
	cmds = append(cmds,
		command{title: "Select row (Flows)", keys: []key.Filter{{Name: key.NameReturn}, {Name: key.NameEnter}}, ok: hasRows, focused: true,
			run: func() { p.s.selectOnly(selFlows, uint32(p.row(p.t.cursor).Flow)); p.t.anchor = p.t.cursor }},
		command{title: "Add or remove row (Flows)", keys: []key.Filter{{Name: key.NameReturn, Required: ctrl}, {Name: key.NameEnter, Required: ctrl}}, ok: hasRows, focused: true,
			run: func() { p.s.toggleSelected(selFlows, uint32(p.row(p.t.cursor).Flow)); p.t.anchor = p.t.cursor }},
		command{title: "Copy rows (Flows)", keys: []key.Filter{{Name: "C", Required: ctrl}}, ok: hasRows, focused: true, run: p.copyRows},
	)
	for c, col := range flowColumns {
		cmds = append(cmds, command{title: "Sort by " + col.title + " (Flows)", run: func() { p.sortBy(c) }})
	}
	return cmds
}

// menuAt is the item at pt for a right-click menu (D141): the row's flow.
func (p *Flows) menuAt(pt image.Point) (menuItem, bool) { return p.menuRow(p.t.rowAt(pt)) }

// menuFocused is the cursor row's flow, with the menu below the row.
func (p *Flows) menuFocused() (menuItem, image.Point, bool) {
	t := &p.t
	if t.cursor < t.top || t.cursor >= t.top+t.shown {
		return menuItem{}, image.Point{}, false
	}
	it, ok := p.menuRow(t.cursor)
	return it, image.Pt(0, t.hh+(t.cursor-t.top+1)*t.rh), ok
}

func (p *Flows) menuRow(r int) (menuItem, bool) {
	if r < 0 || p.shown.totals == nil || r >= len(p.shown.order) {
		return menuItem{}, false
	}
	id := uint32(p.row(r).Flow)
	return menuItem{kind: selFlows, ids: []uint32{id}, text: itemCopyText(p.s.capture, selFlows, id)}, true
}

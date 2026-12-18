package ui

import (
	"cmp"
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"gioui.org/font"
	"gioui.org/io/clipboard"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The Details pane (D121(3), D89(4)): a summary of what is selected, in the window and filter.
// With nothing selected it describes the capture and what is shown; one endpoint, conversation or
// flow gets its own summary and its busiest parts; several get their totals and the busiest of
// them. Listed items can be selected. It lists no packets: those are Wireshark's (D6). The summary
// is made off the frame, once per count and selection.

func init() {
	registerPane(PaneDetails, func(v *View) pane {
		p := &Details{s: &v.shared, wake: v.redraw, focused: func() bool { return v.hasFocus(PaneDetails) },
			handoff: func() { v.startExport(true) }}
		p.reset()
		return p
	})
}

const (
	detailsRowH   = unit.Dp(20)
	detailsLabelW = unit.Dp(96)
	detailsBusy   = 10 // items in a busiest list
)

// clockZone is where clock times are shown (D121(1)): local time; tests set UTC.
var clockZone = time.Local

// clockText writes a moment as a date and clock time with its UTC offset.
func clockText(t time.Time) string { return t.In(clockZone).Format("2006-01-02 15:04:05.000 -07:00") }

// timeText writes a capture offset and its clock time of day (D121(1)), for Details and hover.
func timeText(start time.Time, d time.Duration, span engine.Window) string {
	return formatOffset(d, span) + " · " + start.Add(d).In(clockZone).Format("15:04:05.000 -07:00")
}

// detailLine is one line of the pane: a heading, a label and value, a note, or an item that
// selects an endpoint, conversation or flow.
type detailLine struct {
	label, text string
	head        bool
	kind        selKind // selNone: not an item
	id          uint32
	handoff     bool // the closing "Open in Wireshark" (D121(3))
}

func (l detailLine) item() bool { return l.kind != selNone || l.handoff }

// detailsDoc is one summary and what it was made from.
type detailsDoc struct {
	tot   *windowTotals
	gen   uint64
	lines []detailLine
}

// Details is the Details pane.
type Details struct {
	s       *shared
	wake    func()
	focused func() bool
	handoff func() // opens what Details describes in Wireshark

	doc      detailsDoc
	building bool
	built    chan detailsDoc

	top    int // the first line shown
	cursor int // the keyboard's item, a line index; −1 for none
	shown  int // lines that fit, as last drawn
	rowH   int // a line's height in pixels, as last drawn
	clip   string
}

func (p *Details) reset() {
	*p = Details{s: p.s, wake: p.wake, focused: p.focused, handoff: p.handoff, cursor: -1, built: make(chan detailsDoc, 1)}
}

func (p *Details) stop() {}

// menuAt is the item on the line at p (D141).
func (p *Details) menuAt(pt image.Point) (menuItem, bool) {
	if p.rowH == 0 {
		return menuItem{}, false
	}
	return p.menuLine(p.top + pt.Y/p.rowH)
}

// menuFocused is the keyboard's item, with the menu below its line.
func (p *Details) menuFocused() (menuItem, image.Point, bool) {
	if p.cursor < p.top || p.cursor >= p.top+p.shown {
		return menuItem{}, image.Point{}, false
	}
	m, ok := p.menuLine(p.cursor)
	return m, image.Pt(0, (p.cursor-p.top+1)*p.rowH), ok
}

func (p *Details) menuLine(i int) (menuItem, bool) {
	if i < 0 || i >= len(p.doc.lines) || p.doc.lines[i].kind == selNone {
		return menuItem{}, false
	}
	l := p.doc.lines[i]
	return menuItem{kind: l.kind, ids: []uint32{l.id}, text: itemCopyText(p.s.capture, l.kind, l.id)}, true
}

func (p *Details) layout(gtx layout.Context, th *Theme) {
	if p.s.capture == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	if p.clip != "" {
		gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(p.clip))})
		p.clip = ""
	}
	p.receive()
	tot := p.s.totals()
	if tot != nil && !p.building && (p.doc.tot != tot || p.doc.gen != p.s.sel.gen) {
		p.build(tot)
		p.receive()
	}
	if p.doc.tot == nil {
		hint(gtx, th, "Counting the window…")
		return
	}

	size := gtx.Constraints.Max
	rh := gtx.Dp(detailsRowH)
	p.shown, p.rowH = max(size.Y/rh, 1), rh
	p.clamp()
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, p)
	area.Pop()
	p.events(gtx, rh)

	pad, labelW := gtx.Dp(tablePad), gtx.Dp(detailsLabelW)
	for i := p.top; i < len(p.doc.lines) && (i-p.top)*rh < size.Y; i++ {
		l := p.doc.lines[i]
		y := (i - p.top) * rh
		row := image.Rect(0, y, size.X, y+rh)
		// No highlight strengths: everything here is the selection or what it carries.
		if l.item() && p.focused() && i == p.cursor {
			frame(gtx.Ops, row, max(gtx.Dp(1), 1), th.TextMuted)
		}
		x := pad
		if l.label != "" {
			p.label(gtx, th, l.label, x, y, labelW-pad, false, th.TextMuted)
			x = labelW
		}
		c := th.Text
		switch {
		case l.head:
			c = th.TextMuted
		case l.item():
			c = th.NodeStroke
		}
		p.label(gtx, th, l.text, x, y, size.X-x-pad, l.head, c)
	}
}

// label draws one line of text, cut with an ellipsis when it doesn't fit.
func (p *Details) label(gtx layout.Context, th *Theme, s string, x, y, w int, bold bool, c color.NRGBA) {
	if w <= 0 {
		return
	}
	l := material.Label(th.M, unit.Sp(12), s)
	l.Color, l.MaxLines = c, 1
	if bold {
		l.Font.Weight = font.Bold
	}
	st := op.Offset(image.Pt(x, y+gtx.Dp(2))).Push(gtx.Ops)
	g := gtx
	g.Constraints = layout.Exact(image.Pt(w, gtx.Dp(detailsRowH)))
	l.Layout(g)
	st.Pop()
}

func (p *Details) events(gtx layout.Context, rh int) {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  p,
			Kinds:   pointer.Press | pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32},
		})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch e.Kind {
		case pointer.Scroll:
			notches := e.Scroll.Y / 120
			if notches == 0 {
				notches = float32(math.Copysign(1, float64(e.Scroll.Y)))
			}
			p.top += int(notches * tableWheel)
			p.clamp()
			gtx.Execute(op.InvalidateCmd{})
		case pointer.Press:
			i := p.top + int(e.Position.Y)/rh
			if !e.Buttons.Contain(pointer.ButtonPrimary) || i >= len(p.doc.lines) || !p.doc.lines[i].item() {
				continue
			}
			p.cursor = i
			p.pick(i, e.Modifiers.Contain(key.ModShortcut))
		}
	}
}

// pick selects line i's item alone, or with toggle adds or removes it (D89(1)).
func (p *Details) pick(i int, toggle bool) {
	l := p.doc.lines[i]
	if l.handoff {
		p.handoff()
		return
	}
	if toggle {
		p.s.toggleSelected(l.kind, l.id)
	} else {
		p.s.selectOnly(l.kind, l.id)
	}
}

func (p *Details) clamp() {
	p.top = max(min(p.top, len(p.doc.lines)-p.shown), 0)
}

// move puts the cursor on the next item before (−1) or after (+1) it, and shows it.
func (p *Details) move(dir int) {
	i := p.cursor
	if i < 0 && dir < 0 {
		i = len(p.doc.lines)
	}
	for i += dir; i >= 0 && i < len(p.doc.lines); i += dir {
		if p.doc.lines[i].item() {
			p.cursor = i
			if i < p.top {
				p.top = i
			} else if i >= p.top+p.shown {
				p.top = i - p.shown + 1
			}
			return
		}
	}
}

func (p *Details) hasItems() bool {
	return slices.ContainsFunc(p.doc.lines, detailLine.item)
}

// text is the pane as plain text, a tab between label and value.
func (p *Details) text() string {
	var b strings.Builder
	for i, l := range p.doc.lines {
		switch {
		case l.head && i > 0:
			b.WriteString("\n" + l.text + "\n")
		case l.label != "":
			b.WriteString(l.label + "\t" + l.text + "\n")
		default:
			b.WriteString(l.text + "\n")
		}
	}
	return b.String()
}

func (p *Details) commands() []command {
	ctrl := key.ModShortcut
	ret := []key.Filter{{Name: key.NameReturn}, {Name: key.NameEnter}}
	ctrlRet := []key.Filter{{Name: key.NameReturn, Required: ctrl}, {Name: key.NameEnter, Required: ctrl}}
	onItem := func() bool { return p.cursor >= 0 && p.cursor < len(p.doc.lines) && p.doc.lines[p.cursor].item() }
	return []command{
		{title: "Previous item (Details)", keys: []key.Filter{{Name: key.NameUpArrow}}, ok: p.hasItems, focused: true, run: func() { p.move(-1) }},
		{title: "Next item (Details)", keys: []key.Filter{{Name: key.NameDownArrow}}, ok: p.hasItems, focused: true, run: func() { p.move(1) }},
		{title: "Select item (Details)", keys: ret, ok: onItem, focused: true, run: func() { p.pick(p.cursor, false) }},
		{title: "Add or remove item (Details)", keys: ctrlRet, ok: onItem, focused: true, run: func() { p.pick(p.cursor, true) }},
		{title: "Copy details", keys: []key.Filter{{Name: "C", Required: ctrl}}, ok: func() bool { return len(p.doc.lines) > 0 }, focused: true,
			run: func() {
				p.clip = p.text()
				if p.wake != nil {
					p.wake()
				}
			}},
	}
}

// receive shows a summary that has arrived. A new selection starts at the top with no cursor;
// a new count of the same selection keeps the place.
func (p *Details) receive() {
	select {
	case d := <-p.built:
		p.building = false
		if d.gen != p.doc.gen {
			p.top, p.cursor = 0, -1
		}
		if p.cursor >= len(d.lines) {
			p.cursor = -1
		}
		p.doc = d
	default:
	}
}

// build makes the summary for tot and the selection off the frame: one endpoint's or
// conversation's busiest parts are found among every flow in the window.
func (p *Details) build(tot *windowTotals) {
	s := p.s
	c := s.capture
	in := detailsIn{
		tot: tot, kind: s.sel.kind, ids: s.sel.ids.clone(), n: s.sel.n, gen: s.sel.gen,
		eps: c.Endpoints(), convs: c.Conversations(), flows: c.Flows(),
		name: s.name, stats: c.Stats(), prog: c.Progress(), start: c.Start(), span: c.Span(),
	}
	p.building = true
	if s.scan.still { // tests: on the frame goroutine, at once
		p.built <- detailsDoc{tot: tot, gen: in.gen, lines: buildDetails(in)}
		return
	}
	out, wake := p.built, p.wake
	go func() {
		out <- detailsDoc{tot: tot, gen: in.gen, lines: buildDetails(in)}
		if wake != nil {
			wake()
		}
	}()
}

// detailsIn is what a summary is made from: copies, safe off the frame.
type detailsIn struct {
	tot   *windowTotals
	kind  selKind
	ids   bitset
	n     int
	gen   uint64
	eps   []engine.Endpoint
	convs []engine.Conversation
	flows []engine.Flow

	name  string
	stats engine.Stats
	prog  engine.Progress
	start time.Time
	span  engine.Window // for the offsets' format (D216)
}

// ranked is an item's traffic, for a busiest list.
type ranked struct {
	id             uint32
	packets, bytes int64
}

// topRanked sorts r by packets, the most first, ties by ID, and keeps the first n.
func topRanked(r []ranked, n int) []ranked {
	slices.SortFunc(r, func(a, b ranked) int { return cmp.Or(cmp.Compare(b.packets, a.packets), cmp.Compare(a.id, b.id)) })
	return r[:min(len(r), n)]
}

type detailsDocBuilder struct {
	in    detailsIn
	lines []detailLine
}

func (d *detailsDocBuilder) head(s string) {
	d.lines = append(d.lines, detailLine{text: s, head: true})
}
func (d *detailsDocBuilder) field(label, s string) {
	d.lines = append(d.lines, detailLine{label: label, text: s})
}
func (d *detailsDocBuilder) note(s string) { d.lines = append(d.lines, detailLine{text: s}) }
func (d *detailsDocBuilder) item(label, s string, k selKind, id uint32) {
	d.lines = append(d.lines, detailLine{label: label, text: s, kind: k, id: id})
}

// shown writes an item's traffic in the window and filter.
func (d *detailsDocBuilder) shown(packets, bytes int64, ok bool) {
	if !ok {
		d.note("No packets in the window and filter.")
		return
	}
	d.field("Shown", totals(packets, bytes))
}

func (d *detailsDocBuilder) addr(id engine.EndpointID) string { return d.in.eps[id].Addr.String() }

func (d *detailsDocBuilder) convText(id engine.ConversationID) string {
	c := d.in.convs[id]
	return d.addr(c.A) + " ↔ " + d.addr(c.B)
}

// flowText names a flow within its conversation: the protocol and the ports, the
// conversation's A side first.
func (d *detailsDocBuilder) flowText(id engine.FlowID) string {
	f := d.in.flows[id]
	s := protoText(f)
	if f.APort == 0 && f.BPort == 0 {
		return s
	}
	a, b := f.APort, f.BPort
	if f.A != d.in.convs[f.Conv].A {
		a, b = b, a
	}
	return fmt.Sprintf("%s %d ↔ %d", s, a, b)
}

func protoText(f engine.Flow) string {
	if f.Proto == engine.ProtoOther {
		return fmt.Sprintf("IP protocol %d", f.IPProto)
	}
	return protoName[f.Proto]
}

// itemText names one item of kind k.
func (d *detailsDocBuilder) itemText(k selKind, id uint32) string {
	switch k {
	case selEndpoints:
		return d.addr(engine.EndpointID(id))
	case selConversations:
		return d.convText(engine.ConversationID(id))
	}
	f := d.in.flows[id]
	return d.flowText(engine.FlowID(id)) + " · " + d.convText(f.Conv)
}

// tableLen is how many items of kind k the capture's tables hold.
func (in *detailsIn) tableLen(k selKind) int {
	switch k {
	case selEndpoints:
		return len(in.eps)
	case selConversations:
		return len(in.convs)
	}
	return len(in.flows)
}

func buildDetails(in detailsIn) []detailLine {
	d := &detailsDocBuilder{in: in}
	var ids []uint32
	if in.n > 0 {
		in.ids.each(func(id uint32) {
			if int(id) < in.tableLen(in.kind) { // a selection made before a reopen can't outrun the tables
				ids = append(ids, id)
			}
		})
	}
	switch {
	case len(ids) == 0:
		d.capture()
	case len(ids) == 1 && in.kind == selEndpoints:
		d.endpoint(engine.EndpointID(ids[0]))
	case len(ids) == 1 && in.kind == selConversations:
		d.conversation(engine.ConversationID(ids[0]))
	case len(ids) == 1:
		d.flow(engine.FlowID(ids[0]))
	default:
		d.several(ids)
	}
	// Packets are Wireshark's (D6, D121(3)): the selection's, or what is shown.
	d.head("Packets")
	d.lines = append(d.lines, detailLine{text: "Open in Wireshark", handoff: true})
	return d.lines
}

func (d *detailsDocBuilder) capture() {
	in, st := d.in, d.in.stats
	d.head("Capture")
	d.field("File", in.name)
	d.field("Size", sizeText(in.prog.TotalBytes))
	if !in.prog.Done && in.prog.TotalBytes > 0 {
		d.field("Indexing", fmt.Sprintf("%d%%", in.prog.BytesRead*100/in.prog.TotalBytes))
	}
	if st.IP > 0 {
		d.field("Starts", clockText(in.start))
	}
	d.field("Packets", fmt.Sprintf("%d IP packets of %d frames", st.IP, st.Frames))
	if st.NonIP > 0 {
		d.field("Without IP", fmt.Sprint(st.NonIP))
	}
	if st.Untracked > 0 {
		d.field("Not tracked", fmt.Sprintf("%d, past a table's limit", st.Untracked))
	}
	label := "Malformed"
	for k, n := range st.Malformed {
		if n > 0 {
			d.field(label, fmt.Sprintf("%d %s", n, engine.Malformed(k)))
			label = ""
		}
	}
	if st.Damaged {
		d.note("The file ends in a damaged record.")
	}
	d.field("Endpoints", fmt.Sprint(len(in.eps)))
	d.field("Conversations", fmt.Sprint(len(in.convs)))
	d.field("Flows", fmt.Sprint(len(in.flows)))

	d.head("Shown")
	w := in.tot.window
	d.field("From", timeText(in.start, w.Start, in.span))
	d.field("To", timeText(in.start, w.End, in.span))
	f := "none"
	if in.tot.filter != nil {
		f = in.tot.filter.String()
	}
	d.field("Filter", f)
	var packets, bytes int64
	for _, a := range in.tot.flows {
		packets, bytes = packets+a.Packets, bytes+a.Bytes
	}
	d.field("Traffic", totals(packets, bytes))
}

func (d *detailsDocBuilder) endpoint(id engine.EndpointID) {
	in := d.in
	d.head("Endpoint")
	d.field("Address", d.addr(id))
	d.field("Subnet", prefixOf(in.eps[id].Addr))
	a, ok := in.tot.endpoint(id)
	d.shown(a.Packets, a.Bytes, ok)
	var r []ranked
	for _, c := range in.tot.convs {
		if int(c.Conv) < len(in.convs) && (in.convs[c.Conv].A == id || in.convs[c.Conv].B == id) {
			r = append(r, ranked{uint32(c.Conv), c.Packets, c.Bytes})
		}
	}
	if len(r) == 0 {
		return
	}
	d.head("Busiest conversations")
	for _, c := range topRanked(r, detailsBusy) {
		conv := in.convs[c.id]
		other := conv.A
		if other == id {
			other = conv.B
		}
		d.item("", "↔ "+d.addr(other)+" · "+totals(c.packets, c.bytes), selConversations, c.id)
	}
}

func (d *detailsDocBuilder) conversation(id engine.ConversationID) {
	in := d.in
	c := in.convs[id]
	d.head("Conversation")
	d.item("A", d.addr(c.A), selEndpoints, uint32(c.A))
	d.item("B", d.addr(c.B), selEndpoints, uint32(c.B))
	a, ok := in.tot.conv(id)
	d.shown(a.Packets, a.Bytes, ok)
	if ok {
		d.field("A → B", totals(a.FromA.Packets, a.FromA.Bytes))
		d.field("B → A", totals(a.FromB.Packets, a.FromB.Bytes))
	}
	var r []ranked
	var protos [4]bool
	for _, f := range in.tot.flows {
		if int(f.Flow) < len(in.flows) && in.flows[f.Flow].Conv == id {
			r = append(r, ranked{uint32(f.Flow), f.Packets, f.Bytes})
			protos[in.flows[f.Flow].Proto] = true
		}
	}
	if len(r) == 0 {
		return
	}
	var names []string
	for _, p := range []engine.Proto{engine.ProtoTCP, engine.ProtoUDP, engine.ProtoICMP, engine.ProtoOther} {
		if protos[p] {
			names = append(names, protoName[p])
		}
	}
	d.field("Protocols", strings.Join(names, ", "))
	d.head("Busiest flows")
	for _, f := range topRanked(r, detailsBusy) {
		d.item("", d.flowText(engine.FlowID(f.id))+" · "+totals(f.packets, f.bytes), selFlows, f.id)
	}
}

func (d *detailsDocBuilder) flow(id engine.FlowID) {
	in := d.in
	f := in.flows[id]
	d.head("Flow")
	d.field("Protocol", protoText(f))
	d.item("A", addrPort(d.addr(f.A), f.APort), selEndpoints, uint32(f.A))
	d.item("B", addrPort(d.addr(f.B), f.BPort), selEndpoints, uint32(f.B))
	d.item("Conversation", d.convText(f.Conv), selConversations, uint32(f.Conv))
	a, ok := in.tot.flow(id)
	d.shown(a.Packets, a.Bytes, ok)
	if !ok {
		return
	}
	d.field("A → B", totals(a.FromA.Packets, a.FromA.Bytes))
	d.field("B → A", totals(a.FromB.Packets, a.FromB.Bytes))
	// First and last seen are the flow's own, over the whole capture (D124).
	d.field("First seen", timeText(in.start, a.First, in.span))
	d.field("Last seen", timeText(in.start, a.Last, in.span))
}

func (d *detailsDocBuilder) several(ids []uint32) {
	in := d.in
	noun := map[selKind]string{selEndpoints: "endpoints", selConversations: "conversations", selFlows: "flows"}[in.kind]
	d.head(fmt.Sprintf("%d %s selected", len(ids), noun))
	var r []ranked
	for _, id := range ids {
		var a ranked
		var ok bool
		switch in.kind {
		case selEndpoints:
			e, k := in.tot.endpoint(engine.EndpointID(id))
			a, ok = ranked{id, e.Packets, e.Bytes}, k
		case selConversations:
			c, k := in.tot.conv(engine.ConversationID(id))
			a, ok = ranked{id, c.Packets, c.Bytes}, k
		default:
			f, k := in.tot.flow(engine.FlowID(id))
			a, ok = ranked{id, f.Packets, f.Bytes}, k
		}
		if ok {
			r = append(r, a)
		}
	}
	// The selection's traffic. Endpoints share conversations, so count each conversation once.
	var packets, bytes int64
	if in.kind == selEndpoints {
		for _, c := range in.tot.convs {
			if int(c.Conv) < len(in.convs) && (in.ids.has(uint32(in.convs[c.Conv].A)) || in.ids.has(uint32(in.convs[c.Conv].B))) {
				packets, bytes = packets+c.Packets, bytes+c.Bytes
			}
		}
	} else {
		for _, a := range r {
			packets, bytes = packets+a.packets, bytes+a.bytes
		}
	}
	d.shown(packets, bytes, len(r) > 0)
	if n := len(ids) - len(r); n > 0 && len(r) > 0 {
		d.note(fmt.Sprintf("%d of %d have no packets in the window and filter.", n, len(ids)))
	}
	if len(r) == 0 {
		return
	}
	d.head("Busiest")
	for _, a := range topRanked(r, detailsBusy) {
		d.item("", d.itemText(in.kind, a.id)+" · "+totals(a.packets, a.bytes), in.kind, a.id)
	}
	if len(r) > detailsBusy {
		d.note(fmt.Sprintf("and %d more", len(r)-detailsBusy))
	}
}

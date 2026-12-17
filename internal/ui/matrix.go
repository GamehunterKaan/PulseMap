package ui

import (
	"cmp"
	"fmt"
	"image"
	"image/color"
	"math"
	"slices"
	"strings"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The Matrix pane (D126(1)–(3)): the busiest endpoints in the window and filter that fit, by
// subnet then address; a row's cells are the packets it sent to each column's endpoint, a square
// sized by packets on a log scale in one colour ramp. A click on a cell selects its
// conversation, on a label its endpoint (D89(1)).

func init() {
	registerPane(PaneMatrix, func(v *View) pane {
		p := &Matrix{s: &v.shared, wake: v.redraw, focused: func() bool { return v.hasFocus(PaneMatrix) }}
		p.reset()
		return p
	})
}

const (
	matrixCellDp = 14  // a cell, room for a row's or column's label (S25, D126(3))
	matrixMost   = 512 // endpoints counted per window: more than any screen fits at matrixCellDp
	matrixLevels = 16  // the colour ramp's steps: one path per step
	matrixKeyDp  = 100 // the key's room right of the grid
	matrixFewest = 3   // below this many endpoints' room the pane says it is too small (#36)
)

// Matrix is the Matrix pane.
type Matrix struct {
	s       *shared
	wake    func()
	focused func() bool

	data     *matrixData
	counting bool
	counted  chan *matrixData

	// The last frame's layout, for clicks, hover and the keyboard.
	shown    []engine.EndpointID // in address order
	cs       int                 // a cell's side in pixels
	grid     image.Rectangle
	gap      int // between the labels and the grid, in pixels
	labelW   int // the widest label of data's endpoints, in pixels, measured at labelPx
	labelPx  float32
	labelN   int // how many of data's busiest endpoints labelW covers
	labelFor *matrixData
	cur      image.Point // the cell cursor: X a column, Y a row of shown
	hovering bool
	hover    f32.Point
	eps      []engine.Endpoint
	key      bool        // the key is drawn, right of the grid
	texts    []shownText // every text drawn, where, for tests
}

// shownText is a text as drawn: s, from whole, inside r.
type shownText struct {
	s, whole string
	r        image.Rectangle
}

// matrixData is one count's busiest endpoints and the packets between them, each way.
type matrixData struct {
	totals *windowTotals
	ranked []engine.EndpointID            // busiest in the window first, at most matrixMost
	all    int                            // endpoints with packets in the window
	cells  map[[2]int32]matrixCell        // by [sender, receiver], indices into ranked
	index  map[engine.EndpointID]int32    // into ranked
	sums   map[engine.EndpointID][2]int64 // packets and bytes sent and received, of ranked
}

type matrixCell struct {
	packets, bytes int64
	conv           engine.ConversationID
}

func (p *Matrix) reset() {
	*p = Matrix{s: p.s, wake: p.wake, focused: p.focused, counted: make(chan *matrixData, 1)}
}

func (p *Matrix) stop() {}

// countMatrix ranks t's endpoints by packets sent and received (D85's measure) and takes its
// conversations' packets each way between the busiest. Off the frame: t.convs may hold millions.
func countMatrix(t *windowTotals, convs []engine.Conversation) *matrixData {
	d := &matrixData{totals: t, all: len(t.endpoints), cells: map[[2]int32]matrixCell{},
		index: map[engine.EndpointID]int32{}, sums: map[engine.EndpointID][2]int64{}}
	act := slices.Clone(t.endpoints)
	slices.SortStableFunc(act, func(a, b endpointActivity) int { return cmp.Compare(b.Packets, a.Packets) })
	for _, a := range act[:min(len(act), matrixMost)] {
		d.index[a.Endpoint] = int32(len(d.ranked))
		d.ranked = append(d.ranked, a.Endpoint)
		d.sums[a.Endpoint] = [2]int64{a.Packets, a.Bytes}
	}
	add := func(from, to int32, b engine.Bucket, conv engine.ConversationID) {
		if b.Packets == 0 {
			return
		}
		c := d.cells[[2]int32{from, to}]
		c.packets += b.Packets
		c.bytes += b.Bytes
		c.conv = conv
		d.cells[[2]int32{from, to}] = c
	}
	for _, ca := range t.convs {
		if int(ca.Conv) >= len(convs) {
			continue
		}
		cv := convs[ca.Conv]
		a, okA := d.index[cv.A]
		b, okB := d.index[cv.B]
		if !okA || !okB {
			continue
		}
		add(a, b, ca.FromA, ca.Conv) // FromA is sent by the conversation's A
		add(b, a, ca.FromB, ca.Conv)
	}
	return d
}

// count starts a count of t, off the frame (on it in tests).
func (p *Matrix) count(t *windowTotals) {
	convs := p.s.capture.Conversations()
	p.counting = true
	if p.s.scan.still {
		p.counted <- countMatrix(t, convs)
		return
	}
	out, wake := p.counted, p.wake
	go func() {
		out <- countMatrix(t, convs)
		if wake != nil {
			wake()
		}
	}()
}

func (p *Matrix) receive() {
	select {
	case d := <-p.counted:
		p.counting, p.data = false, d
	default:
	}
}

func (p *Matrix) layout(gtx layout.Context, th *Theme) {
	if p.s.capture == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	p.eps = p.s.capture.Endpoints()
	p.receive()
	tot := p.s.totals()
	if tot == nil {
		hint(gtx, th, "Counting the window…")
		return
	}
	if !p.counting && (p.data == nil || p.data.totals != tot) {
		p.count(tot)
		p.receive()
	}
	if p.data == nil {
		hint(gtx, th, "Counting the window…")
		return
	}
	d := p.data
	if d.all == 0 {
		p.shown = nil
		hint(gtx, th, "No endpoints with packets in the window.")
		return
	}
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, p)
	area.Pop()
	p.events(gtx)

	// Fit: as many endpoints as square cells allow beside and under the labels, with the key on
	// the right while there is room for it and a few endpoints, then without it; below a few
	// endpoints' room the pane says so rather than draw a grid too small to read (#36).
	pad, gap, keyW := gtx.Dp(10), gtx.Dp(4), gtx.Dp(matrixKeyDp)
	line := measure(gtx, th, "+0").Y
	p.cs, p.gap = gtx.Dp(matrixCellDp), gap
	p.texts = p.texts[:0]
	most := min(len(d.ranked), max(min(size.X, size.Y)/p.cs, 1))
	if p.labelFor != d || p.labelPx != gtx.Metric.PxPerSp || p.labelN < most {
		p.labelW, p.labelFor, p.labelPx, p.labelN = 0, d, gtx.Metric.PxPerSp, most
		for _, id := range d.ranked[:most] {
			p.labelW = max(p.labelW, measure(gtx, th, p.eps[id].Addr.String()).X)
		}
	}
	fit := func(key bool, lines int) int {
		availW := size.X - 2*pad - p.labelW - gap
		if key {
			availW -= keyW
		}
		availH := size.Y - 2*pad - p.labelW - gap - gap - lines*line
		return min(len(d.ranked), min(availW, availH)/p.cs)
	}
	fewest := min(matrixFewest, len(d.ranked))
	n := fit(true, 1)
	if p.key = n >= fewest && n > 0; !p.key {
		n = fit(false, 1)
	}
	if ft := p.footer(gtx, th, d.all-n, pad+p.labelW+gap, pad+p.labelW+gap+n*p.cs, p.key); n > 0 && ft[len(ft)-1].line > 0 {
		n = fit(p.key, 2) // the footer takes two lines: make room
	}
	if n < fewest || n < 1 {
		p.shown = p.shown[:0]
		p.grid = image.Rectangle{}
		hint(gtx, th, "Too small for the matrix: make the pane larger.")
		return
	}
	p.shown = append(p.shown[:0], d.ranked[:n]...)
	slices.SortFunc(p.shown, func(a, b engine.EndpointID) int { return p.eps[a].Addr.Compare(p.eps[b].Addr) })
	p.cur = image.Pt(min(p.cur.X, n-1), min(p.cur.Y, n-1))
	x0, y0 := pad+p.labelW+gap, pad+p.labelW+gap
	p.grid = image.Rect(x0, y0, x0+n*p.cs, y0+n*p.cs)
	p.draw(gtx, th, d)
	if p.hovering {
		p.drawHover(gtx, th, d)
	}
}

// at is the cell under pt as (column, row), or the label: a row's (column −1) or a column's (row
// −1); ok is false elsewhere.
func (p *Matrix) at(pt image.Point) (col, row int, ok bool) {
	n := len(p.shown)
	if n == 0 {
		return 0, 0, false
	}
	col, row = floorDivInt(pt.X-p.grid.Min.X, p.cs), floorDivInt(pt.Y-p.grid.Min.Y, p.cs)
	switch {
	case col >= 0 && col < n && row >= 0 && row < n:
		return col, row, true
	case row >= 0 && row < n && col < 0 && pt.X >= p.grid.Min.X-p.labelW-p.gap:
		return -1, row, true
	case col >= 0 && col < n && row < 0 && pt.Y >= p.grid.Min.Y-p.labelW-p.gap:
		return col, -1, true
	}
	return 0, 0, false
}

func floorDivInt(a, b int) int {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}

func (p *Matrix) cell(col, row int) (matrixCell, bool) {
	d := p.data
	c, ok := d.cells[[2]int32{d.index[p.shown[row]], d.index[p.shown[col]]}]
	return c, ok
}

func (p *Matrix) events(gtx layout.Context) {
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: p, Kinds: pointer.Press | pointer.Move | pointer.Leave | pointer.Drag | pointer.Release})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch e.Kind {
		case pointer.Press:
			if e.Buttons.Contain(pointer.ButtonPrimary) {
				p.click(e.Position.Round(), e.Modifiers)
			}
		case pointer.Move, pointer.Drag, pointer.Release:
			p.hovering, p.hover = true, e.Position
		case pointer.Leave:
			p.hovering = false
		}
	}
}

// click selects the conversation of a cell with packets, or the endpoint of a label; Ctrl adds
// or removes; anywhere else clears, unless Ctrl is held.
func (p *Matrix) click(pt image.Point, mods key.Modifiers) {
	ctrl := mods.Contain(key.ModShortcut)
	col, row, ok := p.at(pt)
	pick := func(k selKind, id uint32) {
		if ctrl {
			p.s.toggleSelected(k, id)
		} else {
			p.s.selectOnly(k, id)
		}
	}
	switch {
	case ok && col >= 0 && row >= 0:
		p.cur = image.Pt(col, row)
		if c, has := p.cell(col, row); has {
			pick(selConversations, uint32(c.conv))
			return
		}
	case ok && col < 0:
		p.cur.Y = row
		pick(selEndpoints, uint32(p.shown[row]))
		return
	case ok && row < 0:
		p.cur.X = col
		pick(selEndpoints, uint32(p.shown[col]))
		return
	}
	if !ctrl {
		p.s.clearSelection()
	}
}

// level is a count's step on the log ramp to peak, 0 to matrixLevels−1.
func level(v, peak int64) int {
	f := math.Log1p(float64(v)) / math.Log1p(float64(max(peak, 1)))
	return min(int(f*float64(matrixLevels-1)+0.5), matrixLevels-1)
}

// square is the cell's square at a ramp step: 3 dp for one packet, the cell less 2 dp at the peak.
func (p *Matrix) square(gtx layout.Context, x, y, lv int) image.Rectangle {
	lo, hi := gtx.Dp(3), p.cs-gtx.Dp(2)
	side := lo + (hi-lo)*lv/(matrixLevels-1)
	o := (p.cs - side + 1) / 2
	return image.Rect(x+o, y+o, x+o+side, y+o+side)
}

func lerpColor(a, b color.NRGBA, f float32) color.NRGBA {
	l := func(x, y uint8) uint8 { return uint8(float32(x) + (float32(y)-float32(x))*f + 0.5) }
	return color.NRGBA{R: l(a.R, b.R), G: l(a.G, b.G), B: l(a.B, b.B), A: l(a.A, b.A)}
}

// rects fills rs in one path.
func rects(ops *op.Ops, rs []image.Rectangle, c color.NRGBA) {
	if len(rs) == 0 {
		return
	}
	var path clip.Path
	path.Begin(ops)
	for _, r := range rs {
		path.MoveTo(f32.Pt(float32(r.Min.X), float32(r.Min.Y)))
		path.LineTo(f32.Pt(float32(r.Max.X), float32(r.Min.Y)))
		path.LineTo(f32.Pt(float32(r.Max.X), float32(r.Max.Y)))
		path.LineTo(f32.Pt(float32(r.Min.X), float32(r.Max.Y)))
		path.Close()
	}
	paint.FillShape(ops, c, clip.Outline{Path: path.End()}.Op())
}

func (p *Matrix) draw(gtx layout.Context, th *Theme, d *matrixData) {
	n, cs, g := len(p.shown), p.cs, p.grid
	warm := th.Playhead
	fillRect(gtx.Ops, g, th.Surface)
	// The bands of selected endpoints.
	var band []image.Rectangle
	for i, id := range p.shown {
		if p.s.strength(selEndpoints, uint32(id)) == selected {
			band = append(band, image.Rect(g.Min.X, g.Min.Y+i*cs, g.Max.X, g.Min.Y+i*cs+cs),
				image.Rect(g.Min.X+i*cs, g.Min.Y, g.Min.X+i*cs+cs, g.Max.Y))
		}
	}
	rects(gtx.Ops, band, withAlpha(warm, 0x1c))
	// Cell lines, and subnets' borders.
	var lines, borders []image.Rectangle
	bw := gtx.Dp(1.5)
	for i := 1; i < n; i++ {
		lines = append(lines, image.Rect(g.Min.X+i*cs, g.Min.Y, g.Min.X+i*cs+1, g.Max.Y), image.Rect(g.Min.X, g.Min.Y+i*cs, g.Max.X, g.Min.Y+i*cs+1))
		if subnet(p.eps[p.shown[i]].Addr) != subnet(p.eps[p.shown[i-1]].Addr) {
			borders = append(borders, image.Rect(g.Min.X+i*cs-bw/2, g.Min.Y, g.Min.X+i*cs+bw-bw/2, g.Max.Y),
				image.Rect(g.Min.X, g.Min.Y+i*cs-bw/2, g.Max.X, g.Min.Y+i*cs+bw-bw/2))
		}
	}
	rects(gtx.Ops, lines, withAlpha(th.Divider, 0x90))
	rects(gtx.Ops, borders, th.TextMuted)

	// Cells: one path per ramp step and strength.
	var peak int64 = 1
	for r := range n {
		for c := range n {
			if cl, ok := p.cell(c, r); ok {
				peak = max(peak, cl.packets)
			}
		}
	}
	var sq [3][matrixLevels][]image.Rectangle // by strength
	for r := range n {
		for c := range n {
			cl, ok := p.cell(c, r)
			if !ok {
				continue
			}
			k := p.s.strength(selConversations, uint32(cl.conv))
			lv := level(cl.packets, peak)
			sq[k][lv] = append(sq[k][lv], p.square(gtx, g.Min.X+c*cs, g.Min.Y+r*cs, lv))
		}
	}
	for lv := range matrixLevels {
		f := float32(lv) / (matrixLevels - 1)
		rects(gtx.Ops, sq[notSelected][lv], lerpColor(th.Bars, th.NodeStroke, f))
		rects(gtx.Ops, sq[carriesSelected][lv], lerpColor(withAlpha(warm, 0x60), withAlpha(warm, 0xb0), f))
		rects(gtx.Ops, sq[selected][lv], lerpColor(withAlpha(warm, 0xa0), warm, f))
	}
	if p.focused() && n > 0 {
		frame(gtx.Ops, image.Rect(g.Min.X+p.cur.X*cs, g.Min.Y+p.cur.Y*cs, g.Min.X+p.cur.X*cs+cs+1, g.Min.Y+p.cur.Y*cs+cs+1), max(gtx.Dp(1.5), 1), th.TextMuted)
	}

	// Labels: rows right-aligned, columns turned to read upwards; selected ones warm with a bar.
	gap := gtx.Dp(4)
	var bars []image.Rectangle
	for i, id := range p.shown {
		s := p.eps[id].Addr.String()
		sz := measure(gtx, th, s)
		tc := th.TextMuted
		switch p.s.strength(selEndpoints, uint32(id)) {
		case selected:
			tc = warm
			w := gtx.Dp(2.5)
			bars = append(bars, image.Rect(g.Min.X-w, g.Min.Y+i*cs, g.Min.X, g.Min.Y+i*cs+cs), image.Rect(g.Min.X+i*cs, g.Min.Y-w, g.Min.X+i*cs+cs, g.Min.Y))
		case carriesSelected:
			tc = withAlpha(warm, 0xb0)
		}
		at := image.Pt(g.Min.X-gap-sz.X, g.Min.Y+i*cs+(cs-sz.Y)/2)
		textAt(gtx, th, at, s, tc)
		p.texts = append(p.texts, shownText{s, s, image.Rectangle{Min: at, Max: at.Add(sz)}})
		cx, cy := g.Min.X+i*cs+(cs-sz.Y)/2, g.Min.Y-gap
		st := op.Affine(f32.AffineId().Rotate(f32.Point{}, -math.Pi/2).Offset(f32.Pt(float32(cx), float32(cy)))).Push(gtx.Ops)
		textAt(gtx, th, image.Point{}, s, tc)
		st.Pop()
		p.texts = append(p.texts, shownText{s, s, image.Rect(cx, cy-sz.X, cx+sz.Y, cy)})
	}
	rects(gtx.Ops, bars, warm)

	// Under the grid: what isn't shown, and how to read it.
	y := g.Max.Y + gap
	for _, ft := range p.footer(gtx, th, d.all-n, g.Min.X, g.Max.X, p.key) {
		p.text(gtx, th, image.Pt(ft.x, y+ft.line*measure(gtx, th, "+0").Y), ft.s, ft.w, th.TextMuted)
	}
	kx := g.Max.X + gtx.Dp(24)

	// The key: packets at a few steps of the same ramp.
	if !p.key {
		return
	}
	ky, keyW := g.Min.Y, gtx.Dp(matrixKeyDp-24) // the key's room from kx to the pane's padding
	p.text(gtx, th, image.Pt(kx, ky), "packets", keyW, th.TextMuted)
	ky += gtx.Dp(20)
	for v := int64(1); v <= peak; v *= 10 {
		lv := level(v, peak)
		fillRect(gtx.Ops, image.Rect(kx, ky, kx+cs, ky+cs), th.Surface)
		fillRect(gtx.Ops, p.square(gtx, kx, ky, lv), lerpColor(th.Bars, th.NodeStroke, float32(lv)/(matrixLevels-1)))
		p.text(gtx, th, image.Pt(kx+cs+gtx.Dp(8), ky+(cs-measure(gtx, th, "1").Y)/2), countText(v), keyW-cs-gtx.Dp(8), th.TextMuted)
		ky += cs + gtx.Dp(6)
	}
	p.text(gtx, th, image.Pt(kx, ky+gtx.Dp(4)), "most "+countText(peak), keyW, th.TextMuted)
}

type footText struct {
	s    string
	x, w int // where it starts and its room, in pixels
	line int // 0 or 1
}

// footer lays out the notes under a grid from gx0 to gx1: what isn't shown (more endpoints) and
// how to read it, one note a line. They start under the grid, or at the pane's padding when they
// don't fit there, and end before the key if it is drawn, else at the padding. Both share one
// line when they fit; each is shortened with "…" to its room.
func (p *Matrix) footer(gtx layout.Context, th *Theme, more, gx0, gx1 int, key bool) []footText {
	pad := gtx.Dp(10)
	x1 := gtx.Constraints.Max.X - pad
	if key {
		x1 = gx1 + gtx.Dp(12)
	}
	var notes []string
	if more > 0 {
		notes = append(notes, fmt.Sprintf("+%d more endpoints, not shown", more))
	}
	notes = append(notes, "rows send, columns receive")
	widest, both := 0, gtx.Dp(24)*(len(notes)-1)
	for _, s := range notes {
		w := measure(gtx, th, s).X
		widest, both = max(widest, w), both+w
	}
	x0 := gx0
	if x1-x0 < widest {
		x0 = pad
	}
	if len(notes) == 2 && both <= x1-x0 {
		w := measure(gtx, th, notes[1]).X
		return []footText{{notes[0], x0, x1 - x0 - w, 0}, {notes[1], x1 - w, w, 0}}
	}
	var out []footText
	for i, s := range notes {
		out = append(out, footText{s, x0, x1 - x0, i})
	}
	return out
}

// text draws s at at, shortened with "…" to w pixels, and keeps where it went.
func (p *Matrix) text(gtx layout.Context, th *Theme, at image.Point, s string, w int, c color.NRGBA) image.Point {
	t := s
	for r := []rune(s); len(r) > 0 && measure(gtx, th, t).X > w; {
		r = r[:len(r)-1]
		t = strings.TrimRight(string(r), " ,") + "…"
	}
	sz := textAt(gtx, th, at, t, c)
	p.texts = append(p.texts, shownText{t, s, image.Rectangle{Min: at, Max: at.Add(sz)}})
	return sz
}

// drawHover outlines the cell or label under the pointer and shows its numbers.
func (p *Matrix) drawHover(gtx layout.Context, th *Theme, d *matrixData) {
	col, row, ok := p.at(p.hover.Round())
	if !ok {
		return
	}
	cs, g := p.cs, p.grid
	var rows []string
	switch {
	case col >= 0 && row >= 0:
		frame(gtx.Ops, image.Rect(g.Min.X+col*cs, g.Min.Y+row*cs, g.Min.X+col*cs+cs+1, g.Min.Y+row*cs+cs+1), max(gtx.Dp(1.5), 1), th.Playhead)
		rows = []string{p.eps[p.shown[row]].Addr.String() + " → " + p.eps[p.shown[col]].Addr.String(), "no packets"}
		if c, has := p.cell(col, row); has {
			rows[1] = totals(c.packets, c.bytes)
		}
	default:
		id := p.shown[max(col, row)]
		s := d.sums[id]
		rows = []string{p.eps[id].Addr.String(), totals(s[0], s[1]) + " sent and received"}
	}
	at := p.hover.Round().Add(image.Pt(gtx.Dp(14), gtx.Dp(14)))
	w := 0
	for _, r := range rows {
		w = max(w, len([]rune(r)))
	}
	size := gtx.Constraints.Max
	estW, estH := gtx.Dp(unit.Dp(7*w+20)), len(rows)*gtx.Dp(18)+gtx.Dp(12)
	at.X = max(min(at.X, size.X-estW-gtx.Dp(4)), gtx.Dp(4))
	if at.Y+estH > size.Y {
		at.Y = max(p.hover.Round().Y-estH-gtx.Dp(8), gtx.Dp(4))
	}
	box(gtx, th, at, rows, nil)
}

// textAt draws s at 11 sp with its top left at at and returns its size.
func textAt(gtx layout.Context, th *Theme, at image.Point, s string, c color.NRGBA) image.Point {
	st := op.Offset(at).Push(gtx.Ops)
	defer st.Pop()
	l := material.Label(th.M, unit.Sp(11), s)
	l.Color, l.MaxLines = c, 1
	gtx.Constraints = layout.Constraints{Max: image.Pt(1<<20, 1<<20)}
	return l.Layout(gtx).Size
}

// measure is textAt's size for s, drawing nothing.
func measure(gtx layout.Context, th *Theme, s string) image.Point {
	m := op.Record(gtx.Ops)
	sz := textAt(gtx, th, image.Point{}, s, th.Text)
	m.Stop()
	return sz
}

// countText writes a count short: 950, 1.2k, 34k, 1.2M.
func countText(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprint(n)
	case n < 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	case n < 1_000_000:
		return fmt.Sprintf("%dk", n/1000)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1e6)
}

func (p *Matrix) commands() []command {
	ctrl := key.ModShortcut
	has := func() bool { return len(p.shown) > 0 }
	move := func(title string, k key.Name, dx, dy int) command {
		return command{title: title + " (Matrix)", keys: []key.Filter{{Name: k}}, ok: has, focused: true, run: func() {
			n := len(p.shown)
			p.cur = image.Pt(max(min(p.cur.X+dx, n-1), 0), max(min(p.cur.Y+dy, n-1), 0))
		}}
	}
	pick := func(toggle bool) func() {
		return func() {
			c, ok := p.cell(p.cur.X, p.cur.Y)
			switch {
			case !ok:
			case toggle:
				p.s.toggleSelected(selConversations, uint32(c.conv))
			default:
				p.s.selectOnly(selConversations, uint32(c.conv))
			}
		}
	}
	return []command{
		move("Cell up", key.NameUpArrow, 0, -1),
		move("Cell down", key.NameDownArrow, 0, 1),
		move("Cell left", key.NameLeftArrow, -1, 0),
		move("Cell right", key.NameRightArrow, 1, 0),
		{title: "Select cell (Matrix)", keys: []key.Filter{{Name: key.NameReturn}, {Name: key.NameEnter}}, ok: has, focused: true, run: pick(false)},
		{title: "Add or remove cell (Matrix)", keys: []key.Filter{{Name: key.NameReturn, Required: ctrl}, {Name: key.NameEnter, Required: ctrl}}, ok: has, focused: true, run: pick(true)},
	}
}

// menuAt is the item at pt for a right-click menu (D141): a cell's conversation or a label's
// endpoint, as a click selects.
func (p *Matrix) menuAt(pt image.Point) (menuItem, bool) {
	col, row, ok := p.at(pt)
	if !ok {
		return menuItem{}, false
	}
	return p.menuCell(col, row)
}

// menuFocused is the cell cursor's conversation, with the menu below the cell.
func (p *Matrix) menuFocused() (menuItem, image.Point, bool) {
	if n := len(p.shown); p.cur.X < 0 || p.cur.Y < 0 || p.cur.X >= n || p.cur.Y >= n {
		return menuItem{}, image.Point{}, false
	}
	it, ok := p.menuCell(p.cur.X, p.cur.Y)
	return it, p.grid.Min.Add(image.Pt(p.cur.X*p.cs, (p.cur.Y+1)*p.cs)), ok
}

// menuCell is the item of a cell, or of a row's label (col −1) or a column's (row −1).
func (p *Matrix) menuCell(col, row int) (menuItem, bool) {
	k, id := selEndpoints, uint32(0)
	switch {
	case col >= 0 && row >= 0:
		c, has := p.cell(col, row)
		if !has {
			return menuItem{}, false
		}
		k, id = selConversations, uint32(c.conv)
	case col < 0:
		id = uint32(p.shown[row])
	default:
		id = uint32(p.shown[col])
	}
	return menuItem{kind: k, ids: []uint32{id}, text: itemCopyText(p.s.capture, k, id)}, true
}

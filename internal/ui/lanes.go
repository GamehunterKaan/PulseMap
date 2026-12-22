package ui

import (
	"cmp"
	"context"
	"fmt"
	"image"
	"image/color"
	"math"
	"slices"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The Lanes pane (D126(4), P4): the busiest conversations in the window and filter, one lane
// each, A→B above the midline and B→A below, in buckets across the window; the playhead a line.
// The engine scans the window for them off the frame (View.Lanes, S22). The scale is the user's:
// one linear scale for all lanes, a scale per lane, or one log scale for all lanes.

func init() {
	registerPane(PaneLanes, func(v *View) pane {
		p := &Lanes{s: &v.shared, wake: v.redraw, focused: func() bool { return v.hasFocus(PaneLanes) },
			scale: &v.prefs.settings.LanesScale, save: v.setLanesScale}
		p.reset()
		return p
	})
}

const (
	lanesMost    = 500 // lanes counted per window (D126(4))
	laneDp       = 34  // a lane's height
	laneBucketDp = 3   // a bucket's width: a 2 dp bar and a 1 dp gap
	lanesTopDp   = 26  // the caption line
	lanesLabelDp = 60  // the narrowest the names may be
	lanesPlotDp  = 40  // the narrowest the bars may be
	lanesWheel   = 3   // lanes per wheel notch
	lanesSettle  = 250 * time.Millisecond
)

// The scales (D126(4)).
const (
	lanesLinear = "linear" // one linear scale for all lanes: the default
	lanesLane   = "lane"   // a linear scale per lane
	lanesLog    = "log"    // one log scale for all lanes
)

var lanesScales = []struct{ name, chip, title string }{
	{lanesLinear, "one scale", "one linear scale for all lanes"},
	{lanesLane, "per lane", "a scale per lane"},
	{lanesLog, "log", "one log scale for all lanes"},
}

// Lanes is the Lanes pane.
type Lanes struct {
	s       *shared
	wake    func()
	focused func() bool
	scale   *string      // settings.json's lanesScale: read when drawn, as settings load after the panes
	save    func(string) // sets and saves it

	data    *lanesData      // what is drawn
	job     *lanesJob       // the count running, if any
	results chan *lanesData // counts made off the frame

	wantN   int // buckets the pane's width asks for, and since when
	wantAt  time.Time
	top     int // the first lane shown
	cur     int // the lane cursor
	shownN  int // lanes that fit, last frame
	wheel   wheelSteps
	labelW  int // the widest name: the names' column is at most this
	labelOf *lanesData
	names   int  // the names' column, last frame
	scaleAt bool // the caption has room for "Scale:"
	small   bool // the pane said it is too small, last frame

	hovering bool
	hover    f32.Point
	bars     paint.ImageOp // the lanes' bars as drawn, and what they were drawn for
	barsOf   *lanesData
	barsKey  string
	chips    [3]image.Rectangle // the caption's scale chips, last frame
	plot     image.Rectangle    // the lanes' bars, last frame
	laneH    int
}

// lanesData is one count: the busiest conversations and their lanes over a window.
type lanesData struct {
	totals *windowTotals
	window engine.Window
	filter *engine.Filter
	whole  bool // over the whole capture, not a zoomed window
	n      int  // buckets
	all    int  // conversations with packets in the window
	lanes  []engine.Lane
	sums   [][2]int64 // by lane: packets A→B and B→A
	peak   int64      // the busiest bucket of all the lanes, so the scale holds while scrolling
	peaks  []int64    // by lane

	cancelled bool // stopped before its end: nothing above but totals, window and filter
}

type lanesJob struct {
	window engine.Window
	filter *engine.Filter
	whole  bool // as lanesData's
	cancel context.CancelFunc
}

func (p *Lanes) reset() {
	p.stop()
	*p = Lanes{s: p.s, wake: p.wake, focused: p.focused, scale: p.scale, save: p.save, results: make(chan *lanesData, 1)}
}

func (p *Lanes) stop() {
	if p.job != nil {
		p.job.cancel()
	}
}

// countLanes ranks t's conversations by packets and asks the engine for the busiest lanes.
func countLanes(ctx context.Context, v *engine.View, t *windowTotals, n int) *lanesData {
	act := slices.Clone(t.convs)
	slices.SortStableFunc(act, func(a, b engine.ConversationActivity) int { return cmp.Compare(b.Packets, a.Packets) })
	ids := make([]engine.ConversationID, min(len(act), lanesMost))
	for i := range ids {
		ids[i] = act[i].Conv
	}
	d := &lanesData{totals: t, window: t.window, filter: t.filter, n: n, all: len(act)}
	d.lanes = v.Lanes(ctx, t.window, n, ids)
	if d.lanes == nil && len(ids) > 0 {
		return &lanesData{totals: t, window: t.window, filter: t.filter, cancelled: true}
	}
	d.peak = 1
	d.sums, d.peaks = make([][2]int64, len(d.lanes)), make([]int64, len(d.lanes))
	for i, l := range d.lanes {
		d.peaks[i] = 1
		for k := range n {
			a, b := l.FromA[k].Packets, l.FromB[k].Packets
			d.sums[i][0] += a
			d.sums[i][1] += b
			d.peaks[i] = max(d.peaks[i], a, b)
		}
		d.peak = max(d.peak, d.peaks[i])
	}
	return d
}

// count starts a count of t in n buckets; a count of another window or filter is cancelled,
// one of the same that is only older (the capture grew) is let finish first.
func (p *Lanes) count(t *windowTotals, n int) {
	ctx, cancel := context.WithCancel(context.Background())
	p.job = &lanesJob{window: t.window, filter: t.filter, whole: !p.s.zoomed, cancel: cancel}
	v, whole := p.s.view(), p.job.whole
	count := func() *lanesData {
		d := countLanes(ctx, v, t, n)
		d.whole = whole
		return d
	}
	if p.s.scan.still {
		p.results <- count()
		return
	}
	out, wake := p.results, p.wake
	go func() {
		out <- count()
		if wake != nil {
			wake()
		}
	}()
}

// moved reports whether t is of another window or filter than a count over w and f. The whole
// capture's window growing as it is indexed is not another window (SPEC section 6).
func (p *Lanes) moved(t *windowTotals, w engine.Window, f *engine.Filter, whole bool) bool {
	return f != t.filter || w != t.window && (p.s.zoomed || !whole)
}

func (p *Lanes) receive() {
	select {
	case d := <-p.results:
		p.job.cancel()
		p.job = nil
		if !d.cancelled {
			p.data = d
			p.top, p.cur = min(p.top, max(len(d.lanes)-1, 0)), min(p.cur, max(len(d.lanes)-1, 0))
		}
	default:
	}
}

func (p *Lanes) layout(gtx layout.Context, th *Theme) {
	if p.s.capture == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	p.receive()
	size := gtx.Constraints.Max
	pad := gtx.Dp(10)
	p.laneH = gtx.Dp(laneDp)
	// Below room for the chips, a lane, and a short name beside a few bars, say so (#39).
	chipsW, scaleW := p.chipsWidth(gtx, th)
	most := size.X - 2*pad - gtx.Dp(18) - gtx.Dp(lanesPlotDp) // the names' widest
	if p.small = chipsW > size.X-2*pad || most < gtx.Dp(lanesLabelDp) || size.Y < gtx.Dp(lanesTopDp)+p.laneH; p.small {
		p.chips = [3]image.Rectangle{}
		hint(gtx, th, "Too small for the lanes: make the pane larger.")
		return
	}
	p.scaleAt = chipsW+scaleW <= size.X-2*pad
	tot := p.s.totals()
	if tot == nil {
		hint(gtx, th, "Counting the window…")
		return
	}

	// Labels first: the plot takes the width they leave. Placed again below once lanes counted in
	// this frame land, so their first frame has their names (#48).
	var x0, x1, n int
	place := func() {
		if p.data != nil && p.labelOf != p.data {
			p.labelW, p.labelOf = 0, p.data
			for _, l := range p.data.lanes {
				p.labelW = max(p.labelW, measure(gtx, th, p.name(l.Conv)).X)
			}
		}
		p.names = min(p.labelW, most)
		x0, x1 = pad+p.names+gtx.Dp(12), size.X-pad-gtx.Dp(6)
		n = max((x1-x0)/gtx.Dp(laneBucketDp), 1)
	}
	place()
	if n != p.wantN {
		p.wantN, p.wantAt = n, gtx.Now
	}
	if j := p.job; j != nil && p.moved(tot, j.window, j.filter, j.whole) {
		j.cancel() // superseded: its result is dropped when it lands
	}
	settled := p.s.scan.still || gtx.Now.Sub(p.wantAt) >= lanesSettle
	stale := p.data == nil || p.data.totals != tot || (p.data.n != n && settled)
	if p.job == nil && stale {
		p.count(tot, n)
		p.receive()
	} else if p.job == nil && p.data != nil && p.data.n != n {
		gtx.Execute(op.InvalidateCmd{At: p.wantAt.Add(lanesSettle)}) // the width is still moving: stretch the old lanes
	}
	if p.labelOf != p.data {
		place()
		if p.data != nil && p.data.n != n {
			gtx.Execute(op.InvalidateCmd{}) // counted for a plot before the names: count again for this one
		}
	}
	d := p.data
	if d != nil && p.moved(tot, d.window, d.filter, d.whole) && p.job != nil {
		d = nil // another window or filter is being counted: the old lanes would mislead
	}
	if d == nil {
		hint(gtx, th, "Counting the lanes…")
		return
	}
	if d.all == 0 {
		hint(gtx, th, "No conversations with packets in the window.")
		return
	}

	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, p)
	area.Pop()
	p.events(gtx, d)

	topH := gtx.Dp(lanesTopDp)
	p.shownN = max((size.Y-topH)/p.laneH, 1)
	p.top = max(min(p.top, len(d.lanes)-p.shownN), 0)
	k := min(p.shownN, len(d.lanes)-p.top)
	p.plot = image.Rect(x0, topH, x1, topH+k*p.laneH)
	p.caption(gtx, th, d, k)
	p.draw(gtx, th, d, k, pad)
	if len(d.lanes) > p.shownN { // where the lanes shown are among them all
		trackR := image.Rect(size.X-gtx.Dp(4), topH, size.X, size.Y)
		fillRect(gtx.Ops, trackR, th.Surface)
		h := trackR.Dy()
		a, b := h*p.top/len(d.lanes), h*(p.top+k)/len(d.lanes)
		fillRect(gtx.Ops, image.Rect(trackR.Min.X, topH+a, trackR.Max.X, topH+max(b, a+gtx.Dp(8))), th.TextMuted)
	}
	if p.hovering {
		p.drawHover(gtx, th, d)
	}
}

func (p *Lanes) name(c engine.ConversationID) string {
	eps, cv := p.s.capture.Endpoints(), p.s.capture.Conversations()[c]
	return eps[cv.A].Addr.String() + " ↔ " + eps[cv.B].Addr.String()
}

// caption draws the scale chips and how many lanes there are.
func (p *Lanes) caption(gtx layout.Context, th *Theme, d *lanesData, k int) {
	size, topH, pad := gtx.Constraints.Max, gtx.Dp(lanesTopDp), gtx.Dp(10)
	fillRect(gtx.Ops, image.Rect(0, 0, size.X, topH), th.Surface)
	x := pad
	if p.scaleAt { // the first to give way
		x += fitText(gtx, th, image.Pt(pad, gtx.Dp(6)), "Scale:", size.X-2*pad, th.TextMuted).X + gtx.Dp(8)
	}
	for i, sc := range lanesScales {
		sz := measure(gtx, th, sc.chip)
		r := image.Rect(x, gtx.Dp(3), x+sz.X+gtx.Dp(16), topH-gtx.Dp(3))
		tc := th.TextMuted
		if *p.scale == sc.name {
			fillRect(gtx.Ops, r, th.Divider)
			tc = th.Text
		}
		frame(gtx.Ops, r, max(gtx.Dp(1), 1), th.Divider)
		fitText(gtx, th, image.Pt(r.Min.X+gtx.Dp(8), r.Min.Y+(r.Dy()-sz.Y)/2), sc.chip, sz.X, tc)
		p.chips[i] = r
		x = r.Max.X + gtx.Dp(6)
	}
	note := fmt.Sprintf("lanes %d–%d of %d", p.top+1, p.top+k, len(d.lanes))
	if d.all > len(d.lanes) {
		note += fmt.Sprintf(" (the busiest; %d conversations in the window)", d.all)
	}
	if p.job != nil {
		note += " · counting…"
	}
	x += gtx.Dp(12) // right-aligned in what the chips leave, shortened with "…" or left out
	nx := max(size.X-pad-measure(gtx, th, note).X, x)
	fitText(gtx, th, image.Pt(nx, gtx.Dp(6)), note, size.X-pad-nx, th.TextMuted)
}

// chipsWidth is how wide the caption's scale chips are, and what "Scale:" before them adds.
func (p *Lanes) chipsWidth(gtx layout.Context, th *Theme) (chips, scale int) {
	for _, sc := range lanesScales {
		chips += measure(gtx, th, sc.chip).X + gtx.Dp(16) + gtx.Dp(6)
	}
	return chips - gtx.Dp(6), measure(gtx, th, "Scale:").X + gtx.Dp(8)
}

// height is a bucket's bar height in pixels for p packets, at most half; a bucket with packets
// is at least 1 px.
func (p *Lanes) height(d *lanesData, lane int, v int64, half int) int {
	if v == 0 {
		return 0
	}
	var f float64
	switch *p.scale {
	case lanesLane:
		f = float64(v) / float64(d.peaks[lane])
	case lanesLog:
		f = math.Log1p(float64(v)) / math.Log1p(float64(d.peak))
	default:
		f = float64(v) / float64(d.peak)
	}
	return max(1, int(f*float64(half)+0.5))
}

func (p *Lanes) draw(gtx layout.Context, th *Theme, d *lanesData, k, pad int) {
	size, pl, lh := gtx.Constraints.Max, p.plot, p.laneH
	warm := th.Playhead
	half := lh/2 - gtx.Dp(3)
	bw := float64(pl.Dx()) / float64(d.n)
	var tint, lit, divs, mids, sel []image.Rectangle
	strengths := make([]strength, k)
	for i := range k {
		li := p.top + i
		l := d.lanes[li]
		y := pl.Min.Y + i*lh
		mid := y + lh/2
		st := p.s.strength(selConversations, uint32(l.Conv))
		strengths[i] = st
		switch st {
		case selected:
			tint = append(tint, image.Rect(0, y, size.X, y+lh))
			sel = append(sel, image.Rect(0, y, gtx.Dp(3), y+lh))
		case carriesSelected:
			lit = append(lit, image.Rect(0, y, size.X, y+lh))
		}
		divs = append(divs, image.Rect(0, y+lh-1, size.X, y+lh))
		mids = append(mids, image.Rect(pl.Min.X, mid, pl.Max.X, mid+1))
		tc, mc := th.Text, th.TextMuted
		if st != notSelected {
			tc, mc = th.WarmText, th.WarmText // opaque: 4.5:1 on the tint in light too (#48)
		}
		fitText(gtx, th, image.Pt(pad, y+gtx.Dp(2)), p.name(l.Conv), p.names, tc)
		fitText(gtx, th, image.Pt(pad, y+gtx.Dp(17)), fmt.Sprintf("↑ %s   ↓ %s packets", countText(d.sums[li][0]), countText(d.sums[li][1])), p.names, mc)
	}
	rects(gtx.Ops, tint, th.TintStrong)
	rects(gtx.Ops, lit, th.Tint)
	rects(gtx.Ops, divs, th.Divider)
	rects(gtx.Ops, mids, withAlpha(th.Divider, 0xc0))
	rects(gtx.Ops, sel, warm)
	// The bars: thousands of small rectangles, too many for a path every frame (S2), so drawn
	// into an image when they change and shown as one; a playing frame only moves the playhead.
	key := fmt.Sprint(d.n, p.top, k, pl.Size(), half, *p.scale, strengths, th.EdgeActive, warm, th.Background, th.Tint, th.TintStrong)
	if p.barsOf != d || p.barsKey != key {
		p.barsOf, p.barsKey = d, key
		img := image.NewRGBA(image.Rectangle{Max: pl.Size()})
		// Opaque: each bar is its colour already blended over the lane under it, in linear light as
		// Gio blends shapes, so no backend's blending of a see-through image can change it (#50).
		cols := [3]color.NRGBA{notSelected: th.EdgeActive, carriesSelected: withAlpha(warm, 0xb0), selected: warm}
		under := [3]color.NRGBA{notSelected: th.Background, carriesSelected: linearOver(th.Tint, th.Background),
			selected: linearOver(th.TintStrong, th.Background)}
		for i := range k {
			li := p.top + i
			l := d.lanes[li]
			mid := i*lh + lh/2
			c := color.RGBAModel.Convert(linearOver(cols[strengths[i]], under[strengths[i]])).(color.RGBA)
			for b := range d.n {
				x := int(float64(b) * bw)
				w := max(int(float64(b+1)*bw)-x-1, 1)
				if up := p.height(d, li, l.FromA[b].Packets, half); up > 0 {
					fillRGBA(img, image.Rect(x, mid-up, x+w, mid), c)
				}
				if dn := p.height(d, li, l.FromB[b].Packets, half); dn > 0 {
					fillRGBA(img, image.Rect(x, mid+1, x+w, mid+1+dn), c)
				}
			}
		}
		p.bars = paint.NewImageOp(img)
	}
	st := op.Offset(pl.Min).Push(gtx.Ops)
	p.bars.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	st.Pop()
	if p.focused() && p.cur >= p.top && p.cur < p.top+k {
		y := pl.Min.Y + (p.cur-p.top)*lh
		frame(gtx.Ops, image.Rect(0, y, size.X, y+lh), max(gtx.Dp(1.5), 1), th.TextMuted)
	}
	// The playhead across every lane.
	if w := d.window.End - d.window.Start; w > 0 && p.s.playhead >= d.window.Start && p.s.playhead <= d.window.End {
		x := pl.Min.X + int(float64(pl.Dx())*float64(p.s.playhead-d.window.Start)/float64(w))
		fillRect(gtx.Ops, image.Rect(x, pl.Min.Y, x+max(gtx.Dp(1.5), 1), pl.Max.Y), warm)
	}
}

// laneAt is the lane under pt, −1 if none, and the bucket under it, −1 over the labels.
func (p *Lanes) laneAt(d *lanesData, pt image.Point) (lane, bucket int) {
	if p.laneH == 0 || pt.Y < p.plot.Min.Y || pt.Y >= p.plot.Max.Y {
		return -1, -1
	}
	lane = p.top + (pt.Y-p.plot.Min.Y)/p.laneH
	bucket = -1
	if pt.X >= p.plot.Min.X && pt.X < p.plot.Max.X {
		bucket = (pt.X - p.plot.Min.X) * d.n / p.plot.Dx()
	}
	return lane, bucket
}

func (p *Lanes) events(gtx layout.Context, d *lanesData) {
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: p, Kinds: pointer.Press | pointer.Move | pointer.Drag | pointer.Release | pointer.Leave | pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32}})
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
				p.click(d, e.Position.Round(), e.Modifiers)
			}
		case pointer.Scroll:
			p.top += p.wheel.add(e.Scroll.Y, lanesWheel)
			p.hovering, p.hover = true, e.Position
		case pointer.Move, pointer.Drag, pointer.Release:
			p.hovering, p.hover = true, e.Position
		case pointer.Leave:
			p.hovering = false
		}
	}
}

// click picks a scale chip, or selects the lane's conversation (Ctrl adds or removes); below
// the lanes it clears, unless Ctrl is held.
func (p *Lanes) click(d *lanesData, pt image.Point, mods key.Modifiers) {
	for i, r := range p.chips {
		if pt.In(r) {
			p.setScale(lanesScales[i].name)
			return
		}
	}
	if pt.Y < p.plot.Min.Y {
		return
	}
	ctrl := mods.Contain(key.ModShortcut)
	lane, _ := p.laneAt(d, pt)
	switch {
	case lane >= 0 && ctrl:
		p.s.toggleSelected(selConversations, uint32(d.lanes[lane].Conv))
		p.cur = lane
	case lane >= 0:
		p.s.selectOnly(selConversations, uint32(d.lanes[lane].Conv))
		p.cur = lane
	case !ctrl:
		p.s.clearSelection()
	}
}

// setScale sets the scale and keeps it in settings.json (D126(4)).
func (p *Lanes) setScale(s string) { p.save(s) }

// bucketStart is where bucket b starts. In float64: the window times b overflows int64 in a long
// capture, such as one with a packet stamped 1970.
func (d *lanesData) bucketStart(b int) time.Duration {
	return d.window.Start + time.Duration(float64(d.window.End-d.window.Start)*float64(b)/float64(d.n))
}

// drawHover shows the lane's numbers: over a bucket, its time and packets each way.
func (p *Lanes) drawHover(gtx layout.Context, th *Theme, d *lanesData) {
	lane, b := p.laneAt(d, p.hover.Round())
	if lane < 0 || lane >= len(d.lanes) {
		return
	}
	l := d.lanes[lane]
	rows := []string{p.name(l.Conv)}
	if b >= 0 {
		rows = append(rows, timeText(p.s.capture.Start(), d.bucketStart(b), p.s.capture.Span()), fmt.Sprintf("↑ %d   ↓ %d packets", l.FromA[b].Packets, l.FromB[b].Packets))
		x := p.plot.Min.X + b*p.plot.Dx()/d.n
		y := p.plot.Min.Y + (lane-p.top)*p.laneH
		frame(gtx.Ops, image.Rect(x-1, y, x+p.plot.Dx()/d.n+1, y+p.laneH), max(gtx.Dp(1), 1), th.Playhead)
	} else {
		c, _ := p.s.totals().conv(l.Conv)
		rows = append(rows, totals(c.Packets, c.Bytes), fmt.Sprintf("↑ %d   ↓ %d packets", d.sums[lane][0], d.sums[lane][1]))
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

// move moves the lane cursor by delta, keeping it in view.
func (p *Lanes) move(delta int) {
	if p.data == nil || len(p.data.lanes) == 0 {
		return
	}
	p.cur = max(min(p.cur+delta, len(p.data.lanes)-1), 0)
	if p.cur < p.top {
		p.top = p.cur
	}
	if p.cur >= p.top+p.shownN {
		p.top = p.cur - p.shownN + 1
	}
}

func (p *Lanes) commands() []command {
	ctrl := key.ModShortcut
	has := func() bool { return p.data != nil && len(p.data.lanes) > 0 }
	page := func() int { return max(p.shownN-1, 1) }
	cmds := []command{
		{title: "Previous lane (Lanes)", keys: []key.Filter{{Name: key.NameUpArrow}}, ok: has, focused: true, run: func() { p.move(-1) }},
		{title: "Next lane (Lanes)", keys: []key.Filter{{Name: key.NameDownArrow}}, ok: has, focused: true, run: func() { p.move(1) }},
		{title: "Page up (Lanes)", keys: []key.Filter{{Name: key.NamePageUp}}, ok: has, focused: true, run: func() { p.move(-page()) }},
		{title: "Page down (Lanes)", keys: []key.Filter{{Name: key.NamePageDown}}, ok: has, focused: true, run: func() { p.move(page()) }},
		{title: "Select lane (Lanes)", keys: []key.Filter{{Name: key.NameReturn}, {Name: key.NameEnter}}, ok: has, focused: true,
			run: func() { p.s.selectOnly(selConversations, uint32(p.data.lanes[p.cur].Conv)) }},
		{title: "Add or remove lane (Lanes)", keys: []key.Filter{{Name: key.NameReturn, Required: ctrl}, {Name: key.NameEnter, Required: ctrl}}, ok: has, focused: true,
			run: func() { p.s.toggleSelected(selConversations, uint32(p.data.lanes[p.cur].Conv)) }},
	}
	for _, sc := range lanesScales {
		cmds = append(cmds, command{title: "Lanes scale: " + sc.title, run: func() { p.setScale(sc.name) },
			ok: func() bool { return *p.scale != sc.name }})
	}
	return cmds
}

// fillRGBA fills r of img, clipped to it, with the premultiplied colour c, blended over what is
// there.
func fillRGBA(img *image.RGBA, r image.Rectangle, c color.RGBA) {
	r = r.Intersect(img.Rect)
	ia := 255 - uint32(c.A)
	for y := r.Min.Y; y < r.Max.Y; y++ {
		px := img.Pix[img.PixOffset(r.Min.X, y):img.PixOffset(r.Max.X, y)]
		for i := 0; i < len(px); i += 4 {
			px[i] = uint8(uint32(c.R) + uint32(px[i])*ia/255)
			px[i+1] = uint8(uint32(c.G) + uint32(px[i+1])*ia/255)
			px[i+2] = uint8(uint32(c.B) + uint32(px[i+2])*ia/255)
			px[i+3] = uint8(uint32(c.A) + uint32(px[i+3])*ia/255)
		}
	}
}

// menuAt is the item at pt for a right-click menu (D141): the lane's conversation.
func (p *Lanes) menuAt(pt image.Point) (menuItem, bool) {
	if p.data == nil {
		return menuItem{}, false
	}
	lane, _ := p.laneAt(p.data, pt)
	return p.menuLane(lane)
}

// menuFocused is the lane cursor's conversation, with the menu below the lane.
func (p *Lanes) menuFocused() (menuItem, image.Point, bool) {
	if p.cur < p.top || p.cur >= p.top+p.shownN {
		return menuItem{}, image.Point{}, false
	}
	it, ok := p.menuLane(p.cur)
	return it, image.Pt(0, p.plot.Min.Y+(p.cur-p.top+1)*p.laneH), ok
}

func (p *Lanes) menuLane(lane int) (menuItem, bool) {
	if p.data == nil || lane < 0 || lane >= len(p.data.lanes) {
		return menuItem{}, false
	}
	id := uint32(p.data.lanes[lane].Conv)
	return menuItem{kind: selConversations, ids: []uint32{id}, text: itemCopyText(p.s.capture, selConversations, id)}, true
}

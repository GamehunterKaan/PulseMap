package ui

import (
	"cmp"
	"fmt"
	"image"
	"math"
	"net/netip"
	"slices"
	"time"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Graph is the Graph pane (SPEC §6; D70–D72, D74): endpoints as nodes, conversations as edges,
// packets as pulses travelling along them while the playhead passes. The layout runs on its own
// goroutine; the busiest drawnMost endpoints are drawn and the rest counted in a note.
type Graph struct {
	wake   func()        // asks for a frame; the layout and the counting goroutines call it
	worker *layoutWorker // started on the first frame; nil after stop
	still  *forceLayout  // tests only: counting and layout run on the frame goroutine, settled

	// What is drawn: counted off the frame when the index grows, at most twice a second while
	// indexing, as copying and sorting the tables of a large capture takes longer than a frame.
	*graphData
	counting   bool
	ring       pulseRing
	counted    chan *graphData
	countAt    time.Time
	sentAspect float32

	// Where the nodes are. shown eases towards the published positions, so groups that merge or
	// are repacked move rather than jump (D71).
	snap    *layoutSnap
	target  []f32.Point // the snapshot's positions by endpoint ID, valid where inSnap
	inSnap  []bool
	shown   []f32.Point // world, by endpoint ID
	placed  []bool
	shownAt time.Time

	// The view: the world point at the pane's centre and pixels per world unit.
	centre   f32.Point
	scale    float32
	fitScale float32 // the scale that fits every drawn endpoint: zoom is scale / fitScale
	hasView  bool
	manual   bool // panned or zoomed: the view stops fitting until "Fit to view"
	size     image.Point
	dp       float32 // pixels per dp, last frame

	shownN   int // endpoints shown this frame: the busiest of drawn that the zoom has room for
	dragging bool
	last     f32.Point
	hovering bool
	hover    f32.Point

	// scratch, reused every frame
	gen       uint32      // this frame's number: marks visGen and active
	scr       []f32.Point // screen position by endpoint ID, valid where visible
	visGen    []uint32    // by endpoint ID: gen when on screen this frame
	radius    []float32   // node radius by endpoint ID
	active    []uint32    // by index in edges: gen while carrying pulses
	edgePk    []int64     // by index in edges: packets in the pulse window, when active
	busy      []int32     // the edges carrying pulses this frame, busiest first once sorted
	pulses    [4][]f32.Point
	legend    [4]int64
	stride    int
	segs      [3][]f32.Point
	segActive []f32.Point
	ctrs      []f32.Point
	rads      []float32
	labels    []image.Rectangle // placed this frame: the legend, the note, then address labels
	nodeRects []image.Rectangle
	inked     edgeGrid // which cells of the pane edges cross, for labels to keep off
}

// graphData is one count of what the Graph draws. It is never changed once counted.
type graphData struct {
	changes   uint64 // the index's change count when counted
	done      bool   // indexing had ended
	eps       []engine.Endpoint
	convs     []engine.Conversation
	epBytes   []int64 // over the whole capture, by endpoint ID
	epPackets []int64
	convBytes []int64 // by conversation ID
	convPacks []int64
	drawn     []int32   // endpoint IDs drawn, busiest first
	slot      []int32   // endpoint ID → index in drawn, or -1 when not drawn
	edges     []int32   // conversation IDs drawn: both ends drawn, not a loop
	edgeOf    []int32   // conversation ID → index in edges, or -1
	edgeTier  []uint8   // by index in edges: brighter and wider with traffic
	hidden    int       // endpoints not drawn
	share     []float32 // by slot: the square root of bytes over the busiest's
	layout    layoutGraph
}

// drawnMost is how many endpoints are drawn, busiest first (D71, D44; spike S13). Tests lower it.
var drawnMost = 500

const (
	maxPulses    = 2000 // per frame; more are sampled (D44, SPEC §6)
	pulseRadius  = 3.5  // dp (D74)
	labelMost    = 200  // address labels per frame, busiest first, where they fit
	refreshEvery = 500 * time.Millisecond
	easeTime     = 0.12 // seconds: how fast shown positions and the fitted view follow
	minScale     = 0.2  // dp per world unit
	maxScale     = 400
	maxFitScale  = 60 // a small graph isn't blown up to fill the pane
	zoomStep     = 1.25
)

// graphLook holds the Graph's tunable look (D77–D83), in one place so variants can be rendered
// for the product owner (D80, D83). Density is D81's pick.
type graphLook struct {
	minSep     float32 // world units the layout keeps between two quiet nodes (D78); an edge is about 1
	cellDp     float32 // pane room per endpoint shown at the fitted view: the readable limit (D77)
	fill       float32 // a node's diameter as a share of its room on screen, so nodes never overlap
	sizeMinDp  float32 // node radius for the quietest shown endpoint, room allowing
	sizeMaxDp  float32 // and for the busiest
	hub        float32 // the busiest endpoint's room as a multiple of minSep; 1: all alike (D83)
	pull       float32 // how strongly the layout pulls endpoints of one subnet together (D83)
	soften     float32 // how much weaker a hub's edges pull in the layout, 0 to 1 (D83)
	edgeDim    float32 // every edge's alpha as a share of its tier's (D82)
	fade       float32 // how fast edges fade further as they cover more of the pane (D82)
	fadeFloor  float32 // the faintest an edge gets, as a share of its tier's alpha
	brightMost int     // edges with the most packets in the pulse window drawn bright (D82)
	labelPad   float32 // dp of clear space a label keeps around it (D78)
	edgeFree   bool    // labels keep off edges too, not only nodes, labels and boxes
}

var look = graphLook{minSep: 1, cellDp: 64, fill: 0.7, sizeMinDp: 3, sizeMaxDp: 12, hub: 1, pull: 0,
	edgeDim: 0.6, fade: 3, fadeFloor: 0.2, brightMost: 12, labelPad: 2, edgeFree: true}

// pulseShape is each protocol's second cue besides colour (D72, D74), indexed by engine.Proto.
var pulseShape = [4]shape{engine.ProtoOther: shapeTriangle, engine.ProtoTCP: shapeCircle, engine.ProtoUDP: shapeSquare, engine.ProtoICMP: shapeDiamond}

// legendOrder lists the protocols as the legend shows them.
var legendOrder = [4]engine.Proto{engine.ProtoTCP, engine.ProtoUDP, engine.ProtoICMP, engine.ProtoOther}

var protoName = [4]string{engine.ProtoOther: "Other", engine.ProtoTCP: "TCP", engine.ProtoUDP: "UDP", engine.ProtoICMP: "ICMP"}

// settle makes counting and the layout run on the frame goroutine and settle before each frame,
// so a test's picture doesn't depend on timing.
func (g *Graph) settle(c *engine.Capture) {
	g.stop()
	g.still = &forceLayout{aspect: 1.6}
	g.graphData, g.counting = nil, false
	g.refresh(c, time.Time{})
}

// stop ends the layout goroutine; the capture is being replaced or the window closed. A count
// still running finishes on its own and is dropped.
func (g *Graph) stop() {
	if g.worker != nil {
		g.worker.stop()
		g.worker = nil
	}
}

// refresh takes a finished count, and starts a new one when the index has grown.
func (g *Graph) refresh(c *engine.Capture, now time.Time) {
	if g.counting {
		select {
		case d := <-g.counted:
			g.counting = false
			g.apply(d)
		default:
			return
		}
	}
	if g.graphData != nil {
		changes, done := c.Changes(), c.Progress().Done
		if changes == g.changes && done == g.done || !done && now.Sub(g.countAt) < refreshEvery {
			return
		}
	}
	g.countAt = now
	if g.still != nil {
		g.apply(countGraph(c, drawnMost))
		return
	}
	if g.counted == nil {
		g.counted = make(chan *graphData, 1)
	}
	g.counting = true
	most, out, wake := drawnMost, g.counted, g.wake
	go func() {
		out <- countGraph(c, most)
		if wake != nil {
			wake()
		}
	}()
}

func (g *Graph) apply(d *graphData) {
	g.graphData = d
	if g.still != nil {
		g.still.apply(d.layout)
		g.still.run(5000)
		g.snapStill()
	} else if g.worker != nil {
		g.worker.setGraph(d.layout)
	}
}

// countGraph copies the tables, totals traffic and chooses the `most` busiest endpoints to draw.
// It runs on its own goroutine.
func countGraph(c *engine.Capture, most int) *graphData {
	d := &graphData{changes: c.Changes(), done: c.Progress().Done}
	d.eps, d.convs = c.Endpoints(), c.Conversations()
	ne, nc := len(d.eps), len(d.convs)
	d.epBytes, d.epPackets = make([]int64, ne), make([]int64, ne)
	d.convBytes, d.convPacks = make([]int64, nc), make([]int64, nc)
	for _, a := range c.ConversationActivity(c.Span()) {
		if int(a.Conv) >= nc {
			continue
		}
		cv := d.convs[a.Conv]
		if int(cv.A) >= ne || int(cv.B) >= ne {
			continue
		}
		d.convBytes[a.Conv], d.convPacks[a.Conv] = a.Bytes, a.Packets
		d.epBytes[cv.A] += a.Bytes
		d.epPackets[cv.A] += a.Packets
		if cv.B != cv.A {
			d.epBytes[cv.B] += a.Bytes
			d.epPackets[cv.B] += a.Packets
		}
	}

	// The busiest endpoints, by bytes, then by ID so the choice is stable.
	d.drawn = make([]int32, ne)
	for id := range ne {
		d.drawn[id] = int32(id)
	}
	slices.SortStableFunc(d.drawn, func(a, b int32) int {
		switch {
		case d.epBytes[a] > d.epBytes[b]:
			return -1
		case d.epBytes[a] < d.epBytes[b]:
			return 1
		}
		return 0
	})
	d.drawn = d.drawn[:min(ne, most)]
	d.hidden = ne - len(d.drawn)
	d.slot = make([]int32, ne)
	for i := range d.slot {
		d.slot[i] = -1
	}
	for i, id := range d.drawn {
		d.slot[id] = int32(i)
	}

	d.edgeOf = make([]int32, nc)
	var peak int64 = 1
	for i, cv := range d.convs {
		d.edgeOf[i] = -1
		if cv.A != cv.B && d.drawnID(int32(cv.A)) && d.drawnID(int32(cv.B)) {
			d.edgeOf[i] = int32(len(d.edges))
			d.edges = append(d.edges, int32(i))
			peak = max(peak, d.convBytes[i])
		}
	}
	// A node's share of the traffic sets its size and, with hubs, its room in the layout: the
	// square root, so area follows bytes (D83); without hubs, D81's log scale.
	d.share = make([]float32, len(d.drawn))
	peakB := 1.0
	if len(d.drawn) > 0 {
		peakB = float64(max(d.epBytes[d.drawn[0]], 1))
	}
	for i, id := range d.drawn {
		b := float64(d.epBytes[id])
		if look.hub > 1 {
			d.share[i] = float32(math.Sqrt(b / peakB))
		} else {
			d.share[i] = float32(math.Log1p(b) / math.Log1p(peakB))
		}
	}
	d.layout.nodes = slices.Sorted(slices.Values(d.drawn))
	d.layout.sep, d.layout.pull, d.layout.soften = look.minSep, look.pull, look.soften
	subnets := map[[8]byte]int32{}
	for _, id := range d.layout.nodes {
		d.layout.weight = append(d.layout.weight, 1+(look.hub-1)*d.share[d.slot[id]])
		k := subnet(d.eps[id].Addr)
		g, ok := subnets[k]
		if !ok {
			g = int32(len(subnets))
			subnets[k] = g
		}
		d.layout.group = append(d.layout.group, g)
	}
	for _, ci := range d.edges {
		f := math.Log1p(float64(d.convBytes[ci])) / math.Log1p(float64(peak))
		d.edgeTier = append(d.edgeTier, uint8(min(int(f*3), 2)))
		cv := d.convs[ci]
		d.layout.edges = append(d.layout.edges, [2]int32{int32(cv.A), int32(cv.B)})
	}
	return d
}

// subnet is an address's /24 (IPv4) or /64 (IPv6), the group the layout pulls together (D83).
func subnet(a netip.Addr) (k [8]byte) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		k[0], k[1], k[2], k[7] = b[0], b[1], b[2], 4
		return k
	}
	b := a.As16()
	copy(k[:], b[:8])
	return k
}

func (d *graphData) drawnID(id int32) bool { return int(id) < len(d.slot) && d.slot[id] >= 0 }

func (g *Graph) snapStill() {
	nodes := g.still.nodesOf()
	s := &layoutSnap{nodes: nodes, pos: make([]f32.Point, len(nodes)), settled: true}
	for i, n := range nodes {
		s.pos[i] = g.still.at(n)
	}
	g.setSnap(s)
}

// setSnap takes a newly published layout.
func (g *Graph) setSnap(s *layoutSnap) {
	if g.snap != nil {
		for _, id := range g.snap.nodes {
			g.inSnap[id] = false
		}
	}
	g.snap = s
	if s == nil {
		return
	}
	for _, id := range s.nodes {
		if int(id) >= len(g.inSnap) {
			g.inSnap, g.target = grow(g.inSnap, int(id)+1), grow(g.target, int(id)+1)
		}
	}
	for i, id := range s.nodes {
		g.inSnap[id], g.target[id] = true, s.pos[i]
	}
}

// setAspect repacks the groups when the pane's shape changes materially (D71).
func (g *Graph) setAspect(size image.Point) {
	if size.X <= 0 || size.Y <= 0 {
		return
	}
	a := float32(size.X) / float32(size.Y)
	if g.sentAspect != 0 && a/g.sentAspect < 1.1 && g.sentAspect/a < 1.1 {
		return
	}
	g.sentAspect = a
	if g.still != nil {
		g.still.aspect = a
		g.still.pack()
		g.snapStill()
	} else {
		g.worker.setAspect(a)
	}
}

// easing returns how far, from 0 to 1, shown positions and the fitted view move towards their
// targets this frame.
func (g *Graph) easing(now time.Time) float32 {
	k := float32(1)
	if g.still == nil && !g.shownAt.IsZero() {
		dt := min(now.Sub(g.shownAt).Seconds(), 0.1)
		k = float32(1 - math.Exp(-dt/easeTime))
	}
	g.shownAt = now
	return k
}

// ease moves shown positions by k towards the published ones; it reports whether any still
// moves.
func (g *Graph) ease(k float32) bool {
	g.shown, g.placed = grow(g.shown, len(g.target)), grow(g.placed, len(g.target))
	moving := false
	for _, id := range g.drawn {
		if int(id) >= len(g.inSnap) || !g.inSnap[id] {
			continue
		}
		t := g.target[id]
		if !g.placed[id] {
			g.shown[id], g.placed[id] = t, true
			continue
		}
		d := t.Sub(g.shown[id])
		if d.X*d.X+d.Y*d.Y < 1e-6 {
			g.shown[id] = t
			continue
		}
		g.shown[id] = g.shown[id].Add(d.Mul(k))
		moving = true
	}
	return moving
}

// grow extends s to at least n, keeping what it holds.
func grow[T any](s []T, n int) []T {
	if n > len(s) {
		s = append(s, make([]T, n-len(s))...)
	}
	return s
}

// readable is how many of the drawn endpoints, busiest first, the pane has room for at this zoom:
// one per cellDp² of the pane at the fitted view, more as the user zooms in (D77).
func (g *Graph) readable() int {
	z := float32(1)
	if g.fitScale > 0 {
		z = g.scale / g.fitScale
	}
	return g.readableAt(z)
}

// readableAt is readable at zoom z, the scale over the fitted view's.
func (g *Graph) readableAt(z float32) int {
	cell := float64(look.cellDp * g.dp)
	n := float64(g.size.X) * float64(g.size.Y) / (cell * cell) * float64(z*z)
	return min(len(g.drawn), max(int(n), 1))
}

// isShown reports whether an endpoint is drawn and has a position.
func (g *Graph) isShown(id int32) bool {
	return g.drawnID(id) && int(id) < len(g.inSnap) && g.inSnap[id] && g.placed[id]
}

// visible reports whether an endpoint is on screen this frame.
func (g *Graph) visible(id engine.EndpointID) bool {
	return int(id) < len(g.visGen) && g.visGen[id] == g.gen
}

// fitView works out the view that shows the endpoints readable at the fitted view (D77) and eases
// towards it, unless the user has panned or zoomed; it reports whether it still moves.
func (g *Graph) fitView(gtx layout.Context, k float32) bool {
	minP := f32.Pt(math.MaxFloat32, math.MaxFloat32)
	maxP := f32.Pt(-math.MaxFloat32, -math.MaxFloat32)
	found := false
	for _, id := range g.drawn[:g.readableAt(1)] {
		if !g.isShown(id) {
			continue
		}
		p := g.shown[id]
		minP = f32.Pt(min(minP.X, p.X), min(minP.Y, p.Y))
		maxP = f32.Pt(max(maxP.X, p.X), max(maxP.Y, p.Y))
		found = true
	}
	if !found {
		return false
	}
	dp := gtx.Metric.PxPerDp
	margin := 40 * dp
	w, h := max(maxP.X-minP.X, 0.001), max(maxP.Y-minP.Y, 0.001)
	sw, sh := max(float32(g.size.X)-2*margin, 1), max(float32(g.size.Y)-2*margin, 1)
	scale := min(sw/w, sh/h, maxFitScale*dp)
	scale = max(scale, minScale*dp)
	centre := minP.Add(maxP).Mul(0.5)
	g.fitScale = scale
	if g.manual && g.hasView {
		return false
	}
	if !g.hasView || k >= 1 {
		g.centre, g.scale, g.hasView = centre, scale, true
		return false
	}
	g.centre = g.centre.Add(centre.Sub(g.centre).Mul(k))
	g.scale += (scale - g.scale) * k
	d := centre.Sub(g.centre)
	return math.Abs(float64(g.scale/scale-1)) > 0.002 || float64(d.X*d.X+d.Y*d.Y)*float64(g.scale*g.scale) > 0.25
}

func (g *Graph) toScreen(p f32.Point) f32.Point {
	return p.Sub(g.centre).Mul(g.scale).Add(layout.FPt(g.size).Mul(0.5))
}

// zoomAt zooms by f keeping the world point under p (pane pixels) where it is.
func (g *Graph) zoomAt(p f32.Point, f float32) {
	if !g.hasView {
		return
	}
	dp := g.dp
	half := layout.FPt(g.size).Mul(0.5)
	w := g.centre.Add(p.Sub(half).Mul(1 / g.scale))
	g.scale = min(max(g.scale*f, minScale*dp), maxScale*dp)
	g.centre = w.Sub(p.Sub(half).Mul(1 / g.scale))
	g.manual = true
}

// zoom and pan are the keyboard's way to the view (D70); they work on the last frame's size.
func (g *Graph) zoom(dir int) {
	f := float32(zoomStep)
	if dir < 0 {
		f = 1 / f
	}
	g.zoomAt(layout.FPt(g.size).Mul(0.5), f)
}

func (g *Graph) pan(dx, dy float32) {
	if !g.hasView {
		return
	}
	g.centre = g.centre.Add(f32.Pt(dx*float32(g.size.X), dy*float32(g.size.Y)).Mul(1 / g.scale))
	g.manual = true
}

// fit returns to fitting every drawn endpoint in the pane.
func (g *Graph) fit() { g.manual = false }

func (g *Graph) events(gtx layout.Context) {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  g,
			Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Move | pointer.Leave | pointer.Scroll,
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
		case pointer.Press:
			if e.Buttons.Contain(pointer.ButtonPrimary) {
				g.dragging, g.last, g.hovering = true, e.Position, false
			}
		case pointer.Drag:
			if g.dragging && g.hasView {
				g.centre = g.centre.Sub(e.Position.Sub(g.last).Mul(1 / g.scale))
				g.last, g.manual = e.Position, true
			}
		case pointer.Release, pointer.Cancel:
			g.dragging = false
			g.hovering, g.hover = e.Kind == pointer.Release, e.Position
		case pointer.Move:
			g.hovering, g.hover = true, e.Position
		case pointer.Leave:
			g.hovering = false
		case pointer.Scroll:
			// A wheel notch is 120; away from the user zooms in.
			g.zoomAt(e.Position, float32(math.Pow(zoomStep, float64(-e.Scroll.Y)/120)))
			g.hovering, g.hover = true, e.Position
		}
	}
}

// Layout draws the pane. travel is how much capture time a pulse takes to cross an edge.
func (g *Graph) Layout(gtx layout.Context, th *Theme, c *engine.Capture, playhead, travel time.Duration) layout.Dimensions {
	size := gtx.Constraints.Max
	g.size, g.dp = size, gtx.Metric.PxPerDp
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, g)
	area.Pop()
	g.events(gtx)

	if g.worker == nil && g.still == nil {
		g.worker = startLayoutWorker(g.wake)
	}
	g.refresh(c, gtx.Now)
	if g.graphData == nil {
		return layout.Dimensions{Size: size}
	}
	g.setAspect(size)
	if g.worker != nil {
		if s := g.worker.snap.Load(); s != g.snap {
			g.setSnap(s)
		}
	}
	if g.snap == nil {
		return layout.Dimensions{Size: size}
	}
	k := g.easing(gtx.Now)
	moving := g.ease(k)
	if g.fitView(gtx, k) {
		moving = true
	}
	if moving {
		gtx.Execute(op.InvalidateCmd{})
	}

	dp := gtx.Metric.PxPerDp
	ne := len(g.eps)
	g.scr, g.visGen, g.radius = grow(g.scr, ne), grow(g.visGen, ne), grow(g.radius, ne)
	g.gen++
	// The busiest endpoints the pane has room for at this zoom are shown (D77). A node is sized by
	// its traffic but never wider than the layout's spacing allows, so none overlap (D78).
	g.shownN = g.readable()
	room := look.fill * look.minSep * g.scale / 2
	for _, id := range g.drawn[:g.shownN] {
		if g.isShown(id) {
			g.scr[id], g.visGen[id] = g.toScreen(g.shown[id]), g.gen
			f := g.share[g.slot[id]]
			g.radius[id] = min((look.sizeMinDp+(look.sizeMaxDp-look.sizeMinDp)*f)*dp, room*(1+(look.hub-1)*f))
		}
	}

	// Pulses: packets sent in the last `travel`, where they are along their edge. Their
	// conversations' edges are drawn brightest.
	g.active, g.edgePk = grow(g.active, len(g.edges)), grow(g.edgePk, len(g.edges))
	g.busy = g.busy[:0]
	for i := range g.pulses {
		g.pulses[i] = g.pulses[i][:0]
	}
	g.legend = [4]int64{}
	stride := max(g.stride, 1)
	seen := 0
	win := engine.Window{Start: playhead - travel, End: playhead + 1}
	if travel > 0 {
		for p, b := range c.ProtocolActivity(win) {
			g.legend[p] = b.Packets
		}
		width := travel / pulseSlicesPerTravel
		g.ring.cover(c.View, width, win.Start, win.End, c.Progress().Done, func(k int, sl ringSlice) {
			mid := time.Duration(k)*width + width/2 // where the slice's pulses start their crossing
			if mid < win.Start || mid > playhead {
				return
			}
			f0 := float32(playhead-mid) / float32(travel)
			for _, p := range sl.pulses {
				if int(p.Conv) >= len(g.edgeOf) || g.edgeOf[p.Conv] < 0 {
					continue
				}
				cv := g.convs[p.Conv]
				if !g.visible(cv.A) || !g.visible(cv.B) {
					continue
				}
				e := g.edgeOf[p.Conv]
				if g.active[e] != g.gen {
					g.active[e], g.edgePk[e] = g.gen, 0
					g.busy = append(g.busy, e)
				}
				g.edgePk[e] += p.Packets
				seen++
				if seen%stride != 0 {
					continue
				}
				f := f0
				if !p.AtoB {
					f = 1 - f
				}
				a, b := g.scr[cv.A], g.scr[cv.B]
				g.pulses[p.Proto] = append(g.pulses[p.Proto], a.Add(b.Sub(a).Mul(f)))
			}
		})
	}
	g.stride = max(1, seen/maxPulses+1)

	// Edges, dim in three tiers by traffic over the capture, then bright the few with the most
	// packets in the pulse window (D82): the pulses show the rest of the activity.
	for i := range g.segs {
		g.segs[i] = g.segs[i][:0]
	}
	for i, ci := range g.edges {
		cv := g.convs[ci]
		if g.visible(cv.A) && g.visible(cv.B) {
			g.segs[g.edgeTier[i]] = append(g.segs[g.edgeTier[i]], g.scr[cv.A], g.scr[cv.B])
		}
	}
	slices.SortFunc(g.busy, func(a, b int32) int {
		if c := cmp.Compare(g.edgePk[b], g.edgePk[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	g.segActive = g.segActive[:0]
	for _, e := range g.busy[:min(len(g.busy), look.brightMost)] {
		cv := g.convs[g.edges[e]]
		g.segActive = append(g.segActive, g.scr[cv.A], g.scr[cv.B])
	}
	// Every edge is dim, and dimmer as edges cover more of the pane.
	tierAlpha := [3]float32{0.45, 0.8, 1.3}
	tierWidth := [3]float32{0.8, 1.1, 1.6}
	var ink float32
	for i, segs := range g.segs {
		for j := 0; j+1 < len(segs); j += 2 {
			d := segs[j+1].Sub(segs[j])
			ink += float32(math.Hypot(float64(d.X), float64(d.Y))) * tierWidth[i] * dp
		}
	}
	cover := ink / max(float32(size.X*size.Y), 1)
	fade := look.edgeDim * max(1/(1+look.fade*cover), look.fadeFloor)
	for i, segs := range g.segs {
		col := th.Edge
		col.A = uint8(min(float32(col.A)*tierAlpha[i]*fade, 255))
		lines(gtx.Ops, segs, tierWidth[i]*dp, col)
	}
	lines(gtx.Ops, g.segActive, 1.6*dp, th.EdgeActive)

	for proto, pts := range g.pulses {
		shapes(gtx.Ops, pts, shapeCircle, 2.6*pulseRadius*dp, withAlpha(th.Proto[proto], 45)) // halo
		shapes(gtx.Ops, pts, pulseShape[proto], pulseRadius*dp, th.Proto[proto])
	}

	// Nodes, sized by their traffic. A ring is a disc under a smaller disc: stroking many
	// circles in one path leaves streaks (lessons: Gio).
	g.ctrs, g.rads = g.ctrs[:0], g.rads[:0]
	for _, id := range g.drawn {
		if g.visible(engine.EndpointID(id)) {
			g.ctrs, g.rads = append(g.ctrs, g.scr[id]), append(g.rads, g.radius[id])
		}
	}
	dots(gtx.Ops, g.ctrs, g.rads, th.NodeStroke)
	for i := range g.rads {
		g.rads[i] = max(g.rads[i]-min(1.5*dp, g.rads[i]/3), 0)
	}
	dots(gtx.Ops, g.ctrs, g.rads, th.Node)

	tip := g.hovered(gtx, th)
	g.labels = append(g.labels[:0], g.drawLegend(gtx, th))
	if more := len(g.eps) - g.shownN; more > 0 {
		note := fmt.Sprintf("+%d more endpoints, not drawn", more)
		g.labels = append(g.labels, box(gtx, th, image.Pt(gtx.Dp(8), gtx.Dp(8)), []string{note}, nil))
	}
	g.drawLabels(gtx, th)
	if tip != nil {
		g.drawTip(gtx, th, tip)
	}
	return layout.Dimensions{Size: size}
}

// hovered highlights the endpoint or conversation under the pointer and returns its tooltip.
func (g *Graph) hovered(gtx layout.Context, th *Theme) []string {
	if !g.hovering || g.dragging {
		return nil
	}
	dp := gtx.Metric.PxPerDp
	best, bestD := int32(-1), float32(math.MaxFloat32)
	for _, id := range g.drawn {
		if !g.visible(engine.EndpointID(id)) {
			continue
		}
		d := g.scr[id].Sub(g.hover)
		dd := d.X*d.X + d.Y*d.Y
		r := g.radius[id] + 3*dp
		if dd <= r*r && dd < bestD {
			best, bestD = id, dd
		}
	}
	if best >= 0 {
		c, r := g.scr[best], g.radius[best]+2*dp
		dots(gtx.Ops, []f32.Point{c}, []float32{r}, th.Playhead)
		dots(gtx.Ops, []f32.Point{c}, []float32{r - 2*dp}, th.Node)
		return []string{g.eps[best].Addr.String(), totals(g.epPackets[best], g.epBytes[best])}
	}
	edge, edgeD := -1, 4*dp
	for i, ci := range g.edges {
		cv := g.convs[ci]
		if !g.visible(cv.A) || !g.visible(cv.B) {
			continue
		}
		if d := segDist(g.hover, g.scr[cv.A], g.scr[cv.B]); d < edgeD {
			edge, edgeD = i, d
		}
	}
	if edge < 0 {
		return nil
	}
	ci := g.edges[edge]
	cv := g.convs[ci]
	lines(gtx.Ops, []f32.Point{g.scr[cv.A], g.scr[cv.B]}, 2.5*dp, th.Playhead)
	return []string{g.eps[cv.A].Addr.String() + " ↔ " + g.eps[cv.B].Addr.String(), totals(g.convPacks[ci], g.convBytes[ci])}
}

func segDist(p, a, b f32.Point) float32 {
	ab, ap := b.Sub(a), p.Sub(a)
	l2 := ab.X*ab.X + ab.Y*ab.Y
	t := float32(0)
	if l2 > 0 {
		t = min(max((ap.X*ab.X+ap.Y*ab.Y)/l2, 0), 1)
	}
	d := ap.Sub(ab.Mul(t))
	return float32(math.Hypot(float64(d.X), float64(d.Y)))
}

func totals(packets, bytes int64) string {
	unit := "packets"
	if packets == 1 {
		unit = "packet"
	}
	return fmt.Sprintf("%d %s · %s", packets, unit, sizeText(bytes))
}

// sizeText writes a byte count the way people read it: 512 B, 1.4 KB, 23 MB.
func sizeText(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	f, units := float64(n), []string{"KB", "MB", "GB", "TB"}
	for i, u := range units {
		f /= 1000
		if f < 999.5 || i == len(units)-1 {
			if f < 9.95 {
				return fmt.Sprintf("%.1f %s", f, u)
			}
			return fmt.Sprintf("%.0f %s", f, u)
		}
	}
	return ""
}

// drawLabels writes the addresses of the busiest shown endpoints, beside their node, only where
// a label collides with nothing else drawn: no node, no other label, not the legend or the note
// (D78). g.labels holds what is already placed; zooming in makes room for more.
func (g *Graph) drawLabels(gtx layout.Context, th *Theme) {
	dp := gtx.Metric.PxPerDp
	pad := int(look.labelPad * dp)
	g.nodeRects = g.nodeRects[:0]
	g.inked.reset(g.size, int(6*dp))
	if look.edgeFree {
		for _, segs := range g.segs {
			g.inked.mark(segs)
		}
		g.inked.mark(g.segActive)
	}
	for _, id := range g.drawn[:g.shownN] {
		if g.visible(engine.EndpointID(id)) {
			c, r := g.scr[id], g.radius[id]
			g.nodeRects = append(g.nodeRects, image.Rect(int(c.X-r), int(c.Y-r), int(c.X+r)+1, int(c.Y+r)+1))
		}
	}
	bounds := image.Rectangle{Max: g.size}
	lg := gtx
	lg.Constraints = layout.Constraints{Max: g.size}
	placed := 0
	for _, id := range g.drawn[:g.shownN] {
		if placed == labelMost {
			break
		}
		if !g.visible(engine.EndpointID(id)) {
			continue
		}
		l := material.Label(th.M, unit.Sp(11), g.eps[id].Addr.String())
		l.Color = th.TextMuted
		m := op.Record(gtx.Ops)
		sz := l.Layout(lg).Size
		text := m.Stop()
		c, r := g.scr[id], g.radius[id]
		gap := r + 3*dp
		for _, at := range []image.Point{ // right of the node, else left of it
			f32.Pt(c.X+gap, c.Y-float32(sz.Y)/2).Round(),
			f32.Pt(c.X-gap-float32(sz.X), c.Y-float32(sz.Y)/2).Round(),
		} {
			box := image.Rectangle{Min: at, Max: at.Add(sz)}
			clear := box.Inset(-pad)
			if !box.In(bounds) || overlaps(g.labels, clear) || overlaps(g.nodeRects, clear) || g.inked.any(clear) {
				continue
			}
			g.labels = append(g.labels, box)
			off := op.Offset(at).Push(gtx.Ops)
			text.Add(gtx.Ops)
			off.Pop()
			placed++
			break
		}
	}
}

// edgeGrid marks the cells of the pane that edges cross.
type edgeGrid struct {
	cell       int
	cols, rows int
	on         []bool
}

func (e *edgeGrid) reset(size image.Point, cell int) {
	e.cell = max(cell, 1)
	e.cols, e.rows = size.X/e.cell+1, size.Y/e.cell+1
	e.on = grow(e.on[:0], e.cols*e.rows)[:e.cols*e.rows]
	clear(e.on)
}

// mark marks every cell the segments (pairs of points) pass through, in half-cell steps.
func (e *edgeGrid) mark(segs []f32.Point) {
	c := float32(e.cell)
	for i := 0; i+1 < len(segs); i += 2 {
		a, b := segs[i], segs[i+1]
		d := b.Sub(a)
		n := int(math.Hypot(float64(d.X), float64(d.Y))/float64(c/2)) + 1
		for k := 0; k <= n; k++ {
			p := a.Add(d.Mul(float32(k) / float32(n)))
			x, y := int(p.X/c), int(p.Y/c)
			if x >= 0 && y >= 0 && x < e.cols && y < e.rows {
				e.on[y*e.cols+x] = true
			}
		}
	}
}

// any reports whether r touches a marked cell.
func (e *edgeGrid) any(r image.Rectangle) bool {
	for y := max(r.Min.Y/e.cell, 0); y <= min((r.Max.Y-1)/e.cell, e.rows-1); y++ {
		for x := max(r.Min.X/e.cell, 0); x <= min((r.Max.X-1)/e.cell, e.cols-1); x++ {
			if e.on[y*e.cols+x] {
				return true
			}
		}
	}
	return false
}

func overlaps(rs []image.Rectangle, r image.Rectangle) bool {
	for _, o := range rs {
		if o.Overlaps(r) {
			return true
		}
	}
	return false
}

// drawLegend is the protocol legend in the lower left corner (D72): shape, colour, name and
// packets in the current window. It isn't clickable in M1.
func (g *Graph) drawLegend(gtx layout.Context, th *Theme) image.Rectangle {
	var rows []string
	for _, p := range legendOrder {
		rows = append(rows, fmt.Sprintf("%s  %d", protoName[p], g.legend[p]))
	}
	rowH := gtx.Dp(18)
	h := len(rows)*rowH + gtx.Dp(12)
	return box(gtx, th, image.Pt(gtx.Dp(8), g.size.Y-h-gtx.Dp(8)), rows, func(i int, at image.Point) {
		p := legendOrder[i]
		c := layout.FPt(at).Add(f32.Pt(0, float32(rowH)/2))
		shapes(gtx.Ops, []f32.Point{c}, pulseShape[p], pulseRadius*gtx.Metric.PxPerDp, th.Proto[p])
	})
}

// drawTip shows the hover details beside the pointer, kept inside the pane.
func (g *Graph) drawTip(gtx layout.Context, th *Theme, rows []string) {
	at := g.hover.Round().Add(image.Pt(gtx.Dp(14), gtx.Dp(14)))
	w := 0
	for _, r := range rows {
		w = max(w, len([]rune(r)))
	}
	estW, estH := gtx.Dp(unit.Dp(7*w+20)), len(rows)*gtx.Dp(18)+gtx.Dp(12)
	at.X = max(min(at.X, g.size.X-estW-gtx.Dp(4)), gtx.Dp(4))
	if at.Y+estH > g.size.Y {
		at.Y = max(g.hover.Round().Y-estH-gtx.Dp(8), gtx.Dp(4))
	}
	box(gtx, th, at, rows, nil)
}

// box draws rows of text on a framed surface at at and returns where; mark, if not nil, draws
// something in a gutter before each row.
func box(gtx layout.Context, th *Theme, at image.Point, rows []string, mark func(i int, at image.Point)) image.Rectangle {
	pad, rowH := gtx.Dp(6), gtx.Dp(18)
	gutter := 0
	if mark != nil {
		gutter = gtx.Dp(18)
	}
	m := op.Record(gtx.Ops)
	w := 0
	lg := gtx
	lg.Constraints = layout.Constraints{Max: image.Pt(gtx.Dp(600), rowH)}
	for i, r := range rows {
		off := op.Offset(image.Pt(pad+gutter, pad+i*rowH)).Push(gtx.Ops)
		l := material.Label(th.M, unit.Sp(12), r)
		l.Color = th.Text
		w = max(w, l.Layout(lg).Size.X)
		off.Pop()
	}
	text := m.Stop()
	r := image.Rectangle{Min: at, Max: at.Add(image.Pt(w+2*pad+gutter, len(rows)*rowH+2*pad))}
	fillRect(gtx.Ops, r, withAlpha(th.Surface, 235))
	frame(gtx.Ops, r, max(gtx.Dp(1), 1), th.Divider)
	off := op.Offset(at).Push(gtx.Ops)
	text.Add(gtx.Ops)
	if mark != nil {
		for i := range rows {
			mark(i, image.Pt(pad+gutter/2, pad+i*rowH))
		}
	}
	off.Pop()
	return r
}

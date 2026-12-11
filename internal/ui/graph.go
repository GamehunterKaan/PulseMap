package ui

import (
	"image"
	"math"
	"sort"
	"time"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Graph is the Graph pane: endpoints as nodes, conversations as edges, packets as pulses
// travelling along them while the playhead passes (SPEC §6).
type Graph struct {
	pos  []f32.Point // world coordinates, by endpoint ID
	temp float32     // layout temperature: how far a node may move per step

	view    [4]float32 // smoothed world bounds: minX, minY, maxX, maxY
	hasView bool

	bytes     []int64 // traffic per endpoint over the whole capture, refreshed while indexing
	convBytes []int64 // traffic per conversation, likewise
	bytesIP   int64
	bytesAt   time.Time
	stride    int // pulse sampling stride, adapted from the last frame
	maxPulse  int

	// scratch, reused every frame
	segsActive []f32.Point
	pulses     [4][]f32.Point
	pulseR     []float32
}

// maxPulses is the most pulses drawn per frame; more are sampled (SPEC §6).
const maxPulses = 4000

// settle runs the layout for n steps; tests use it to reach a stable picture.
func (g *Graph) settle(c *engine.Capture, n int) {
	eps, convs := c.Endpoints(), c.Conversations()
	for i := 0; i < n; i++ {
		g.step(eps, convs)
	}
}

func (g *Graph) grow(n int) {
	for id := len(g.pos); id < n; id++ {
		a := float64(id) * 2.39996 // golden angle: new endpoints spread out, deterministically
		r := 0.5 * math.Sqrt(float64(id)+1)
		g.pos = append(g.pos, f32.Pt(float32(r*math.Cos(a)), float32(r*math.Sin(a))))
		g.temp = max(g.temp, 0.5)
	}
}

// step is one Fruchterman–Reingold iteration with gravity. O(n²): fine for M0's sizes;
// M1 replaces the all-pairs repulsion for large captures.
func (g *Graph) step(eps []engine.Endpoint, convs []engine.Conversation) {
	g.grow(len(eps))
	n := len(g.pos)
	if n == 0 || g.temp < 0.002 {
		return
	}
	disp := make([]f32.Point, n)
	gravity := 0.25 * float32(math.Sqrt(float64(n))) // grows with n, or unconnected groups drift apart
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			d := g.pos[i].Sub(g.pos[j])
			dist2 := max(d.X*d.X+d.Y*d.Y, 0.0001)
			f := d.Mul(1 / dist2) // k²/dist along the unit vector, k = 1
			disp[i] = disp[i].Add(f)
			disp[j] = disp[j].Sub(f)
		}
	}
	for _, c := range convs {
		if c.A == c.B {
			continue
		}
		d := g.pos[c.A].Sub(g.pos[c.B])
		dist := float32(math.Hypot(float64(d.X), float64(d.Y)))
		f := d.Mul(dist) // dist²/k along the unit vector
		disp[c.A] = disp[c.A].Sub(f)
		disp[c.B] = disp[c.B].Add(f)
	}
	for i := range g.pos {
		d := disp[i].Sub(g.pos[i].Mul(gravity)) // gravity keeps components together
		l := float32(math.Hypot(float64(d.X), float64(d.Y)))
		if l > g.temp {
			d = d.Mul(g.temp / l)
		}
		g.pos[i] = g.pos[i].Add(d)
	}
	g.temp *= 0.97
}

// Layout draws the pane. travel is how much capture time a pulse takes to cross an edge.
func (g *Graph) Layout(gtx layout.Context, th *Theme, c *engine.Capture, playhead, travel time.Duration) layout.Dimensions {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	if c == nil {
		return layout.Dimensions{Size: size}
	}
	eps, convs := c.Endpoints(), c.Conversations()
	g.grow(len(eps))
	if n := len(g.pos); n > 0 {
		steps := min(5, max(1, 300000/(n*n)))
		for i := 0; i < steps; i++ {
			g.step(eps, convs)
		}
	}
	g.refreshBytes(c, gtx.Now)
	if len(g.pos) == 0 {
		return layout.Dimensions{Size: size}
	}

	toScreen := g.fit(size, float32(gtx.Dp(32)))
	st := th.Style
	dp := gtx.Metric.PxPerDp
	centres := make([]f32.Point, len(g.pos))
	for i := range g.pos {
		centres[i] = toScreen(g.pos[i])
	}
	// edgeAt is the point a fraction t along conversation cv, from A to B.
	edgeAt := func(cv engine.Conversation, t float32) f32.Point {
		a, b := centres[cv.A], centres[cv.B]
		if !st.Curved {
			return a.Add(b.Sub(a).Mul(t))
		}
		d := b.Sub(a)
		ctrl := a.Add(d.Mul(0.5)).Add(f32.Pt(-d.Y, d.X).Mul(0.12))
		u := 1 - t
		return a.Mul(u * u).Add(ctrl.Mul(2 * u * t)).Add(b.Mul(t * t))
	}
	segments := 1
	if st.Curved {
		segments = 10
	}
	addEdge := func(segs []f32.Point, cv engine.Conversation) []f32.Point {
		prev := edgeAt(cv, 0)
		for k := 1; k <= segments; k++ {
			next := edgeAt(cv, float32(k)/float32(segments))
			segs = append(segs, prev, next)
			prev = next
		}
		return segs
	}

	// Edges: quiet by default, brighter with more traffic (if weighted), brightest while
	// carrying pulses.
	win := engine.Window{Start: playhead - travel, End: playhead + 1}
	active := map[engine.ConversationID]bool{}
	for _, a := range c.ConversationActivity(win) {
		active[a.Conv] = true
	}
	var tiers [3][]f32.Point
	g.segsActive = g.segsActive[:0]
	var peak int64 = 1
	for _, b := range g.convBytes {
		peak = max(peak, b)
	}
	for _, cv := range convs {
		tier := 0
		if st.EdgeWeight && int(cv.ID) < len(g.convBytes) {
			f := math.Log1p(float64(g.convBytes[cv.ID])) / math.Log1p(float64(peak))
			tier = min(int(f*3), 2)
		}
		tiers[tier] = addEdge(tiers[tier], cv)
		if active[cv.ID] {
			g.segsActive = addEdge(g.segsActive, cv)
		}
	}
	tierAlpha := [3]float32{0.45, 0.8, 1.3}
	tierWidth := [3]float32{0.8, 1.1, 1.6}
	for i, segs := range tiers {
		col := th.Edge
		col.A = uint8(min(float32(col.A)*tierAlpha[i], 255))
		lines(gtx.Ops, segs, tierWidth[i]*dp, col)
	}
	lines(gtx.Ops, g.segsActive, 1.6*dp, th.EdgeActive)

	// Pulses: packets sent in the last `travel`, drawn where they are along their edge.
	for i := range g.pulses {
		g.pulses[i] = g.pulses[i][:0]
	}
	stride := max(g.stride, 1)
	seen := 0
	if travel > 0 {
		c.Packets(win, func(p engine.Packet) bool {
			seen++
			if seen%stride != 0 {
				return true
			}
			f := min(max(float32(playhead-p.Offset)/float32(travel), 0), 1)
			if !p.AtoB {
				f = 1 - f
			}
			g.pulses[p.Proto] = append(g.pulses[p.Proto], edgeAt(convs[p.Conv], f))
			return true
		})
	}
	g.stride = max(1, seen/maxPulses+1)
	radius := func(n int, r float32) []float32 {
		for len(g.pulseR) < n {
			g.pulseR = append(g.pulseR, 0)
		}
		rs := g.pulseR[:n]
		for i := range rs {
			rs[i] = r
		}
		return rs
	}
	for proto, pts := range g.pulses {
		if st.PulseHalo {
			dots(gtx.Ops, pts, radius(len(pts), 2.6*st.PulseRadius*dp), withAlpha(th.Proto[proto], 45))
		}
		dots(gtx.Ops, pts, radius(len(pts), st.PulseRadius*dp), th.Proto[proto])
	}

	// Nodes, sized by their traffic. A ring is a disc under a smaller disc: stroking many
	// circles in one path leaves streaks (lessons: Gio).
	radii := make([]float32, len(g.pos))
	inner := make([]float32, len(g.pos))
	for i := range g.pos {
		radii[i] = min(4+1.6*float32(math.Log2(1+float64(g.byteOf(i))/2000)), 16) * dp
		inner[i] = radii[i] - 1.5*dp
	}
	if st.FilledNodes {
		dots(gtx.Ops, centres, radii, th.Node)
		dots(gtx.Ops, centres, inner, th.NodeStroke)
	} else {
		dots(gtx.Ops, centres, radii, th.NodeStroke)
		dots(gtx.Ops, centres, inner, th.Node)
	}

	// Labels for the busiest endpoints.
	order := make([]int, len(eps))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return g.byteOf(order[i]) > g.byteOf(order[j]) })
	for _, i := range order[:min(len(order), st.Labels)] {
		l := material.Label(th.M, unit.Sp(11), eps[i].Addr.String())
		l.Color = th.TextMuted
		pt := centres[i].Add(f32.Pt(-radii[i], radii[i]+2*dp))
		if st.LabelSide {
			pt = centres[i].Add(f32.Pt(radii[i]+4*dp, -7*dp))
		}
		off := op.Offset(pt.Round()).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: size}
		l.Layout(lg)
		off.Pop()
	}
	return layout.Dimensions{Size: size}
}

func (g *Graph) byteOf(i int) int64 {
	if i < len(g.bytes) {
		return g.bytes[i]
	}
	return 0
}

// refreshBytes recounts traffic per endpoint when the index has grown, at most twice a second.
func (g *Graph) refreshBytes(c *engine.Capture, now time.Time) {
	ip := c.Stats().IP
	if ip == g.bytesIP || (!g.bytesAt.IsZero() && now.Sub(g.bytesAt) < 500*time.Millisecond && !c.Progress().Done) {
		return
	}
	convs := c.Conversations()
	bytes := make([]int64, len(c.Endpoints()))
	for _, a := range c.ConversationActivity(c.Span()) {
		cv := convs[a.Conv]
		if int(cv.B) < len(bytes) {
			bytes[cv.A] += a.Bytes
			if cv.B != cv.A {
				bytes[cv.B] += a.Bytes
			}
		}
	}
	g.convBytes = g.convBytes[:0]
	for range convs {
		g.convBytes = append(g.convBytes, 0)
	}
	for _, a := range c.ConversationActivity(c.Span()) {
		g.convBytes[a.Conv] = a.Bytes
	}
	g.bytes, g.bytesIP, g.bytesAt = bytes, ip, now
}

// fit maps world coordinates into the pane with a margin, easing the view so it doesn't jump.
func (g *Graph) fit(size image.Point, margin float32) func(f32.Point) f32.Point {
	b := [4]float32{math.MaxFloat32, math.MaxFloat32, -math.MaxFloat32, -math.MaxFloat32}
	for _, p := range g.pos {
		b[0], b[1] = min(b[0], p.X), min(b[1], p.Y)
		b[2], b[3] = max(b[2], p.X), max(b[3], p.Y)
	}
	if !g.hasView {
		g.view, g.hasView = b, true
	}
	for i := range b {
		g.view[i] += (b[i] - g.view[i]) * 0.15
	}
	v := g.view
	w, h := max(v[2]-v[0], 0.001), max(v[3]-v[1], 0.001)
	sw, sh := float32(size.X)-2*margin, float32(size.Y)-2*margin
	s := min(sw/w, sh/h)
	ox := margin + (sw-w*s)/2
	oy := margin + (sh-h*s)/2
	return func(p f32.Point) f32.Point {
		return f32.Pt(ox+(p.X-v[0])*s, oy+(p.Y-v[1])*s)
	}
}

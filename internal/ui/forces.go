package ui

import (
	"math"
	"sort"

	"gioui.org/f32"
)

// forceLayout places the drawn endpoints (D71): each group of endpoints that talk to each other
// (a connected component) is laid out on its own by a force simulation with Barnes–Hut
// repulsion, and the groups are packed largest first into rows shaped to the pane, single
// endpoints and pairs in a strip below. It is deterministic (no maps, no clock) and has no
// goroutine of its own: layoutWorker runs it in the background, tests run it directly.
//
// Coordinates are world units: the ideal edge length is 1.
type forceLayout struct {
	local  []f32.Point // position within its component, by endpoint ID
	compOf []int32     // component index by endpoint ID; -1 if not drawn
	comps  []component
	aspect float32   // width / height of the pane the packing is shaped to
	sep    float32   // the least distance kept between two nodes of weight 1, world units; 0: none (D78)
	pull   float32   // how strongly nodes of one group are pulled towards its centre (D83)
	soften float32   // an edge pulls by (deg a × deg b)^(−soften/2): 0 plain, 1 hubs' edges much weaker (D83)
	weight []float32 // by endpoint ID: room as a multiple of sep, two nodes keep sep×(wa+wb)/2 apart; 0 reads as 1
	group  []int32   // by endpoint ID: the subnet a node belongs to, or -1
	maxW   float32   // the largest weight

	gsum  []f32.Point // scratch, by group
	gn    []int32     // scratch, by group
	gpush []f32.Point // scratch, by group
	gact  []int32     // scratch: the groups in a component

	tree []qnode     // scratch
	disp []f32.Point // scratch, by endpoint ID
	seen []int32     // scratch for union-find, by endpoint ID
	adj  [][]int32   // scratch: drawn neighbours, by endpoint ID
}

type component struct {
	nodes  []int32    // endpoint IDs, ascending
	edges  [][2]int32 // endpoint IDs
	temp   float32    // how far a node may move per step; the component is settled below minTemp
	radius float32    // of the circle around its nodes, margin included
	offset f32.Point  // where its centre is packed
}

const (
	minTemp     = 0.002
	bhTheta     = 0.9 // Barnes–Hut opening angle: larger is faster and coarser
	compGravity = 0.1 // pulls a component's nodes towards its centre
	compMargin  = 1.2 // space around each packed component, world units
	stripCell   = 2.5 // a single endpoint's or pair's cell in the strip
	stripMax    = 2   // components this small go to the strip
	heatChanged = 0.5 // a component whose members changed starts again this warm
)

// apply sets what a layoutGraph carries besides the graph, then the graph itself.
func (l *forceLayout) apply(g layoutGraph) {
	l.sep, l.pull, l.soften, l.maxW = g.sep, g.pull, g.soften, 1
	n := 0
	for _, id := range g.nodes {
		n = max(n, int(id)+1)
	}
	l.weight, l.group = grow(l.weight[:0], n)[:n], grow(l.group[:0], n)[:n]
	clear(l.weight)
	groups := 0
	for i := range l.group {
		l.group[i] = -1
	}
	for i, id := range g.nodes {
		if g.weight != nil {
			l.weight[id] = g.weight[i]
			l.maxW = max(l.maxW, g.weight[i])
		}
		if g.group != nil {
			l.group[id] = g.group[i]
			groups = max(groups, int(g.group[i])+1)
		}
	}
	l.gsum, l.gn = grow(l.gsum[:0], groups)[:groups], grow(l.gn[:0], groups)[:groups]
	l.gpush = grow(l.gpush[:0], groups)[:groups]
	clear(l.gsum)
	clear(l.gn)
	l.setGraph(g.nodes, g.edges)
}

// w is a node's weight: its room as a multiple of sep.
func (l *forceLayout) w(id int32) float32 {
	if int(id) < len(l.weight) && l.weight[id] > 0 {
		return l.weight[id]
	}
	return 1
}

// setGraph replaces what is drawn: nodes are the drawn endpoint IDs, edges the conversations
// between them (both ends in nodes). Positions of nodes already drawn are kept, so the picture
// moves smoothly; a new node starts beside a drawn neighbour.
func (l *forceLayout) setGraph(nodes []int32, edges [][2]int32) {
	maxID := int32(-1)
	for _, n := range nodes {
		maxID = max(maxID, n)
	}
	for int32(len(l.local)) <= maxID {
		l.local = append(l.local, f32.Point{})
		l.compOf = append(l.compOf, -1)
	}
	n := len(l.local)
	// Where everything is now, in world coordinates; -1 marks a node not placed yet.
	global := make([]f32.Point, n)
	placed := make([]bool, n)
	for id, c := range l.compOf {
		if c >= 0 && int(c) < len(l.comps) {
			global[id], placed[id] = l.local[id].Add(l.comps[c].offset), true
		}
	}
	oldTemp := make([]float32, n) // the temperature of each node's old component
	oldSize := make([]int, n)
	for _, c := range l.comps {
		for _, id := range c.nodes {
			oldTemp[id], oldSize[id] = c.temp, len(c.nodes)
		}
	}

	// Union-find over the drawn nodes.
	parent := l.seen[:0]
	for i := 0; i < n; i++ {
		parent = append(parent, int32(i))
	}
	l.seen = parent
	var find func(int32) int32
	find = func(x int32) int32 {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for len(l.adj) < n {
		l.adj = append(l.adj, nil)
	}
	for i := range l.adj {
		l.adj[i] = l.adj[i][:0]
	}
	for _, e := range edges {
		a, b := find(e[0]), find(e[1])
		if a != b {
			parent[max(a, b)] = min(a, b) // the smaller ID is the root: deterministic
		}
		l.adj[e[0]] = append(l.adj[e[0]], e[1])
		l.adj[e[1]] = append(l.adj[e[1]], e[0])
	}

	// New nodes start beside a placed neighbour, else on a spiral by ID.
	sorted := append([]int32(nil), nodes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, id := range sorted {
		if placed[id] {
			continue
		}
		for _, nb := range l.adj[id] {
			if placed[nb] {
				a := float64(id) * 2.39996 // golden angle, deterministic
				global[id] = global[nb].Add(f32.Pt(float32(0.7*math.Cos(a)), float32(0.7*math.Sin(a))))
				placed[id] = true
				break
			}
		}
		if !placed[id] {
			a := float64(id) * 2.39996
			r := 0.5 * math.Sqrt(float64(id)+1)
			global[id], placed[id] = f32.Pt(float32(r*math.Cos(a)), float32(r*math.Sin(a))), true
		}
	}

	// Gather the components, rooted at their smallest ID, in ID order.
	for i := range l.compOf {
		l.compOf[i] = -1
	}
	rootComp := make([]int32, n)
	for i := range rootComp {
		rootComp[i] = -1
	}
	l.comps = l.comps[:0]
	for _, id := range sorted {
		r := find(id)
		if rootComp[r] < 0 {
			rootComp[r] = int32(len(l.comps))
			l.comps = append(l.comps, component{})
		}
		c := rootComp[r]
		l.compOf[id] = c
		l.comps[c].nodes = append(l.comps[c].nodes, id)
	}
	for _, e := range edges {
		c := l.compOf[e[0]]
		l.comps[c].edges = append(l.comps[c].edges, e)
	}
	for i := range l.comps {
		c := &l.comps[i]
		var ctr f32.Point
		changed := false
		for _, id := range c.nodes {
			ctr = ctr.Add(global[id])
			if oldSize[id] != len(c.nodes) {
				changed = true
			}
		}
		ctr = ctr.Mul(1 / float32(len(c.nodes)))
		for _, id := range c.nodes {
			l.local[id] = global[id].Sub(ctr)
			c.temp = max(c.temp, oldTemp[id])
		}
		if changed {
			c.temp = max(c.temp, heatChanged)
			l.compact(c)
		}
		c.offset = ctr
		l.shapeSmall(c)
	}
	l.pack()
}

// compact readies a changed component to settle as a fresh layout would. Its nodes, kept from a
// different graph, may start too far apart for heatChanged's travel (about 17 units) to bring
// together, and it would settle stretched: net-large under udp, laid out over the unfiltered
// layout, settled about 2.5 times as wide as fresh, with long edges and tiny nodes. So a
// component much wider than its nodes need is shrunk towards its centre, keeping its shape (a
// fresh one's RMS radius is 0.3 to 0.75 of the root of its nodes' summed squared room, a ring's
// 1.1), and it is warmed enough to travel its own reach.
func (l *forceLayout) compact(c *component) {
	var rms, room float64
	for _, id := range c.nodes {
		p := l.local[id]
		rms += float64(p.X*p.X + p.Y*p.Y)
		w := float64(max(l.sep, 1) * l.w(id)) // 1: the forces' own spacing
		room += w * w
	}
	rms, room = math.Sqrt(rms/float64(len(c.nodes))), math.Sqrt(room)
	if rms > 1.5*room { // a settled ring reaches about 1.1
		k := float32(0.7 * room / rms)
		for _, id := range c.nodes {
			l.local[id] = l.local[id].Mul(k)
		}
	}
	reach := float32(0)
	for _, id := range c.nodes {
		p := l.local[id]
		reach = max(reach, p.X*p.X+p.Y*p.Y)
	}
	c.temp = max(c.temp, 0.03*float32(math.Sqrt(float64(reach)))) // travel ≈ temp/0.03
}

// shapeSmall fixes the layout of components the strip holds: one node at the centre, a pair
// side by side.
func (l *forceLayout) shapeSmall(c *component) {
	switch len(c.nodes) {
	case 1:
		l.local[c.nodes[0]] = f32.Point{}
		c.temp = 0
	case 2:
		h := max(0.5, l.sep*(l.w(c.nodes[0])+l.w(c.nodes[1]))/4)
		l.local[c.nodes[0]], l.local[c.nodes[1]] = f32.Pt(-h, 0), f32.Pt(h, 0)
		c.temp = 0
	}
}

// settled reports whether no component is still moving.
func (l *forceLayout) settled() bool {
	for i := range l.comps {
		if l.comps[i].temp >= minTemp {
			return false
		}
	}
	return true
}

// step moves every unsettled component one iteration, then packs them again.
func (l *forceLayout) step() {
	for len(l.disp) < len(l.local) {
		l.disp = append(l.disp, f32.Point{})
	}
	for i := range l.comps {
		if l.comps[i].temp >= minTemp {
			l.stepComponent(&l.comps[i])
		}
	}
	l.pack()
}

// run steps until settled or n steps.
func (l *forceLayout) run(n int) {
	for i := 0; i < n && !l.settled(); i++ {
		l.step()
	}
}

// stepComponent is one Fruchterman–Reingold iteration (k = 1) within a component, with
// Barnes–Hut repulsion and a gravity towards its centre; the component is then recentred.
func (l *forceLayout) stepComponent(c *component) {
	l.buildTree(c.nodes)
	for _, id := range c.nodes {
		l.disp[id] = l.repulsion(id)
	}
	for _, e := range c.edges {
		d := l.local[e[0]].Sub(l.local[e[1]])
		dist := float32(math.Hypot(float64(d.X), float64(d.Y)))
		f := d.Mul(dist)  // dist² / k along the unit vector
		if l.soften > 0 { // weaker along a hub's many edges, so its clients don't all crowd it
			da, db := float64(len(l.adj[e[0]])), float64(len(l.adj[e[1]]))
			f = f.Mul(float32(math.Pow(da*db, -float64(l.soften)/2)))
		}
		l.disp[e[0]] = l.disp[e[0]].Sub(f)
		l.disp[e[1]] = l.disp[e[1]].Add(f)
	}
	if l.pull > 0 {
		l.pullGroups(c)
	}
	for _, id := range c.nodes {
		d := l.disp[id].Sub(l.local[id].Mul(compGravity))
		if n := float32(math.Hypot(float64(d.X), float64(d.Y))); n > c.temp {
			d = d.Mul(c.temp / n)
		}
		l.local[id] = l.local[id].Add(d)
	}
	l.separate(c)
	if c.temp*0.97 < minTemp { // settling: leave no two nodes closer than their room
		for range 30 {
			if !l.separate(c) {
				break
			}
		}
	}
	var ctr f32.Point
	for _, id := range c.nodes {
		ctr = ctr.Add(l.local[id])
	}
	ctr = ctr.Mul(1 / float32(len(c.nodes)))
	for _, id := range c.nodes {
		l.local[id] = l.local[id].Sub(ctr)
	}
	c.temp *= 0.97
}

// pullGroups pulls each node towards the centre of its group's nodes in c and pushes the groups'
// centres apart as if each were one node as heavy as its members (D83). The push is what
// separates groups that start mixed: a pull alone only squeezes them together.
func (l *forceLayout) pullGroups(c *component) {
	group := func(id int32) int32 {
		if int(id) < len(l.group) {
			return l.group[id]
		}
		return -1
	}
	l.gact = l.gact[:0]
	for _, id := range c.nodes {
		if g := group(id); g >= 0 {
			if l.gn[g] == 0 {
				l.gact = append(l.gact, g)
			}
			l.gsum[g], l.gn[g] = l.gsum[g].Add(l.local[id]), l.gn[g]+1
		}
	}
	for _, g := range l.gact {
		l.gsum[g] = l.gsum[g].Mul(1 / float32(l.gn[g])) // now the centre
		l.gpush[g] = f32.Point{}
	}
	for i, g := range l.gact {
		for _, h := range l.gact[i+1:] {
			d := l.gsum[g].Sub(l.gsum[h])
			dd := d.X*d.X + d.Y*d.Y
			if dd < 1e-6 { // the same centre: apart along a direction fixed by the groups
				a := float64(g*7+h) * 2.39996
				d, dd = f32.Pt(float32(math.Cos(a)), float32(math.Sin(a))).Mul(1e-3), 1e-6
			}
			f := d.Mul(l.pull / dd)
			l.gpush[g] = l.gpush[g].Add(f.Mul(float32(l.gn[h])))
			l.gpush[h] = l.gpush[h].Sub(f.Mul(float32(l.gn[g])))
		}
	}
	for _, id := range c.nodes {
		if g := group(id); g >= 0 && l.gn[g] > 1 {
			pull := l.gsum[g].Sub(l.local[id]).Mul(l.pull)
			l.disp[id] = l.disp[id].Add(pull).Add(l.gpush[g])
		}
	}
	for _, g := range l.gact {
		l.gsum[g], l.gn[g] = f32.Point{}, 0
	}
}

// separate pushes apart every two nodes of c closer than their room, sep×(wa+wb)/2, each by half
// the shortfall, using a grid of cells as wide as the most room any pair needs. It reports
// whether it moved any.
func (l *forceLayout) separate(c *component) bool {
	if l.sep <= 0 || len(c.nodes) < 2 {
		return false
	}
	size := l.sep * max(l.maxW, 1)
	type cell struct{ x, y int32 }
	at := func(p f32.Point) cell {
		return cell{int32(math.Floor(float64(p.X / size))), int32(math.Floor(float64(p.Y / size)))}
	}
	grid := make(map[cell][]int32, len(c.nodes))
	for _, id := range c.nodes {
		k := at(l.local[id])
		grid[k] = append(grid[k], id)
	}
	moved := false
	for _, id := range c.nodes {
		k := at(l.local[id])
		for dx := int32(-1); dx <= 1; dx++ {
			for dy := int32(-1); dy <= 1; dy++ {
				for _, o := range grid[cell{k.x + dx, k.y + dy}] {
					if o <= id {
						continue
					}
					d := l.local[o].Sub(l.local[id])
					dist := float32(math.Hypot(float64(d.X), float64(d.Y)))
					need := l.sep * (l.w(id) + l.w(o)) / 2
					if dist >= need*0.999 {
						continue
					}
					if dist < 1e-6 { // on top of each other: apart along a direction fixed by the IDs
						a := float64(id*7+o) * 2.39996
						d, dist = f32.Pt(float32(math.Cos(a)), float32(math.Sin(a))), 1
					}
					push := d.Mul((need - dist) / 2 / dist)
					l.local[id] = l.local[id].Sub(push)
					l.local[o] = l.local[o].Add(push)
					moved = true
				}
			}
		}
	}
	return moved
}

// pack places each component's centre: the larger ones in rows about as wide as the pane's
// shape asks, largest first, and single endpoints and pairs in a grid strip below.
func (l *forceLayout) pack() {
	order := make([]int, 0, len(l.comps))
	area := float32(0)
	widest := float32(0)
	cell := float32(stripCell) // wide enough for the strip's heaviest pair
	for i := range l.comps {
		c := &l.comps[i]
		if len(c.nodes) <= stripMax {
			for _, id := range c.nodes {
				cell = max(cell, 2*l.sep*l.w(id)+0.5)
			}
		}
	}
	for i := range l.comps {
		c := &l.comps[i]
		r, heaviest := float32(0), float32(1)
		for _, id := range c.nodes {
			p := l.local[id]
			r = max(r, p.X*p.X+p.Y*p.Y)
			heaviest = max(heaviest, l.w(id))
		}
		c.radius = float32(math.Sqrt(float64(r))) + max(compMargin, l.sep*heaviest/2+0.5)
		if len(c.nodes) <= stripMax {
			area += cell * cell
			continue
		}
		order = append(order, i)
		area += 4 * c.radius * c.radius
		widest = max(widest, 2*c.radius)
	}
	sort.SliceStable(order, func(a, b int) bool {
		ca, cb := &l.comps[order[a]], &l.comps[order[b]]
		if len(ca.nodes) != len(cb.nodes) {
			return len(ca.nodes) > len(cb.nodes)
		}
		return ca.nodes[0] < cb.nodes[0]
	})
	aspect := l.aspect
	if aspect <= 0 {
		aspect = 1.6
	}
	width := max(float32(math.Sqrt(float64(area*aspect))), widest)

	x, y, rowH := float32(0), float32(0), float32(0)
	for _, i := range order {
		c := &l.comps[i]
		w := 2 * c.radius
		if x > 0 && x+w > width {
			x, y, rowH = 0, y+rowH, 0
		}
		c.offset = f32.Pt(x+c.radius, y+c.radius)
		x += w
		rowH = max(rowH, w)
	}
	y += rowH
	cols := max(int(width/cell), 1)
	k := 0
	for i := range l.comps {
		c := &l.comps[i]
		if len(c.nodes) > stripMax {
			continue
		}
		c.offset = f32.Pt((float32(k%cols)+0.5)*cell, y+(float32(k/cols)+0.5)*cell)
		k++
	}
}

// nodesOf lists the drawn endpoint IDs, ascending.
func (l *forceLayout) nodesOf() []int32 {
	var out []int32
	for id, c := range l.compOf {
		if c >= 0 {
			out = append(out, int32(id))
		}
	}
	return out
}

// at is a drawn endpoint's world position.
func (l *forceLayout) at(id int32) f32.Point { return l.local[id].Add(l.comps[l.compOf[id]].offset) }

// positions writes every drawn endpoint's world position into out, indexed by endpoint ID,
// with ok false for those not drawn. It reuses out's storage.
func (l *forceLayout) positions(out []f32.Point, ok []bool) ([]f32.Point, []bool) {
	out, ok = out[:0], ok[:0]
	for id, c := range l.compOf {
		if c < 0 {
			out, ok = append(out, f32.Point{}), append(ok, false)
			continue
		}
		out, ok = append(out, l.local[id].Add(l.comps[c].offset)), append(ok, true)
	}
	return out, ok
}

// A Barnes–Hut quadtree over one component's nodes, rebuilt every step.
type qnode struct {
	cx, cy, half float32 // a square cell
	mass         float32
	mx, my       float32  // centre of mass
	child        [4]int32 // 0 when absent (the root is never a child)
	body         int32    // the one node in a leaf, or -1
}

func (l *forceLayout) buildTree(nodes []int32) {
	minX, minY := float32(math.MaxFloat32), float32(math.MaxFloat32)
	maxX, maxY := -minX, -minY
	for _, id := range nodes {
		p := l.local[id]
		minX, minY, maxX, maxY = min(minX, p.X), min(minY, p.Y), max(maxX, p.X), max(maxY, p.Y)
	}
	half := max(maxX-minX, maxY-minY)/2 + 0.01
	l.tree = append(l.tree[:0], qnode{cx: (minX + maxX) / 2, cy: (minY + maxY) / 2, half: half, body: -1})
	for _, id := range nodes {
		l.insert(0, id, 0)
	}
	l.finish(0)
}

func (l *forceLayout) quadrant(n int32, p f32.Point) int {
	q := 0
	if p.X >= l.tree[n].cx {
		q |= 1
	}
	if p.Y >= l.tree[n].cy {
		q |= 2
	}
	return q
}

func (l *forceLayout) insert(n, id int32, depth int) {
	p := l.local[id]
	for {
		t := &l.tree[n]
		t.mass++
		t.mx += p.X
		t.my += p.Y
		if t.mass == 1 { // was empty: becomes a leaf
			t.body = id
			return
		}
		if depth > 40 || t.half < 1e-5 {
			t.body = -1 // nodes at the same spot: one cell of several, its mass counts them
			return
		}
		if t.body >= 0 { // a leaf: push its body down
			old := t.body
			t.body = -1
			l.descend(n, old, false)
		}
		n = l.descend(n, id, true)
		depth++
	}
}

// descend returns n's child holding p (creating it), and if push, does not count id in it yet.
func (l *forceLayout) descend(n, id int32, push bool) int32 {
	p := l.local[id]
	q := l.quadrant(n, p)
	if l.tree[n].child[q] == 0 {
		t := l.tree[n]
		h := t.half / 2
		cx, cy := t.cx-h, t.cy-h
		if q&1 != 0 {
			cx = t.cx + h
		}
		if q&2 != 0 {
			cy = t.cy + h
		}
		l.tree = append(l.tree, qnode{cx: cx, cy: cy, half: h, body: -1})
		l.tree[n].child[q] = int32(len(l.tree) - 1)
	}
	c := l.tree[n].child[q]
	if !push {
		t := &l.tree[c]
		t.mass++
		t.mx += p.X
		t.my += p.Y
		t.body = id
	}
	return c
}

// finish turns the mass sums into centres of mass.
func (l *forceLayout) finish(n int32) {
	t := &l.tree[n]
	if t.mass > 0 {
		t.mx /= t.mass
		t.my /= t.mass
	}
	for _, c := range t.child {
		if c != 0 {
			l.finish(c)
		}
	}
}

// repulsion is the total k²/d push on id from every other node of its component.
func (l *forceLayout) repulsion(id int32) f32.Point {
	p := l.local[id]
	var f f32.Point
	stack := [256]int32{0}
	sp := 1
	for sp > 0 {
		sp--
		t := &l.tree[stack[sp]]
		if t.mass == 0 || t.body == id && t.mass == 1 {
			continue
		}
		dx, dy := p.X-t.mx, p.Y-t.my
		d2 := dx*dx + dy*dy
		leaf := t.child == [4]int32{}
		if leaf || 4*t.half*t.half < bhTheta*bhTheta*d2 {
			m := t.mass
			if leaf && t.body == id { // a cluster this node is in: the others push
				m--
			}
			if d2 < 1e-8 { // same spot: a fixed nudge by ID, so coincident nodes separate
				a := float64(id) * 2.39996
				dx, dy, d2 = float32(math.Cos(a))*1e-2, float32(math.Sin(a))*1e-2, 1e-4
			}
			f.X += dx * m / d2
			f.Y += dy * m / d2
			continue
		}
		for _, c := range t.child {
			if c != 0 && sp < len(stack) {
				stack[sp] = c
				sp++
			}
		}
	}
	return f
}

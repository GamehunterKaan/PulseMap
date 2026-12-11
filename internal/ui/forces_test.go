package ui

import (
	"math"
	"testing"

	"gioui.org/f32"
)

// testGraph: a ring of `ring` nodes with chords, a star of `star` leaves, `pairs` pairs and
// `singles` lone nodes, with IDs interleaved so components aren't contiguous.
func testGraph(ring, star, pairs, singles int) (nodes []int32, edges [][2]int32) {
	id := int32(0)
	next := func() int32 { id++; nodes = append(nodes, id-1); return id - 1 }
	var r []int32
	for i := 0; i < ring; i++ {
		r = append(r, next())
		if i%3 == 0 {
			next() // a single between ring members
		}
	}
	for i := range r {
		edges = append(edges, [2]int32{r[i], r[(i+1)%len(r)]})
		if i%5 == 0 {
			edges = append(edges, [2]int32{r[i], r[(i+len(r)/2)%len(r)]})
		}
	}
	hub := next()
	for i := 0; i < star; i++ {
		edges = append(edges, [2]int32{hub, next()})
	}
	for i := 0; i < pairs; i++ {
		a, b := next(), next()
		edges = append(edges, [2]int32{a, b})
	}
	for i := 0; i < singles; i++ {
		next()
	}
	return nodes, edges
}

func settle(t *testing.T, nodes []int32, edges [][2]int32) *forceLayout {
	t.Helper()
	l := &forceLayout{aspect: 1.6}
	l.setGraph(nodes, edges)
	l.run(2000)
	if !l.settled() {
		t.Fatal("not settled after 2000 steps")
	}
	return l
}

func TestLayoutComponents(t *testing.T) {
	nodes, edges := testGraph(30, 12, 4, 0)
	l := settle(t, nodes, edges)
	// 30-node ring, 13-node star, 4 pairs, 10 singles placed between ring members.
	sizes := map[int]int{}
	for _, c := range l.comps {
		sizes[len(c.nodes)]++
	}
	if sizes[30] != 1 || sizes[13] != 1 || sizes[2] != 4 || sizes[1] != 10 || len(l.comps) != 16 {
		t.Fatalf("components by size: %v", sizes)
	}
}

// Packed components never overlap, and big ones sit above the strip of small ones.
func TestLayoutPacking(t *testing.T) {
	nodes, edges := testGraph(40, 20, 6, 5)
	l := settle(t, nodes, edges)
	pos, ok := l.positions(nil, nil)
	for i := range l.comps {
		for j := i + 1; j < len(l.comps); j++ {
			a, b := &l.comps[i], &l.comps[j]
			ra, rb := a.radius, b.radius
			if len(a.nodes) <= stripMax {
				ra = stripCell / 2
			}
			if len(b.nodes) <= stripMax {
				rb = stripCell / 2
			}
			d := a.offset.Sub(b.offset)
			// Boxes, not circles, are packed: compare along each axis.
			if math.Abs(float64(d.X)) < float64(ra+rb)-1e-3 && math.Abs(float64(d.Y)) < float64(ra+rb)-1e-3 {
				t.Fatalf("components %d and %d overlap: %v %v r %v %v", i, j, a.offset, b.offset, ra, rb)
			}
		}
	}
	// Every node lies within its component's circle.
	for id, c := range l.compOf {
		if c < 0 {
			continue
		}
		if !ok[id] {
			t.Fatal("drawn node not reported")
		}
		comp := &l.comps[c]
		if d := pos[id].Sub(comp.offset); math.Hypot(float64(d.X), float64(d.Y)) > float64(comp.radius)+1e-3 {
			t.Fatalf("node %d outside its component", id)
		}
	}
}

// The same input gives the same picture.
func TestLayoutDeterministic(t *testing.T) {
	nodes, edges := testGraph(25, 9, 3, 2)
	a, _ := settle(t, nodes, edges).positions(nil, nil)
	b, _ := settle(t, nodes, edges).positions(nil, nil)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("node %d: %v then %v", i, a[i], b[i])
		}
	}
}

// Edges end near their ideal length: the forces balance, and no node flies off.
func TestLayoutShape(t *testing.T) {
	nodes, edges := testGraph(30, 0, 0, 0)
	l := settle(t, nodes, edges)
	pos, _ := l.positions(nil, nil)
	sum := 0.0
	for _, e := range edges {
		d := pos[e[0]].Sub(pos[e[1]])
		sum += math.Hypot(float64(d.X), float64(d.Y))
	}
	if mean := sum / float64(len(edges)); mean < 0.4 || mean > 3 {
		t.Fatalf("mean edge length %.2f", mean)
	}
}

// Growing the graph keeps drawn nodes where they were, and two groups joined by a new edge
// become one component.
func TestLayoutGrowsAndMerges(t *testing.T) {
	nodes, edges := testGraph(10, 6, 0, 0) // ring 0..13 (with singles), star from the hub
	l := settle(t, nodes, edges)
	before, _ := l.positions(nil, nil)
	ring := l.compOf[0]
	rel := func(pos []f32.Point, id int) f32.Point { return pos[id].Sub(pos[0]) }
	nodes = append(nodes, int32(len(before)))
	edges = append(edges, [2]int32{0, int32(len(before))})
	l.setGraph(nodes, edges)
	after, _ := l.positions(nil, nil)
	for id := range before {
		// Members of the grown component keep their shape; only its packed place may move.
		if l.compOf[id] == ring && rel(after, id) != rel(before, id) {
			if d := rel(after, id).Sub(rel(before, id)); math.Hypot(float64(d.X), float64(d.Y)) > 1e-3 {
				t.Fatalf("node %d moved within its group by %v when the graph grew", id, d)
			}
		}
	}
	hub := int32(0)
	for _, e := range edges {
		if e[0] != 0 && e[1] != 0 {
			hub = e[0]
		}
	}
	ring, star := l.compOf[0], l.compOf[hub]
	if ring == star {
		t.Fatal("ring and star should start apart")
	}
	edges = append(edges, [2]int32{0, hub})
	l.setGraph(nodes, edges)
	if l.compOf[0] != l.compOf[hub] {
		t.Fatal("a new conversation didn't merge the groups")
	}
	if l.settled() {
		t.Fatal("a merged component should be warm again")
	}
	l.run(2000)
	if !l.settled() {
		t.Fatal("merged graph didn't settle")
	}
}

// A component's shape survives packing: local positions are relative to the component.
func TestLayoutCoincidentNodes(t *testing.T) {
	l := &forceLayout{}
	l.setGraph([]int32{0, 1, 2}, [][2]int32{{0, 1}, {1, 2}})
	for i := range l.local {
		l.local[i] = f32.Point{} // all at one spot
	}
	l.comps[0].temp = heatChanged
	l.run(500)
	pos, _ := l.positions(nil, nil)
	if pos[0] == pos[1] || pos[1] == pos[2] || pos[0] == pos[2] {
		t.Fatalf("coincident nodes never separated: %v", pos)
	}
}

func BenchmarkLayoutStep(b *testing.B) {
	for _, n := range []int{1000, 5000, 20000} {
		b.Run(itoa(n), func(b *testing.B) {
			nodes, edges := scaleGraph(n)
			l := &forceLayout{aspect: 1.6}
			l.setGraph(nodes, edges)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				l.comps[0].temp = heatChanged // keep it moving
				l.step()
			}
		})
	}
}

// scaleGraph is a capture-like graph of n endpoints: a few hundred busy servers, most
// endpoints clients talking to one to three of them, 1.5 conversations per endpoint.
func scaleGraph(n int) (nodes []int32, edges [][2]int32) {
	servers := max(n/40, 5)
	seed := uint32(12345)
	rnd := func(m int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>8) % m
	}
	for i := 0; i < n; i++ {
		nodes = append(nodes, int32(i))
		if i < servers {
			continue
		}
		k := 1 + rnd(2)
		for j := 0; j < k; j++ {
			edges = append(edges, [2]int32{int32(rnd(servers)), int32(i)})
		}
	}
	return nodes, edges
}

func itoa(n int) string {
	if n >= 1000 {
		return itoa(n/1000) + "k"
	}
	return string(rune('0'+n/100%10)) + string(rune('0'+n/10%10)) + string(rune('0'+n%10))
}

// With a separation set, no two nodes end closer than it, even in a dense group (D78).
func TestLayoutSeparation(t *testing.T) {
	nodes, edges := testGraph(40, 25, 5, 4)
	for i := int32(0); i < 30; i++ { // make the ring dense: many chords
		for j := i + 2; j < 30; j += 3 {
			edges = append(edges, [2]int32{nodes[i], nodes[j]})
		}
	}
	l := &forceLayout{aspect: 1.6, sep: 1}
	l.setGraph(nodes, edges)
	l.run(3000)
	if !l.settled() {
		t.Fatal("not settled")
	}
	pos, ok := l.positions(nil, nil)
	closest := float32(math.MaxFloat32)
	for i := range pos {
		for j := i + 1; j < len(pos); j++ {
			if ok[i] && ok[j] {
				d := pos[i].Sub(pos[j])
				closest = min(closest, float32(math.Hypot(float64(d.X), float64(d.Y))))
			}
		}
	}
	if closest < 0.95 {
		t.Fatalf("two nodes %.3f apart, want at least about 1", closest)
	}
}

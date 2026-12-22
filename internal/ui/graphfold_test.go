package ui

import (
	"cmp"
	"fmt"
	"image"
	"math"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// manyHosts writes a capture of n conversations among about n endpoints: some networks dense, some
// sparse, a few busy hosts, and some endpoints that talk to themselves.
func manyHosts(t *testing.T, n int) string {
	path := filepath.Join(t.TempDir(), "many.pcap")
	r := rand.New(rand.NewPCG(1, 2))
	host := func() netip.Addr {
		switch r.IntN(4) {
		case 0:
			return netip.AddrFrom4([4]byte{10, 0, byte(r.IntN(8)), byte(r.IntN(256))})
		case 1:
			return netip.AddrFrom4([4]byte{10, byte(r.IntN(6)), byte(r.IntN(256)), byte(r.IntN(256))})
		case 2:
			return netip.AddrFrom4([4]byte{192, 168, byte(r.IntN(3)), byte(r.IntN(40))})
		}
		return netip.AddrFrom4([4]byte{byte(20 + r.IntN(30)), byte(r.IntN(4)), byte(r.IntN(256)), byte(r.IntN(256))})
	}
	writeUDP(t, path, n, func(i int) (src, dst netip.Addr, at time.Duration) {
		src, dst = host(), host()
		switch r.IntN(20) {
		case 0:
			dst = src
		case 1, 2, 3:
			dst = netip.AddrFrom4([4]byte{10, 0, 0, byte(r.IntN(4))})
		}
		return src, dst, time.Duration(i) * time.Millisecond
	})
	return path
}

// The folding, its edges, traffic and members are what going through the whole tree and every
// conversation gives (eager, below), whatever the view, the subnets opened by hand and the order
// they come in: looking only at what is in view changes nothing drawn (#87).
func TestGraphFoldsAsWhole(t *testing.T) {
	h := newHarness(t, DarkPalette, manyHosts(t, 6000), image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	r := rand.New(rand.NewPCG(3, 4))
	rests, crampeds, fitted, byHand, most := 0, 0, 0, 0, 0
	for step := range 1500 {
		switch k := r.IntN(20); {
		case k == 0: // back to the fitted view
			g.manual, g.opened = false, nil
			g.openGen++
			fitted++
		case k == 1: // and with what is open by hand
			g.manual = false
		case k < 6: // open some by hand
			for range 4 {
				if g.unfold(int32(r.IntN(len(g.cut.nodes)))) {
					byHand++
				}
			}
		case k < 10: // to a node, near or far
			g.manual = true
			if n := r.IntN(len(g.cut.nodes)); g.cut.tree[n] >= 0 {
				if p, ok := g.treePos(g.cut.tree[n]); ok {
					g.centre = p
				}
			}
			g.scale = g.dp * float32(math.Exp(r.Float64()*9-5))
		case k < 15: // pan
			g.manual = true
			g.centre = g.centre.Add(f32.Pt(r.Float32()-0.5, r.Float32()-0.5).Mul(1000 / g.scale))
		default:
			g.manual = true
			g.scale *= float32(math.Exp(r.Float64()*2 - 1))
		}
		want := &eager{Graph: g}
		want.fold()
		g.recut()
		if diff := want.diff(g.cut); diff != "" {
			t.Fatalf("step %d, %d nodes, scale %v: %s", step, len(g.cut.nodes), g.scale, diff)
		}
		most = max(most, len(g.cut.nodes))
		for i, s := range g.cut.restOf {
			if s >= 0 && g.cut.cramped[i] {
				crampeds++
			} else if s >= 0 {
				rests++
			}
		}
	}
	t.Logf("%d nodes at most, %d rests off screen, %d for want of room, %d fitted, %d by hand", most, rests, crampeds, fitted, byHand)
	if rests == 0 || crampeds == 0 || fitted == 0 || byHand == 0 {
		t.Error("the steps test little")
	}
}

// A pan or zoom looks only at what is in view, not at the whole capture (#87): of some
// 55,000 endpoints few are placed, and few endpoints' conversations are gone through. What
// carries the selection is kept while the folding and the selection stay (#88).
func TestGraphFoldingWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep.pcap")
	r := rand.New(rand.NewPCG(5, 6))
	writeUDP(t, path, 60000, func(i int) (src, dst netip.Addr, at time.Duration) {
		host := func() netip.Addr {
			return netip.AddrFrom4([4]byte{10, byte(r.IntN(32)), byte(r.IntN(32)), byte(r.IntN(64))})
		}
		return host(), host(), time.Duration(i) * 10 * time.Microsecond
	})
	h := newHarness(t, DarkPalette, path, image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	mid := toWindow(t, h, busiest(t, h))
	h.scroll(mid, 14)
	tree, eps := len(g.order.tree), len(g.eps)
	mostPlaced, mostGone := 0, 0
	for range 20 {
		g.centre = g.centre.Add(f32.Pt(10/g.scale, 0))
		for i := range g.work.nodeOf {
			g.work.nodeOf[i] = -7
		}
		g.recut()
		placed, gone := 0, 0
		for i := range tree {
			if g.work.onAt[i] == g.work.frame || g.work.posAt[i] == g.work.frame {
				placed++
			}
		}
		for _, n := range g.work.nodeOf {
			if n != -7 {
				gone++
			}
		}
		mostPlaced, mostGone = max(mostPlaced, placed), max(mostGone, gone)
	}
	t.Logf("of %d subnets and endpoints in the tree at most %d placed, of %d endpoints at most %d gone through", tree, mostPlaced, eps, mostGone)
	if mostPlaced > tree/20 || mostGone > eps/20 || mostGone == 0 {
		t.Error("a pan goes through too much of the capture, or the case tests little")
	}

	for range 200 {
		h.frame()
	}
	var ids []uint32
	for _, id := range g.cut.members(0) {
		ids = append(ids, uint32(id))
	}
	h.v.selectOnly(selEndpoints, ids...)
	h.frame()
	each := func() { g.eachSelected(func(int32) bool { return true }) }
	each()
	if g.nodeStr[0] != selected || len(g.selNodes) != 1 {
		t.Fatalf("the selected node's strength %v, %d whole nodes selected", g.nodeStr[0], len(g.selNodes))
	}
	g.nodeStr[0], g.selNodes = 0, nil
	h.frame()
	each()
	if g.nodeStr[0] != 0 || g.selNodes != nil {
		t.Error("a still frame works out again what is selected")
	}
	h.v.selectOnly(selEndpoints, ids[0])
	h.v.selectOnly(selEndpoints, ids...)
	h.frame()
	if g.nodeStr[0] != selected {
		t.Error("a new selection isn't shown")
	}
}

// A new filter keeps the Graph's picture until it has been applied to the whole capture, then the
// Graph moves on once (D320, #89): counts of an unfinished filter, or of a view since replaced,
// change nothing, and a subnet opened by hand stays open. A filter on findings waits for detection,
// so here it is unfinished for as long as the test wants.
func TestGraphKeepsPictureWhileFiltering(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g, c := &h.v.graph, h.v.capture
	open := unfoldOne(t, h)
	g.still = nil // count off the frame, as the window does
	was, now := g.graphData, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	refresh := func() {
		now = now.Add(time.Second)
		g.refresh(h.v.view(), h.v.window(), now)
		if g.counting { // let the count end, for the next refresh
			g.counted <- <-g.counted
		}
	}

	c.ExpectFindings()
	udp, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(udp)
	replaced := h.v.view()
	f, err := engine.ParseFilter("finding scan or tcp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	for range 3 {
		if refresh(); g.counting {
			t.Fatal("a filter still being applied is counted")
		}
	}
	if g.graphData != was {
		t.Fatalf("a filter still being applied is drawn: %d of %d endpoints", len(g.fine.nodes), len(was.fine.nodes))
	}
	for _, v := range []*engine.View{replaced, h.v.view()} { // a count under way when the filter changed
		g.counted, g.counting = make(chan *graphData, 1), true
		g.counted <- countGraph(v, drawnMost, h.v.window())
		refresh()
		if g.graphData != was {
			t.Fatal("a late count is drawn")
		}
	}
	var at time.Time // when the next frame is asked for, once nothing moves
	for deadline := time.Now().Add(20 * time.Second); at.IsZero() && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		h.frame()
		at, _ = h.r.WakeupTime()
	}
	if want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(filterEvery); !at.Equal(want) {
		t.Fatalf("waiting for the filter, the next frame is asked for at %v, want %v", at, want)
	}

	c.EndFindings(nil)
	h.waitFilter()
	moves := 0
	for last, i := g.graphData, 0; i < 5; i++ {
		if refresh(); g.graphData != last {
			last = g.graphData
			moves++
		}
	}
	if moves != 1 || g.view != h.v.view() || !g.done {
		t.Fatalf("the filter applied, the Graph moved on %d times, to a finished count of it: %v", moves, g.view == h.v.view() && g.done)
	}
	g.recut()
	if !slices.Contains(g.opened, open) {
		t.Fatalf("%v, opened by hand, closed", open)
	}
}

// unfoldOne opens a folded node by hand and gives its prefix.
func unfoldOne(t *testing.T, h *harness) netip.Prefix {
	t.Helper()
	g := &h.v.graph
	for i := range int32(len(g.cut.nodes)) {
		if g.unfold(i) {
			h.frame()
			return g.opened[0]
		}
	}
	t.Fatal("no folded node to open")
	return netip.Prefix{}
}

// A count of a capture or filter not finished doesn't close a subnet opened by hand that it has
// not come to yet (#89).
func TestGraphPartialCountKeepsOpened(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g, c := &h.v.graph, h.v.capture
	open := unfoldOne(t, h)
	g.still = nil
	c.ExpectFindings()
	f, err := engine.ParseFilter("finding scan")
	if err != nil {
		t.Fatal(err)
	}
	part := countGraph(c.Filter(f), drawnMost, c.Span()) // nothing yet
	if _, ok := part.treeAt[open]; ok || part.done {
		t.Fatalf("the count has %v (%v) or is done (%v)", open, ok, part.done)
	}
	g.apply(part)
	g.recut()
	g.apply(countGraph(c.View, drawnMost, c.Span()))
	g.recut()
	if !slices.Contains(g.opened, open) || !g.work.open[g.treeAt[open]] {
		t.Fatalf("%v, opened by hand, closed: %v", open, g.opened)
	}
}

// eager folds the Graph as it did before #87, going through the whole tree, every endpoint and
// every conversation.
type eager struct {
	*Graph
	tvSum         []f32.Point
	tvN           []int32
	tvOn, tvReach []bool

	nodes                []foldNode
	tree, restOf, restAt []int32
	cramped              []bool
	of, fineTo, restFine []int32
	inside               [][2]int64
	edges                []graphEdge
	convEdge             []int32
	nowOpen              map[netip.Prefix]bool
}

// fold works out the folding recut is about to.
func (g *eager) fold() {
	var user []int32
	for _, p := range g.opened {
		if t, ok := g.treeAt[p]; ok && len(g.order.tree[t].kids) > 0 {
			user = append(user, t)
		}
	}
	open, hide, part := g.opens(g.readableAt(1), user)
	c := g.folded(open, hide, part)
	c.draw()
	c.nowOpen = map[netip.Prefix]bool{}
	for t, on := range open {
		if on {
			c.nowOpen[g.order.tree[t].prefix] = true
		}
	}
	*g = *c
}

// diff says how c differs from g, or "".
func (g *eager) diff(c *graphCut) string {
	switch {
	case !slices.Equal(g.tree, c.tree):
		return "other nodes"
	case !slices.Equal(g.restOf, c.restOf) || !slices.Equal(g.restAt, c.restAt) || !slices.Equal(g.cramped, c.cramped):
		return "other rests"
	case !slices.Equal(g.fineTo, c.fineTo) || !slices.Equal(g.restFine, c.restFine):
		return "other places"
	case !slices.Equal(g.inside, c.inside):
		return "other traffic within nodes"
	case len(g.nowOpen) != len(g.openSet):
		return "other subnets open"
	case len(g.edges) != len(c.edges):
		return fmt.Sprintf("%d edges, want %d", len(c.edges), len(g.edges))
	}
	for p := range g.nowOpen {
		if !g.openSet[p] {
			return fmt.Sprintf("%v is not open", p)
		}
	}
	for i, e := range g.edges {
		if got := c.edges[i]; got.a != e.a || got.b != e.b || got.packets != e.packets || got.bytes != e.bytes || got.convs != e.convs || got.first != e.first {
			return fmt.Sprintf("edge %d is %+v, want %+v", i, got, e)
		}
	}
	for i, n := range g.nodes {
		if m := c.members(int32(i)); !slices.Equal(m, n.members) || int(c.size[i]) != len(m) || c.first[i] != m[0] || c.nodes[i].packets != n.packets {
			return fmt.Sprintf("node %d, %s, has other endpoints or packets", i, c.name[i])
		}
	}
	for id, n := range g.of {
		if got := c.nodeOf(engine.EndpointID(id)); got != n {
			return fmt.Sprintf("endpoint %d is in node %d, want %d", id, got, n)
		}
	}
	for ci, e := range g.convEdge {
		got, flipped := c.edgeOf(engine.ConversationID(ci))
		if got != e || e >= 0 && flipped != (g.of[g.convs[ci].A] != c.edges[e].a) {
			return fmt.Sprintf("conversation %d is in edge %d (flipped %v), want %d", ci, got, flipped, e)
		}
	}
	if len(g.edges) > 0 {
		var want []uint32
		e := int32(len(g.edges) / 2)
		for ci, ce := range g.convEdge {
			if ce == e {
				want = append(want, uint32(ci))
			}
		}
		if got := c.edgeConvs(e); !slices.Equal(got, want) {
			return fmt.Sprintf("edge %d sums conversations %v, want %v", e, got, want)
		}
	}
	return ""
}

func (g *eager) opens(room int, user []int32) (open, hide []bool, part map[int32]int) {
	o := g.order
	n := len(o.tree)
	open = make([]bool, n)
	if g.manual && g.openSet != nil {
		for p := range g.openSet { // the last folding's, by prefix, so a recount keeps it
			if t, ok := g.treeAt[p]; ok && len(o.tree[t].kids) > 0 {
				open[t] = true
			}
		}
		for _, s := range o.steps { // nested: one under a closed subnet closes
			if up := o.tree[s].up; up >= 0 && !open[up] {
				open[s] = false
			}
		}
	} else {
		count := len(o.roots)
		for _, s := range o.steps {
			k := len(o.tree[s].kids)
			if count-1+k > room {
				break
			}
			open[s] = true
			count += k - 1
		}
	}
	if g.manual {
		g.viewTree()
	}
	mine := make([]bool, n)
	for _, t := range user {
		if g.manual && !g.tvReach[t] {
			continue // opened by hand, it stays open while in view (D143)
		}
		for a := t; a >= 0 && !mine[a]; a = o.tree[a].up {
			mine[a], open[a] = true, true
		}
	}

	// What is drawn: each closed root, and for each open subnet its closed parts on screen (vis)
	// and, if any are off screen (hid), one node for them (D145). At the fitted view none is.
	off := func(k int32) bool { return g.manual && !g.tvOn[k] }
	vis, hid := make([]int32, n), make([]int32, n)
	cost := func(t int32) int {
		if hid[t] > 0 {
			return int(vis[t]) + 1
		}
		return int(vis[t])
	}
	count := func(s int32) {
		vis[s], hid[s] = 0, 0
		for _, k := range o.tree[s].kids {
			switch {
			case open[k]:
			case off(k):
				hid[s]++
			default:
				vis[s]++
			}
		}
	}
	total := 0
	for _, r := range o.roots {
		if !open[r] {
			total++
		}
	}
	for t := range int32(n) {
		if open[t] {
			count(t)
			total += cost(t)
		}
	}
	// set opens or closes s, one whose parts are closed, keeping total.
	set := func(s int32, on bool) {
		up := o.tree[s].up
		if up >= 0 {
			total -= cost(up)
		}
		d := int32(1)
		if on {
			open[s] = true
			count(s)
			total += cost(s)
			d = -1
		} else {
			total -= cost(s)
			open[s] = false
		}
		switch {
		case up < 0:
			total += int(d)
		case off(s):
			hid[up] += d
		default:
			vis[up] += d
		}
		if up >= 0 {
			total += cost(up)
		}
	}
	if g.manual {
		g.inView(open, mine, room, set, func() int { return total })
	}
	for i := len(o.steps) - 1; i >= 0 && total > drawnMost; i-- { // the quietest first
		if s := o.steps[i]; open[s] && !mine[s] && !g.openKid(open, s) {
			set(s, false)
		}
	}
	part = map[int32]int{}
	for i := len(user) - 1; i >= 0 && total > drawnMost; i-- {
		u := user[i]
		opened := int32(0)
		for _, c := range o.tree[u].kids {
			if open[c] {
				opened++
			}
		}
		// Shown: its open parts, then its busiest closed ones up to show, then one for the rest.
		show := max(int(opened+vis[u])+cost(u)-int(vis[u])-1-(total-drawnMost), int(opened), 1)
		if show >= int(opened+vis[u]) {
			continue
		}
		part[u] = show
		total -= cost(u) - (show - int(opened) + 1)
	}
	hide = make([]bool, n)
	for t := range int32(n) {
		if up := o.tree[t].up; up >= 0 && open[up] && !open[t] && off(t) {
			hide[t] = true
		}
	}
	return open, hide, part
}

func (g *eager) openKid(open []bool, s int32) bool {
	for _, k := range g.order.tree[s].kids {
		if open[k] {
			return true
		}
	}
	return false
}

func (g *eager) inView(open, mine []bool, room int, set func(int32, bool), total func() int) {
	o := g.order
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	kidsOn := func(s int32) (n int) {
		for _, k := range o.tree[s].kids {
			n += b2i(g.tvOn[k])
		}
		return n
	}
	// drawn: a closed node under open ones, or an open subnet with every part off screen, which
	// is drawn itself (folded).
	drawn := func(t int32) bool {
		if up := o.tree[t].up; up >= 0 && !open[up] {
			return false
		}
		return !open[t] || !g.openKid(open, t) && kidsOn(t) == 0
	}
	on := func(t int32) int { return b2i(drawn(t) && g.tvOn[t]) }
	// near is the nodes on screen that toggling s can change: s, its parts and the subnet above.
	near := func(s int32) (n int) {
		n = on(s)
		for _, k := range o.tree[s].kids {
			n += on(k)
		}
		if up := o.tree[s].up; up >= 0 {
			n += on(up)
		}
		return n
	}
	for i := len(o.steps) - 1; i >= 0; i-- {
		if s := o.steps[i]; open[s] && !mine[s] && !g.tvReach[s] && !g.openKid(open, s) {
			set(s, false)
		}
	}
	shown := 0 // nodes on screen; a subnet's rest is drawn off screen
	for t := range int32(len(o.tree)) {
		shown += on(t)
	}
	for i := len(o.steps) - 1; i >= 0 && shown > room; i-- {
		if s := o.steps[i]; open[s] && !mine[s] && !g.openKid(open, s) {
			was := near(s)
			set(s, false)
			shown += near(s) - was
		}
	}
	for _, s := range o.steps {
		if open[s] || !drawn(s) || !g.tvOn[s] {
			continue
		}
		was := near(s)
		set(s, true)
		d := near(s) - was
		if shown+d > room || total() > drawnMost {
			set(s, false)
			continue
		}
		shown += d
	}
}

func (g *eager) viewTree() {
	d, o := g.graphData, g.order
	n := len(o.tree)
	g.tvSum, g.tvN = grow(g.tvSum[:0], n)[:n], grow(g.tvN[:0], n)[:n]
	g.tvOn, g.tvReach = grow(g.tvOn[:0], n)[:n], grow(g.tvReach[:0], n)[:n]
	clear(g.tvSum)
	clear(g.tvN)
	clear(g.tvReach)
	w, h := float32(g.size.X), float32(g.size.Y)
	near := func(p f32.Point) bool { return p.X >= 0 && p.Y >= 0 && p.X <= w && p.Y <= h }
	for fi, id := range g.fineRep {
		if !g.isShown(id) {
			continue
		}
		p := g.shown[id]
		for t := d.treeAt[d.fine.nodes[fi].prefix]; t >= 0; t = o.tree[t].up {
			g.tvSum[t] = g.tvSum[t].Add(p)
			g.tvN[t]++
		}
	}
	g.work.frame++
	for t := range int32(n) {
		g.tvOn[t] = false
		if g.tvN[t] > 0 {
			g.tvOn[t] = near(g.toScreen(g.tvSum[t].Mul(1 / float32(g.tvN[t]))))
		} else if !d.coarse[t] {
			if p, ok := g.treePos(t); ok {
				g.tvOn[t] = near(g.toScreen(p))
			}
		}
		if g.tvOn[t] && (!d.coarse[t] || d.fineAt[t] >= 0) { // a place of its own, not a centre
			for a := t; a >= 0 && !g.tvReach[a]; a = o.tree[a].up {
				g.tvReach[a] = true
			}
		}
	}
}

func (g *eager) folded(open, hide []bool, part map[int32]int) *eager {
	d := g.graphData
	o := d.order
	type item struct {
		n                    foldNode
		tree, restOf, restAt int32
		cramped              bool
	}
	var items []item
	var walk func(i int32)
	walk = func(i int32) {
		t := &o.tree[i]
		if !open[i] {
			items = append(items, item{t.foldNode, i, -1, -1, false})
			return
		}
		var shown, rest []int32
		for _, k := range t.kids {
			if hide[k] {
				rest = append(rest, k)
			} else {
				shown = append(shown, k)
			}
		}
		show, cramped := part[i]
		if cramped {
			first := func(k int32) int32 {
				if open[k] {
					return d.rankOf[k] - math.MaxInt32
				}
				return d.rankOf[k]
			}
			slices.SortFunc(shown, func(a, b int32) int { return cmp.Compare(first(a), first(b)) })
			shown, rest = shown[:show], append(rest, shown[show:]...)
		}
		if len(shown) == 0 && !cramped { // every part off screen: the subnet itself, in its place
			items = append(items, item{t.foldNode, i, -1, -1, false})
			return
		}
		if len(rest) == 1 {
			shown, rest = append(shown, rest...), nil
		}
		for _, k := range shown {
			walk(k)
		}
		if len(rest) == 0 {
			return
		}
		n := foldNode{prefix: t.prefix, parent: t.prefix}
		at := rest[0]
		for _, k := range rest {
			n.members = append(n.members, o.tree[k].members...)
			n.packets += o.tree[k].packets
			if d.rankOf[k] < d.rankOf[at] {
				at = k
			}
		}
		slices.Sort(n.members)
		items = append(items, item{n, -1, i, at, cramped})
	}
	for _, r := range o.roots {
		walk(r)
	}
	slices.SortStableFunc(items, func(a, b item) int {
		return cmp.Or(cmp.Compare(b.n.packets, a.n.packets), comparePrefix(a.n.prefix, b.n.prefix))
	})
	c := &eager{Graph: g.Graph}
	for _, it := range items {
		c.nodes = append(c.nodes, it.n)
		c.tree, c.restOf, c.restAt = append(c.tree, it.tree), append(c.restOf, it.restOf), append(c.restAt, it.restAt)
		c.cramped = append(c.cramped, it.cramped)
	}
	return c
}

func (c *eager) draw() {
	d := c.graphData
	c.of = make([]int32, len(d.eps))
	for i := range c.of {
		c.of[i] = -1
	}
	for i, n := range c.nodes {
		for _, id := range n.members {
			c.of[id] = int32(i)
		}
	}
	c.fineTo = make([]int32, len(d.fine.nodes))
	for i, fn := range d.fine.nodes {
		c.fineTo[i] = -1
		if n := c.of[fn.members[0]]; n >= 0 && len(c.nodes[n].members) >= len(fn.members) {
			c.fineTo[i] = n
		}
	}
	c.restFine = make([]int32, len(d.fine.nodes)) // a rest sits where its busiest part is (D145)
	for i := range c.restFine {
		c.restFine[i] = -1
	}
	for r, at := range c.restAt {
		if at >= 0 && d.coarse[at] {
			for _, m := range d.order.tree[at].members {
				if fi := d.fine.of[m]; fi >= 0 {
					c.restFine[fi] = int32(r)
				}
			}
		}
	}
	c.inside = make([][2]int64, len(c.nodes))
	c.convEdge = make([]int32, len(d.convs))
	pair := map[[2]int32]int32{}
	for i, cv := range d.convs {
		c.convEdge[i] = -1
		if d.convPacks[i] == 0 || cv.A == cv.B {
			continue
		}
		a, b := c.of[cv.A], c.of[cv.B]
		if a < 0 || b < 0 {
			continue
		}
		if a == b {
			c.inside[a][0] += d.convPacks[i]
			c.inside[a][1] += d.convBytes[i]
			continue
		}
		k := [2]int32{min(a, b), max(a, b)}
		e, ok := pair[k]
		if !ok {
			e = int32(len(c.edges))
			pair[k] = e
			c.edges = append(c.edges, graphEdge{a: k[0], b: k[1], first: int32(i)})
		}
		c.edges[e].packets += d.convPacks[i]
		c.edges[e].bytes += d.convBytes[i]
		c.edges[e].convs++
		c.convEdge[i] = e
	}
}

// A pane too small for the graph offers no menu on what it doesn't draw (#98).
func TestGraphTooSmallHasNoMenu(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g, p := &h.v.graph, graphPane{h.v}
	at := g.scr[0].Round()
	if _, ok := p.menuAt(at); !ok {
		t.Fatal("no menu on the busiest node")
	}
	h.size = image.Pt(1000, 200)
	h.frame()
	if !g.small {
		t.Fatal("the pane isn't too small")
	}
	if it, ok := p.menuAt(at); ok {
		t.Fatalf("a menu on %q, which isn't drawn", it.text)
	}
}

// What an endpoint sends itself is traffic within the node it is folded in, not with the rest of
// the capture (#98).
func TestGraphTooltipSelfTraffic(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 2
	path := filepath.Join(t.TempDir(), "self.pcap")
	lo := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{127, 0, 0, i}) }
	writeUDP(t, path, 103, func(i int) (src, dst netip.Addr, at time.Duration) {
		at = time.Duration(i) * time.Millisecond
		switch {
		case i < 90:
			return lo(1), lo(1), at
		case i < 100:
			return lo(1), lo(2), at
		}
		return lo(2), netip.MustParseAddr("192.0.2.1"), at
	})
	h := newHarness(t, DarkPalette, path, image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	g.hovering, g.hover = true, g.scr[0]
	tip := g.hovered(h.gtx(), h.v.th)
	if len(tip) != 3 || !strings.HasPrefix(tip[1], "3 packets") || !strings.HasPrefix(tip[2], "100 packets") {
		t.Fatalf("tooltip %q, want 3 packets with the rest and 100 within", tip)
	}
}

// An IPv4 address and its IPv4-mapped IPv6 form are two endpoints with one place in the folding
// (#98): their node offers no Unfold, there being nothing to open it into, and a click on their
// subnet's name takes both.
func TestGraphMappedTwin(t *testing.T) {
	g := &Graph{graphData: &graphData{eps: []engine.Endpoint{
		{ID: 0, Addr: netip.MustParseAddr("10.0.0.1")}, {ID: 1, Addr: netip.MustParseAddr("::ffff:10.0.0.1")},
		{ID: 2, Addr: netip.MustParseAddr("10.0.0.2")}}}}
	g.order = foldTree(g.eps, []int64{5, 5, 1})
	twin := int32(slices.IndexFunc(g.order.tree, func(n foldTreeNode) bool { return n.prefix.IsSingleIP() && len(n.members) == 2 }))
	if twin < 0 {
		t.Fatal("no node of the two")
	}
	n := g.order.tree[twin].foldNode
	g.cut = &graphCut{data: g.graphData, nodes: []foldNode{n}, size: []int32{2}, tree: []int32{twin}, prefix: []string{"10.0.0.0/24"}}
	if g.canUnfold(0) || g.unfold(0) {
		t.Errorf("%v offers Unfold", n.prefix)
	}
	g.s, g.snap = &shared{}, &layoutSnap{}
	g.subLabels = append(g.subLabels, subnetLabel{r: image.Rect(0, 0, 50, 10)})
	if it, _ := g.itemAt(f32.Pt(5, 5)); !slices.Equal(it.ids, []uint32{0, 1, 2}) {
		t.Errorf("the subnet's name takes endpoints %v, want all three", it.ids)
	}
}

package ui

import (
	"fmt"
	"image"
	"math"
	"slices"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// gtx is a context for calling a pane's helpers directly, drawing into scratch ops.
func (h *harness) gtx() layout.Context {
	return layout.Context{Ops: new(op.Ops), Metric: unit.Metric{PxPerDp: 1, PxPerSp: 1}}
}

// graphRect is the Graph pane's content in window coordinates.
func graphRect(t *testing.T, h *harness) image.Rectangle {
	t.Helper()
	for _, p := range h.v.dockUI.panes {
		if p.kind == PaneGraph {
			return p.r.Add(image.Pt(0, dockTop))
		}
	}
	t.Fatal("no Graph pane drawn")
	return image.Rectangle{}
}

// busiest returns the busiest node's centre in window coordinates.
func busiest(t *testing.T, h *harness) f32.Point {
	t.Helper()
	g := &h.v.graph
	if !g.visible(0) {
		t.Fatal("the busiest node isn't drawn")
	}
	return g.scr[0].Add(f32.Pt(float32(graphRect(t, h).Min.X), float32(graphRect(t, h).Min.Y)))
}

func (h *harness) scroll(at f32.Point, notches float32) {
	h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: at, Scroll: f32.Pt(0, -120*notches)})
	h.frame()
	h.frame()
}

// Dragging pans, the wheel zooms about the pointer, and "Fit to view" brings the fitted view back
// (D70).
func TestGraphPanZoomFit(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	fitCentre, fitScale := g.centre, g.scale

	r := graphRect(t, h)
	from := f32.Pt(float32(r.Min.X+r.Dx()/2), float32(r.Min.Y+r.Dy()/2))
	h.drag(from, from.Add(f32.Pt(100, 40)), true)
	if !g.manual || g.centre == fitCentre {
		t.Fatalf("drag didn't pan: centre %v", g.centre)
	}
	// The world moved with the pointer: 100 px right is 100/scale world units left of centre.
	if d := fitCentre.Sub(g.centre).Mul(g.scale); d.Sub(f32.Pt(100, 40)).X*d.Sub(f32.Pt(100, 40)).X > 1 {
		t.Fatalf("pan by %v px, want (100, 40)", d)
	}

	at := busiest(t, h)
	h.scroll(at, 2)
	if g.scale < fitScale*1.5 {
		t.Fatalf("two notches in: scale %v from %v", g.scale, fitScale)
	}
	if d := busiest(t, h).Sub(at); d.X*d.X+d.Y*d.Y > 1 {
		t.Fatalf("the endpoint under the pointer moved by %v while zooming", d)
	}

	h.run("Fit to view (Graph)")
	h.frame()
	if g.manual || g.scale != fitScale || g.centre != fitCentre {
		t.Fatalf("fit: scale %v centre %v, want %v %v", g.scale, g.centre, fitScale, fitCentre)
	}
}

// With the Graph focused the arrows pan it and Ctrl+= / Ctrl+− zoom; with the Timeline focused the
// arrows seek and leave the Graph alone (D69, D70).
func TestGraphKeys(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c, s := g.centre, g.scale
	h.press(key.NameRightArrow, 0)
	if g.centre.X <= c.X || g.centre.Y != c.Y {
		t.Fatalf("→ in the Graph: centre %v from %v", g.centre, c)
	}
	h.press("=", key.ModShortcut)
	if g.scale <= s {
		t.Fatalf("Ctrl+= didn't zoom in: %v", g.scale)
	}
	h.press("-", key.ModShortcut)
	h.press("-", key.ModShortcut)
	if g.scale >= s {
		t.Fatalf("Ctrl+− twice didn't zoom out: %v", g.scale)
	}
	h.press("0", key.ModShortcut)
	h.press(key.NameF6, 0) // to the Timeline
	c, at := g.centre, h.v.playhead
	h.press(key.NameRightArrow, 0)
	if g.centre != c || h.v.playhead == at {
		t.Fatal("→ in the Timeline should seek, not pan")
	}
}

// Hovering shows an endpoint's or a conversation's details (D70).
func TestGraphHover(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	at := busiest(t, h)
	h.pointer(pointer.Move, at.X, at.Y)
	tip := g.hovered(h.gtx(), h.v.th)
	if len(tip) != 2 || tip[0] != g.cut.name[0] || tip[0] != g.eps[g.cut.nodes[0].members[0]].Addr.String() {
		t.Fatalf("tooltip %q", tip)
	}
	// Midway along one of its edges, away from both ends.
	for _, e := range g.cut.edges {
		if e.a != 0 && e.b != 0 {
			continue
		}
		a, b := g.scr[e.a], g.scr[e.b]
		if d := b.Sub(a); d.X*d.X+d.Y*d.Y < 80*80 {
			continue
		}
		mid := a.Add(b).Mul(0.5)
		g.hover = mid
		if tip := g.hovered(h.gtx(), h.v.th); len(tip) == 2 && tip[0] == g.cut.name[e.a]+" ↔ "+g.cut.name[e.b] {
			return
		}
	}
	t.Fatal("no edge of the busiest endpoint gave a conversation tooltip")
}

// checkFolding checks the cut drawn: every endpoint with packets in the view is inside exactly
// one node, the nodes fit the room, busiest first, and each edge sums the conversations between
// its nodes while those within a node are its inside traffic (D140).
func checkFolding(t *testing.T, g *Graph) {
	t.Helper()
	c := g.cut
	if room := c.key.room; len(g.opened) == 0 && len(c.nodes) > room && room >= len(c.data.order.roots) {
		t.Fatalf("%d nodes for a room of %d", len(c.nodes), room)
	}
	if len(c.nodes) > max(drawnMost, len(c.data.order.roots)) {
		t.Fatalf("%d nodes, at most %d", len(c.nodes), drawnMost)
	}
	in := make([]int, len(g.eps))
	for i, n := range c.nodes {
		if i > 0 && n.packets > c.nodes[i-1].packets {
			t.Fatal("nodes not busiest first")
		}
		for _, id := range n.members {
			in[id]++
			if c.nodeOf(engine.EndpointID(id)) != int32(i) {
				t.Fatalf("endpoint %d is in node %d, nodeOf says %d", id, i, c.nodeOf(engine.EndpointID(id)))
			}
		}
	}
	for id := range g.eps {
		if want := min(int(g.epPackets[id]), 1); in[id] != want {
			t.Fatalf("endpoint %d (%d packets) is in %d nodes", id, g.epPackets[id], in[id])
		}
	}
	type pair = [2]int32
	sums := map[pair][3]int64{}
	inside := make([][2]int64, len(c.nodes))
	for ci, cv := range g.convs {
		if g.convPacks[ci] == 0 || cv.A == cv.B {
			continue
		}
		a, b := c.nodeOf(cv.A), c.nodeOf(cv.B)
		if a == b {
			inside[a][0] += g.convPacks[ci]
			inside[a][1] += g.convBytes[ci]
			continue
		}
		k := pair{min(a, b), max(a, b)}
		s := sums[k]
		sums[k] = [3]int64{s[0] + g.convPacks[ci], s[1] + g.convBytes[ci], s[2] + 1}
	}
	if len(sums) != len(c.edges) {
		t.Fatalf("%d edges, %d node pairs with conversations", len(c.edges), len(sums))
	}
	for _, e := range c.edges {
		if s := sums[pair{e.a, e.b}]; s != [3]int64{e.packets, e.bytes, int64(e.convs)} {
			t.Fatalf("edge %d–%d: %d packets, %d bytes, %d conversations; want %v", e.a, e.b, e.packets, e.bytes, e.convs, s)
		}
	}
	if !slices.Equal(inside, c.inside) {
		t.Fatal("inside traffic doesn't sum the conversations within nodes")
	}
}

// With room for fewer nodes than endpoints, they fold into subnets: every endpoint is inside a
// node and nothing is left out (D140).
func TestGraphFolds(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 12
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	if len(g.cut.nodes) > 12 || len(g.cut.nodes) < 2 || len(g.cut.nodes) == len(g.eps) {
		t.Fatalf("%d nodes for %d endpoints and a room of 12", len(g.cut.nodes), len(g.eps))
	}
	checkFolding(t, g)
	folded := false
	for i, n := range g.cut.nodes {
		if len(n.members) > 1 {
			folded = true
			if want := fmt.Sprintf("%s · %d", n.prefix, len(n.members)); g.cut.name[i] != want {
				t.Fatalf("folded node named %q, want %q", g.cut.name[i], want)
			}
		}
	}
	if !folded {
		t.Fatal("nothing folded")
	}
}

// The window's own path: the layout runs on its goroutine, wakes the window and settles; closing
// the view stops it.
func TestGraphWorkerPath(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	woke := make(chan struct{}, 1)
	h.v.wake = func() {
		select {
		case woke <- struct{}{}:
		default:
		}
	}
	if err := h.v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	h.v.capture.Wait()
	h.frame()
	g := &h.v.graph
	if g.worker == nil {
		t.Fatal("no layout goroutine")
	}
	deadline := time.After(10 * time.Second)
	for g.graphData == nil || g.snap == nil || !g.snap.settled || len(g.snap.nodes) < len(g.fineRep) {
		select {
		case <-woke:
		case <-deadline:
			t.Fatal("the layout never settled")
		}
		h.frame()
	}
	if !g.visible(0) {
		t.Fatal("the busiest node isn't drawn")
	}
	h.v.Close()
	if g.worker != nil {
		t.Fatal("Close left the layout goroutine running")
	}
}

func TestRenderGraphZoomHover(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 30
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			at := busiest(t, h)
			h.scroll(at, 3)
			at = busiest(t, h)
			h.pointer(pointer.Move, at.X+2, at.Y+2)
			checkRender(t, "graph_zoom_hover", p, h.screenshot())
		})
	}
}

// The room shows fewer nodes than endpoints on a small pane, folding the rest into subnets, and
// unfolds on zooming in, in place: a node that doesn't unfold stays where it was (D77, D140,
// D84.4). Shown nodes never overlap, and labels collide with no node, label or box (D78).
func TestGraphReadable(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(600, 400), 0.5)
	g := &h.v.graph
	check := func() {
		t.Helper()
		checkFolding(t, g)
		for a := range int32(len(g.cut.nodes)) {
			for b := a + 1; b < int32(len(g.cut.nodes)); b++ {
				if !g.visible(a) || !g.visible(b) {
					continue
				}
				d := g.scr[a].Sub(g.scr[b])
				if dist := float32(math.Hypot(float64(d.X), float64(d.Y))); dist < g.radius[a]+g.radius[b] {
					t.Fatalf("nodes %s and %s overlap: %.1f apart, radii %.1f and %.1f", g.cut.name[a], g.cut.name[b], dist, g.radius[a], g.radius[b])
				}
			}
		}
		for i, l := range g.labels {
			if overlaps(g.labels[i+1:], l) || i >= 1 && overlaps(g.nodeRects, l) {
				t.Fatalf("label %v collides", l)
			}
		}
	}
	before := len(g.cut.nodes)
	if before >= len(g.fineRep) || before < 5 {
		t.Fatalf("%d nodes at the fitted view of %d laid out, want fewer", before, len(g.fineRep))
	}
	if len(g.labels) < 2 {
		t.Fatalf("%d boxes and labels placed, want the legend and labels", len(g.labels))
	}
	check()
	old, oldPos := g.cut, slices.Clone(g.pos)
	h.scroll(f32.Pt(300, 150), 2)
	if len(g.cut.nodes) <= before {
		t.Fatalf("zooming in shows %d nodes, was %d", len(g.cut.nodes), before)
	}
	// A node the zoom didn't unfold is where it was; one it did starts where its parent was.
	for i, n := range g.cut.nodes {
		o := old.nodeOf(engine.EndpointID(n.members[0]))
		if len(old.nodes[o].members) == len(n.members) && g.pos[i] != oldPos[o] {
			t.Fatalf("%s moved from %v to %v as the zoom unfolded others", g.cut.name[i], oldPos[o], g.pos[i])
		}
	}
	check()
}

// Only the few edges with the most packets in the pulse window are bright, busiest first (D82).
func TestGraphBrightEdges(t *testing.T) {
	defer func(n int) { look.brightMost = n }(look.brightMost)
	look.brightMost = 3
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	if len(g.busy) <= 3 {
		t.Fatalf("%d edges carry pulses, want more than the bright few", len(g.busy))
	}
	if len(g.segActive) != 2*3 {
		t.Fatalf("%d bright edges, want 3", len(g.segActive)/2)
	}
	for _, e := range g.busy[3:] {
		if g.edgePk[e] > g.edgePk[g.busy[2]] {
			t.Fatalf("an edge with %d packets is dim while one with %d is bright", g.edgePk[e], g.edgePk[g.busy[2]])
		}
	}
}

// Render check, dark and light: the Graph zoomed far out, where the halos have shrunk and faded
// (D84). A subnet is still shaded, and the halo is smaller than D74's full size. The fitted view
// with both subnets shaded and named is graph_timeline's.
func TestRenderGraphDense(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			g := &h.v.graph
			full := g.haloR
			r := graphRect(t, h)
			h.scroll(f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2), -3)
			h.frame()
			if g.haloR >= full {
				t.Fatalf("halo radius %.1f zoomed out, %.1f fitted: want smaller", g.haloR, full)
			}
			if len(g.subOrder) == 0 {
				t.Fatal("no subnet shaded")
			}
			checkRender(t, "graph_dense", p, h.screenshot())
		})
	}
}

// "Busiest" is the most packets sent and received in the window (D85): a narrower window is
// ranked once it has been still for windowSettle, by packets counted there.
func TestGraphRanksByWindow(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g, c := &h.v.graph, h.v.capture
	span := c.Span()
	w := engine.Window{Start: span.Start, End: span.Start + (span.End-span.Start)/3}
	t0 := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	before := g.graphData
	if !g.refresh(c.View, w, t0) || g.graphData != before {
		t.Fatal("a window just moved was ranked at once, want it to settle first")
	}
	if g.refresh(c.View, w, t0.Add(windowSettle)); g.graphData == before || g.win != w {
		t.Fatal("a settled window wasn't ranked")
	}
	want := make([]int64, len(g.eps))
	for _, a := range c.ConversationActivity(w) {
		cv := g.convs[a.Conv]
		want[cv.A] += a.Packets
		if cv.B != cv.A {
			want[cv.B] += a.Packets
		}
	}
	narrower := false
	for id := range g.eps {
		if g.winPk[id] != want[id] {
			t.Fatalf("endpoint %d: %d packets in the window, want %d", id, g.winPk[id], want[id])
		}
		narrower = narrower || want[id] != g.epPackets[id]
	}
	if !narrower {
		t.Fatal("the window counts the same as the whole capture: the test doesn't test")
	}
	for i := 1; i < len(g.fine.nodes); i++ {
		if g.fine.nodes[i].packets > g.fine.nodes[i-1].packets {
			t.Fatal("nodes not busiest in the window first")
		}
	}
	for _, n := range g.fine.nodes {
		var sum int64
		for _, id := range n.members {
			sum += want[id]
		}
		if n.packets != sum {
			t.Fatalf("%v: %d packets, want the window's %d", n.prefix, n.packets, sum)
		}
	}
}

// The drawn set changes only with the window: playing and a Graph zoom keep it (D85).
func TestGraphDrawnSetStable(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.2)
	g := &h.v.graph
	before := g.graphData
	span := h.v.capture.Span()
	for i := range 5 {
		h.v.playhead = span.Start + time.Duration(float64(span.End-span.Start)*(0.2+0.15*float64(i)))
		h.frame()
	}
	r := graphRect(t, h)
	h.scroll(f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2), 3)
	h.scroll(f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2), -5)
	if g.graphData != before {
		t.Fatal("the drawn set was counted again while playing or zooming")
	}
}

// The Graph follows the filter: it draws only endpoints and conversations with matching
// packets, counted through the filtered view, and clearing the filter draws them all again
// (SPEC §6, D120).
func TestGraphFollowsFilter(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	before := slices.Clone(g.fineRep)
	all := len(g.eps)
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	h.waitFilter()
	h.frame()
	if g.view != h.v.fview {
		t.Fatal("the Graph still counts the unfiltered view")
	}
	want := map[engine.EndpointID]int64{}
	for _, a := range h.v.fview.ConversationActivity(h.v.fview.Span()) {
		cv := g.convs[a.Conv]
		want[cv.A] += a.Packets
		if cv.B != cv.A {
			want[cv.B] += a.Packets
		}
	}
	if len(want) == 0 || len(want) == all {
		t.Fatalf("udp matches %d of %d endpoints: pick another filter", len(want), all)
	}
	checkFolding(t, g) // with every endpoint with udp packets inside a node, and no other
	for id, n := range want {
		if g.epPackets[id] != n {
			t.Fatalf("endpoint %d: %d packets drawn, %d with udp", id, g.epPackets[id], n)
		}
	}
	h.v.setFilter(nil)
	h.frame()
	if g.view != h.v.capture.View || !slices.Equal(g.fineRep, before) {
		t.Fatal("clearing the filter doesn't draw every endpoint again")
	}
}

// Headless render check: a network-shaped capture (net-small: 622 endpoints) laid out, then
// filtered to udp. The filtered layout starts from the unfiltered one's positions, as in the app,
// and must settle as compact as a fresh one: readable nodes, no stretched components (S24's
// net-large under udp). The note counts only endpoints with matching packets.
func TestRenderGraphFiltered(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
			h.press("F", key.ModShortcut)
			h.typeFilter("udp")
			h.press(key.NameReturn, 0)
			h.waitFilter()
			h.press(key.NameEscape, 0)
			checkFolding(t, &h.v.graph)
			checkRender(t, "graph_filtered", p, h.screenshot())
		})
	}
}

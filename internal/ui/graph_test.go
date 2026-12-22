package ui

import (
	"bufio"
	"fmt"
	"image"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"encoding/binary"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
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

// A click whose pointer slips a few pixels, less than a drag's 6 dp, selects and leaves the view
// fitting, where it was (#90).
func TestGraphClickSlips(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	at, centre := busiest(t, h), g.centre
	h.pointer(pointer.Press, at.X, at.Y)
	h.pointer(pointer.Move, at.X+1, at.Y)
	h.pointer(pointer.Move, at.X+3, at.Y-3)
	h.pointer(pointer.Release, at.X+3, at.Y-3)
	if h.v.sel.count() == 0 {
		t.Fatal("the click selected nothing")
	}
	if g.manual || g.centre != centre {
		t.Fatalf("the click panned from %v to %v, manual %v", centre, g.centre, g.manual)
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
	on := len(c.nodes) // at the fitted view all are on screen; once zoomed only those count (D143)
	if g.manual {
		on = 0
		for i := range int32(len(c.nodes)) {
			if p := g.scr[i]; g.visible(i) && p.X >= 0 && p.Y >= 0 && p.X <= float32(g.size.X) && p.Y <= float32(g.size.Y) {
				on++
			}
		}
	}
	if room := c.key.room; len(g.opened) == 0 && on > room && room >= len(c.data.order.roots) {
		t.Fatalf("%d nodes on screen for a room of %d", on, room)
	}
	if len(c.nodes) > max(drawnMost, len(c.data.order.roots)) {
		t.Fatalf("%d nodes, at most %d", len(c.nodes), drawnMost)
	}
	in := make([]int, len(g.eps))
	for i, n := range c.nodes {
		if i > 0 && n.packets > c.nodes[i-1].packets {
			t.Fatal("nodes not busiest first")
		}
		for _, id := range c.members(int32(i)) {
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
		if g.cut.size[i] > 1 {
			folded = true
			if want := fmt.Sprintf("%s · %d", n.prefix, g.cut.size[i]); g.cut.name[i] != want {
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
			checkGraphRender(t, "graph_zoom_hover", p, h.screenshot())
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
	for i := range g.cut.nodes {
		o := old.nodeOf(engine.EndpointID(g.cut.members(int32(i))[0]))
		if old.size[o] == g.cut.size[i] && g.pos[i] != oldPos[o] {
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

// Edges fade by the ink inside the pane, not by what runs off it: zoomed in, where few edges show,
// they are nearly as strong as their tier (#91).
func TestGraphEdgesFadeByInkInPane(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	width := [3]float32{0.8, 1.1, 1.6}
	mid := toWindow(t, h, layout.FPt(g.size).Mul(0.5))
	for notches := 0; notches <= 12; notches += 4 {
		var in float64 // counted a pixel at a time along each edge
		for tier, segs := range g.segs {
			for j := 0; j+1 < len(segs); j += 2 {
				d := segs[j+1].Sub(segs[j])
				l := math.Hypot(float64(d.X), float64(d.Y))
				n := int(l) + 1
				for k := range n {
					p := segs[j].Add(d.Mul((float32(k) + 0.5) / float32(n)))
					if p.X >= 0 && p.Y >= 0 && p.X <= float32(g.size.X) && p.Y <= float32(g.size.Y) {
						in += l / float64(n) * float64(width[tier])
					}
				}
			}
		}
		fade := func(ink float64) float32 {
			return look.edgeDim * max(1/(1+look.fade*float32(ink/float64(g.size.X*g.size.Y))), look.fadeFloor)
		}
		got := g.edgeFade(width, 1)
		if want := fade(in); abs32(got-want) > 0.01 {
			t.Errorf("%d notches: edges keep %.3f of their alpha, want %.3f by the ink in the pane", notches, got, want)
		}
		h.scroll(mid, 4)
	}

	// 200 edges of 500 px in the pane, each running on for nine times that outside it.
	fixed := Graph{size: image.Pt(1000, 640)}
	for y := range 200 {
		fixed.segs[1] = append(fixed.segs[1], f32.Pt(500, float32(y)), f32.Pt(5500, float32(y)))
	}
	want := look.edgeDim * max(1/(1+look.fade*200*500*1.1/(1000*640)), look.fadeFloor)
	if got := fixed.edgeFade(width, 1); abs32(got-want) > 0.001 {
		t.Errorf("edges mostly outside the pane keep %.3f of their alpha, want %.3f", got, want)
	}
}

// The pulses drawn are at most maxPulses of those in the pane, whatever the last frame drew and
// however many run off the pane: a seek into a dense moment is sampled at once, and zoomed in,
// pulses off the pane thin none in it (D44, #91, #98).
func TestGraphPulseCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dense.pcap")
	writeUDP(t, path, 4100, func(i int) (src, dst netip.Addr, at time.Duration) {
		// A quiet second, then every conversation of 64 clients and 64 servers at one instant.
		at = 2 * time.Second
		if i < 4 {
			at = time.Duration(i) * 10 * time.Millisecond
		}
		return netip.AddrFrom4([4]byte{10, 0, 0, byte(1 + i%64)}), netip.AddrFrom4([4]byte{10, 0, 1, byte(1 + i/64%64)}), at
	})
	h := newHarness(t, DarkPalette, path, image.Pt(1000, 640), 0)
	g := &h.v.graph
	drawn := func() (n, in int) {
		for _, ps := range g.pulses {
			n += len(ps)
			for _, p := range ps {
				if p.X >= 0 && p.Y >= 0 && p.X <= float32(g.size.X) && p.Y <= float32(g.size.Y) {
					in++
				}
			}
		}
		return n, in
	}
	if n, _ := drawn(); n > 10 {
		t.Fatalf("%d pulses in the quiet second", n)
	}
	h.v.playhead = 2*time.Second + h.v.travel()/3
	h.frame()
	n, _ := drawn()
	all := len(g.flying)
	if all <= maxPulses {
		t.Fatalf("%d pulses at the dense moment, want more than %d", all, maxPulses)
	}
	if n > maxPulses || n < maxPulses/2 {
		t.Fatalf("the first frame of a dense moment draws %d of %d pulses, at most %d", n, all, maxPulses)
	}
	// Zoomed in until fewer than maxPulses are in the pane: all of those are drawn.
	at := busiest(t, h)
	for range 30 {
		if h.scroll(at, 1); len(g.flying) <= maxPulses {
			break
		}
	}
	_, in := drawn()
	want := 0
	sent := map[engine.ConversationID]bool{}
	f := float32(h.v.playhead-2*time.Second) / float32(h.v.travel())
	for _, p := range h.v.capture.Pulses(time.Second, 2, 1).Pulses {
		cv := g.convs[p.Conv]
		a, b := g.cut.nodeOf(cv.A), g.cut.nodeOf(cv.B)
		if a == b || sent[p.Conv] {
			continue
		}
		sent[p.Conv] = true
		pa, pb := g.scr[a], g.scr[b]
		k := f
		if !p.AtoB {
			k = 1 - k
		}
		if q := pa.Add(pb.Sub(pa).Mul(k)); q.X >= 0 && q.Y >= 0 && q.X <= float32(g.size.X) && q.Y <= float32(g.size.Y) {
			want++
		}
	}
	if want == 0 || want == len(sent) || in < want*9/10 { // a pulse's slice moves it by up to 1/64 of its edge
		t.Fatalf("zoomed in, %d pulses drawn in the pane, about %d of the %d in flight are there", in, want, len(sent))
	}
}

// writeUDP writes a capture of n empty UDP packets, packet i as pkt says, in the order given.
func writeUDP(t testing.TB, path string, n int, pkt func(i int) (src, dst netip.Addr, at time.Duration)) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	w := pcapgo.NewWriterNanos(bw)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14+20+8)
	frame[12] = 8
	ip := frame[14:]
	ip[0], ip[3], ip[8], ip[9] = 0x45, 28, 64, 17
	udp := ip[20:]
	udp[0], udp[1], udp[3], udp[5] = 0x13, 0x88, 53, 8
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range n {
		src, dst, at := pkt(i)
		copy(ip[12:16], src.AsSlice())
		copy(ip[16:20], dst.AsSlice())
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: t0.Add(at), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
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
			full := g.haloRadius(1)
			r := graphRect(t, h)
			h.scroll(f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2), -3)
			h.frame()
			if r := g.haloRadius(1); r >= full {
				t.Fatalf("halo radius %.1f zoomed out, %.1f fitted: want smaller", r, full)
			}
			if len(g.subOrder) == 0 {
				t.Fatal("no subnet shaded")
			}
			checkGraphRender(t, "graph_dense", p, h.screenshot())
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
			checkGraphRender(t, "graph_filtered", p, h.screenshot())
		})
	}
}

// Wheel-zooming at the quietest folded subnet opens it: the room goes to the nodes on screen, at
// most drawnMost are drawn, and nodes the zoom doesn't fold or unfold stay put (D143, D145; the
// product owner's hand check on net-large, where a quiet /24 never opened).
func TestGraphZoomUnfoldsWhereYouLook(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 50 // net-small has a tenth of net-large's endpoints
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c := g.cut
	node := int32(-1)
	for i := range c.nodes {
		if c.size[i] > 1 && c.tree[i] >= 0 && g.visible(int32(i)) {
			node = int32(i) // the quietest folded node at the fitted view
		}
	}
	if node < 0 {
		t.Fatal("nothing folded at the fitted view")
	}
	pfx, name := c.nodes[node].prefix, c.name[node]
	r := graphRect(t, h)
	for notch := 0; ; notch++ {
		n := slices.Index(g.cut.tree, g.treeAt[pfx])
		if n < 0 {
			break // open
		}
		if notch == 30 {
			t.Fatalf("30 notches at %s: still folded", name)
		}
		old, oldPos := g.cut, slices.Clone(g.pos)
		h.scroll(g.scr[n].Add(f32.Pt(float32(r.Min.X), float32(r.Min.Y))), 1)
		checkFolding(t, g)
		if len(g.cut.nodes) > drawnMost {
			t.Fatalf("%d nodes drawn, at most %d", len(g.cut.nodes), drawnMost)
		}
		for i := range g.cut.nodes {
			o := old.nodeOf(engine.EndpointID(g.cut.members(int32(i))[0]))
			if old.size[o] == g.cut.size[i] && g.cut.restOf[i] < 0 && old.restOf[o] < 0 && g.pos[i] != oldPos[o] {
				t.Fatalf("%s moved as the zoom unfolded others", g.cut.name[i])
			}
		}
	}
}

// v6Capture writes a capture of one UDP packet from each of ids, interface IDs in
// fd00:0:0:1::/64, to a server in 2001:db8::/32.
func v6Capture(t *testing.T, ids []uint64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v6.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14+40+8)
	frame[12], frame[13] = 0x86, 0xdd
	ip := frame[14:]
	ip[0], ip[5], ip[6], ip[7] = 0x60, 8, 17, 64 // version, payload length, UDP, hop limit
	copy(ip[8:], []byte{0xfd, 0, 0, 0, 0, 0, 0, 1})
	copy(ip[24:], []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	udp := ip[40:]
	udp[0], udp[1], udp[2], udp[3], udp[5] = 0x13, 0x88, 0, 53, 8
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range ids {
		binary.BigEndian.PutUint64(ip[16:24], id)
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// A /64 with more than 500 active addresses opens a byte at a time down to any one address,
// sequential interface IDs or random ones (D144, D142).
func TestGraphOpensBigV6StepByStep(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, c := range []struct {
		name string
		id   func(i int) uint64
	}{{"sequential", func(i int) uint64 { return uint64(i + 1) }}, {"random", func(int) uint64 { return rng.Uint64() }}} {
		t.Run(c.name, func(t *testing.T) {
			ids := make([]uint64, 600)
			for i := range ids {
				ids[i] = c.id(i)
			}
			h := newHarness(t, DarkPalette, v6Capture(t, ids), image.Pt(1000, 640), 0.5)
			g := &h.v.graph
			target, found := engine.EndpointID(0), false
			for _, ep := range g.eps { // the last client written
				if ep.Addr.Is6() && binary.BigEndian.Uint64(ep.Addr.AsSlice()[8:]) == ids[len(ids)-1] {
					target, found = ep.ID, true
				}
			}
			if !found {
				t.Fatal("no target endpoint")
			}
			for step := 0; ; step++ {
				n := g.cut.nodeOf(target)
				if g.cut.size[n] == 1 {
					break
				}
				if step == 20 {
					t.Fatalf("20 unfolds and %v is still in %s", g.eps[target].Addr, g.cut.name[n])
				}
				var sel []uint32
				for _, id := range g.cut.members(n) {
					sel = append(sel, uint32(id))
				}
				h.v.selectOnly(selEndpoints, sel...)
				before := g.cut.name[n]
				h.run("Unfold (Graph)")
				h.frame()
				checkFolding(t, g)
				if m := g.cut.nodeOf(target); int(g.cut.size[m]) >= len(sel) {
					t.Fatalf("Unfold didn't open %s", before)
				}
				if len(g.cut.restOf) > 0 && slices.ContainsFunc(g.cut.restOf, func(r int32) bool { return r >= 0 }) {
					t.Fatalf("opening %s left a rest node: a step made too many", before)
				}
			}
		})
	}
}

// Zooming in after a pan folds no node that stays in view, and zooming out folds subnets whole:
// folds nest (D143).
func TestGraphZoomAfterPanNests(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 200 // so the cap binds and nodes fold
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	r := graphRect(t, h)
	mid := f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2)
	onScreen := func(i int32) bool {
		p := g.scr[i]
		return g.visible(i) && p.X >= 0 && p.Y >= 0 && p.X <= float32(g.size.X) && p.Y <= float32(g.size.Y)
	}
	zoomIn := func(at f32.Point) {
		t.Helper()
		old := g.cut
		var was []bool
		for i := range int32(len(old.nodes)) {
			was = append(was, onScreen(i))
		}
		h.scroll(at, 1)
		checkFolding(t, g)
		for i := range g.cut.nodes {
			o := old.nodeOf(engine.EndpointID(g.cut.members(int32(i))[0]))
			if onScreen(int32(i)) && was[o] && g.cut.size[i] > old.size[o] {
				t.Fatalf("zooming in folded %s, in view, into %s", old.name[o], g.cut.name[i])
			}
		}
	}
	for _, pan := range []f32.Point{{}, {X: -300, Y: 120}, {X: 250, Y: -60}, {X: -120, Y: -200}, {X: 400}} {
		h.drag(mid, mid.Add(pan), true)
		for range 3 {
			zoomIn(mid.Add(f32.Pt(-pan.X/3, -pan.Y/3)))
		}
	}
	// Zooming out folds the quietest on screen to fit, each with all it held: nothing stays open
	// under a folded subnet, so zooming in again doesn't open its old parts at once.
	for range 15 {
		h.scroll(mid, -1)
		checkFolding(t, g)
		for p := range g.openSet {
			if up := g.order.tree[g.treeAt[p]].up; up >= 0 && !g.openSet[g.order.tree[up].prefix] {
				t.Fatalf("%s open under folded %s", p, g.order.tree[up].prefix)
			}
		}
	}
}

// Zooming at any subnet folded at the fitted view opens it, with and without a filter: an opened subnet keeps only its parts on screen and folds the rest into one node, so
// parts off screen don't take the room (D143, D145).
func TestGraphZoomOpensEveryFolded(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 50 // net-small has a tenth of net-large's endpoints, where 500 failed before D145
	for _, flt := range []string{"", "udp"} {
		t.Run("filter "+flt, func(t *testing.T) {
			h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(700, 420), 0.5)
			if flt != "" {
				f, err := engine.ParseFilter(flt)
				if err != nil {
					t.Fatal(err)
				}
				h.v.setFilter(f)
				h.waitFilter()
				h.frame()
			}
			g := &h.v.graph
			var targets []netip.Prefix
			for i, n := range g.cut.nodes {
				if g.cut.size[i] > 1 && g.cut.tree[i] >= 0 && g.visible(int32(i)) {
					targets = append(targets, n.prefix)
				}
			}
			if len(targets) < 5 {
				t.Fatalf("only %d folded at the fitted view", len(targets))
			}
			var shut []string
			for _, pfx := range targets {
				h.run("Fit to view (Graph)")
				for i := 0; i < 300 && (g.scale/g.fitScale > 1.001 || g.scale/g.fitScale < 0.999); i++ {
					h.frame()
				}
				for k := 0; ; k++ {
					n := slices.Index(g.cut.tree, g.treeAt[pfx])
					if n < 0 {
						break // open
					}
					if k == 25 {
						shut = append(shut, g.cut.name[n])
						break
					}
					h.scroll(toWindow(t, h, g.scr[n]), 1)
					checkFolding(t, g)
				}
			}
			if len(shut) > 0 {
				t.Fatalf("%d of %d folded subnets never opened in 25 notches: %v", len(shut), len(targets), shut)
			}
		})
	}
}

// An opened subnet's parts off screen fold into one node for its rest (D145): it holds exactly
// those parts, sits off screen where its busiest is, is named "prefix · n more", says so when
// hovered, selects its endpoints when clicked, and a pan to it brings its parts back.
func TestGraphRest(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 50
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	onScreen := func(p f32.Point) bool {
		return p.X >= 0 && p.Y >= 0 && p.X <= float32(g.size.X) && p.Y <= float32(g.size.Y)
	}
	mid := toWindow(t, h, layout.FPt(g.size).Mul(0.5))
	rest := int32(-1)
	for notch := 0; notch < 12 && rest < 0; notch++ {
		h.scroll(mid, 1)
		checkFolding(t, g)
		for i := range int32(len(g.cut.nodes)) {
			if g.cut.restOf[i] >= 0 && !g.cut.cramped[i] {
				rest = i
				break
			}
		}
	}
	if rest < 0 {
		t.Fatal("zooming in left no subnet with parts off screen")
	}
	c := g.cut
	sub, members := g.order.tree[c.restOf[rest]], c.members(rest)
	if want := fmt.Sprintf("%s · %d more", sub.prefix, len(members)); c.name[rest] != want {
		t.Fatalf("the rest is named %q, want %q", c.name[rest], want)
	}
	if onScreen(g.scr[rest]) {
		t.Fatalf("%s is drawn on screen at %v", c.name[rest], g.scr[rest])
	}
	held := 0
	for _, k := range sub.kids { // each part: drawn on its own, open, or in the rest, whole
		in := c.nodeOf(engine.EndpointID(g.order.tree[k].members[0])) == rest
		for _, m := range g.order.tree[k].members {
			if (c.nodeOf(engine.EndpointID(m)) == rest) != in {
				t.Fatalf("part %s is split between the rest and other nodes", g.order.tree[k].prefix)
			}
		}
		if in {
			held += len(g.order.tree[k].members)
		}
	}
	if held != len(members) {
		t.Fatalf("the rest holds %d endpoints, its parts %d", len(members), held)
	}

	g.hovering, g.hover = true, g.scr[rest]
	tip := g.hovered(h.gtx(), h.v.th)
	g.hovering = false
	if len(tip) < 2 || tip[0] != c.name[rest] || !strings.Contains(tip[1], "off screen") {
		t.Fatalf("the rest's tooltip %q", tip)
	}
	g.click(g.scr[rest], 0)
	if h.v.sel.kind != selEndpoints || h.v.sel.count() != len(members) {
		t.Fatalf("a click on the rest selected %d, want its %d endpoints", h.v.sel.count(), len(members))
	}

	// Pan the busiest part in the rest to the middle: it is drawn on its own.
	busiest := g.order.tree[c.restAt[rest]]
	h.drag(mid, mid.Add(mid.Sub(toWindow(t, h, g.scr[rest]))), true) // a press off the pane misses it
	if m := g.cut.nodeOf(engine.EndpointID(busiest.members[0])); g.cut.restOf[m] >= 0 {
		t.Fatalf("panned to it, %s is still in %s", busiest.prefix, g.cut.name[m])
	}
}

// boxArea is the GPU fill a path of thin rectangles along segs costs in Gio: each long side fills
// the box from it to its rectangle's far corner, about |dx|·|dy| (#23).
func boxArea(segs []f32.Point) (a float64) {
	for j := 0; j+1 < len(segs); j += 2 {
		d := segs[j+1].Sub(segs[j])
		a += 2 * math.Abs(float64(d.X)) * math.Abs(float64(d.Y))
	}
	return a
}

// The dim edges are drawn in pieces of at most edgePiece that meet end to end along each edge,
// and so cost Gio's GPU a fraction of the edges' bounding area (#23). Drawn whole, the ratio is 1.
// Only pieces too far outside the pane for a pan to bring in before they are built again are left
// out (#87).
func TestGraphEdgePieces(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	mid := toWindow(t, h, layout.FPt(g.size).Mul(0.5))
	for _, notches := range []float32{0, 3, 6} { // each scrolls that many more
		h.scroll(mid, notches)
		var whole, cut float64
		left := 0
		for tier, segs := range g.segs {
			all := f32.Pt(1e9, 1e9)
			ps := cutPieces(nil, segs, edgePiece, all.Mul(-1), all)
			built := g.pieces[tier]
			for j := 0; j < len(ps); j += 2 {
				if len(built) > 0 && built[0] == ps[j] && built[1] == ps[j+1] {
					built = built[2:]
				} else if lengthIn(ps[j].Add(f32.Pt(edgeMargin/2, edgeMargin/2)), ps[j+1].Add(f32.Pt(edgeMargin/2, edgeMargin/2)),
					layout.FPt(g.size).Add(f32.Pt(edgeMargin, edgeMargin))) > 0 {
					t.Fatalf("tier %d: the piece %v–%v, in or near the pane, is not drawn", tier, ps[j], ps[j+1])
				} else {
					left++
				}
			}
			if len(built) > 0 {
				t.Fatalf("tier %d: %d points of pieces that are no edge's", tier, len(built))
			}
			k := 0
			for j := 0; j+1 < len(segs); j += 2 {
				a, b := segs[j], segs[j+1]
				if k >= len(ps) || ps[k] != a {
					t.Fatalf("tier %d: edge %v–%v does not start a run of pieces", tier, a, b)
				}
				for ; ; k += 2 {
					if d := ps[k+1].Sub(ps[k]); float32(math.Hypot(float64(d.X), float64(d.Y))) > edgePiece+0.01 {
						t.Fatalf("tier %d: a piece %v long", tier, d)
					}
					if ps[k+1] == b {
						k += 2
						break
					}
					if ps[k+2] != ps[k+1] {
						t.Fatalf("tier %d: pieces of %v–%v do not meet", tier, a, b)
					}
				}
			}
			if k != len(ps) {
				t.Fatalf("tier %d: %d points of pieces left over", tier, len(ps)-k)
			}
			whole, cut = whole+boxArea(segs), cut+boxArea(ps)
		}
		size := float64(g.size.X * g.size.Y)
		t.Logf("%v notches: edges whole %.1f panes, in pieces %.1f", notches, whole/size, cut/size)
		if notches == 6 && left == 0 {
			t.Fatalf("%v notches: pieces far outside the pane are built", notches)
		}
		if cut > whole*2/3 { // 0.58 at the fitted view, 0.35 three notches in
			t.Fatalf("%v notches: pieces cost %.1f panes, more than two thirds of the %.1f of whole edges", notches, cut/size, whole/size)
		}
	}
}

// Drawing the dim edges in pieces draws what whole edges draw (#23).
func TestGraphEdgePiecesLookSame(t *testing.T) {
	defer func(p float32) { edgePiece = p }(edgePiece)
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		h := newHarness(t, pal, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
		g := &h.v.graph
		mid := toWindow(t, h, layout.FPt(g.size).Mul(0.5))
		for _, notches := range []float32{0, 3} { // the second scrolls 3 more
			h.scroll(mid, notches)
			g.hovering = false
			edgePiece = 0
			h.frame()
			whole := h.screenshot()
			edgePiece = 128
			h.frame()
			// The headless renderer draws the same ops differently by 3–5 of 255, and a few pixels
			// by up to 18 (at most 3 over 12 in 200 runs); a 1 px gap at each joint puts 20 or more
			// pixels over 12.
			pieces, over := h.screenshot(), 0
			for i := 0; i < len(pieces.Pix); i += 4 {
				for c := range 3 {
					if d := int(pieces.Pix[i+c]) - int(whole.Pix[i+c]); d > 12 || d < -12 {
						over++
						break
					}
				}
			}
			if over > 10 {
				t.Fatalf("%s, %v notches: %d pixels differ by more than 12", pal.Name, notches, over)
			}
		}
	}
}

// The legend never covers a drawn node, a subnet's rest or a label at any pane size, the view
// fitted and settled (#43, D214): the splitters swept as in #39.
func TestGraphLegendCoversNothing(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
	g := &h.v.graph
	var last []f32.Point
	covered, shown := 0, 0
	sweepDock(t, h, []PaneKind{PaneGraph}, 0, func(size image.Point) sweepState {
		switch {
		case g.small:
			return sweepTooSmall
		case g.graphData == nil || g.cut == nil:
			return sweepLoading
		}
		var now []f32.Point
		for i := range len(g.cut.nodes) {
			if g.visible(int32(i)) {
				now = append(now, g.scr[i])
			}
		}
		if !slices.Equal(now, last) { // still easing or laying out
			last = now
			return sweepLoading
		}
		if len(g.labels) == 0 || g.labels[0].Empty() {
			return sweepDrew
		}
		leg := g.labels[0]
		shown++
		for i := range len(g.cut.nodes) {
			if g.visible(int32(i)) && discOverlaps(g.scr[i], g.radius[i], leg) {
				covered++
				t.Errorf("%v: the legend at %v covers a node at %v (r %.1f)", size, leg, g.scr[i], g.radius[i])
				break
			}
		}
		for _, r := range g.labels[1:] {
			if r.Overlaps(leg) {
				t.Errorf("%v: the legend at %v covers a label at %v", size, leg, r)
				break
			}
		}
		return sweepDrew
	})
	if covered > 0 {
		t.Logf("%d sizes with a node under the legend", covered)
	}
	if shown < 100 {
		t.Errorf("the legend was drawn at %d sizes: the sweep hardly tests it", shown)
	}
	t.Logf("the legend drawn at %d sizes", shown)
}

// discOverlaps reports whether the disc at c of radius r touches rect.
func discOverlaps(c f32.Point, r float32, rect image.Rectangle) bool {
	x := min(max(c.X, float32(rect.Min.X)), float32(rect.Max.X))
	y := min(max(c.Y, float32(rect.Min.Y)), float32(rect.Max.Y))
	dx, dy := c.X-x, c.Y-y
	return dx*dx+dy*dy < r*r
}

// A frame drawn while the nodes stand still reuses what the last frame built (#6): it looks the
// same as one built afresh, while the pulses move and after the theme changes.
func TestGraphStillFrameSame(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.4)
	g := &h.v.graph
	span := h.v.capture.Span()
	check := func(what string) {
		t.Helper()
		for range 3 {
			h.v.playhead += (span.End - span.Start) / 500 // pulses move, nodes don't
			h.frame()
		}
		if !g.unmoved {
			t.Fatalf("%s: the nodes still move", what)
		}
		kept := h.screenshot()
		g.stillCut = nil // built afresh
		h.frame()
		if g.unmoved {
			t.Fatalf("%s: not built afresh", what)
		}
		if d, bad := compare(kept, h.screenshot()); bad > 0 {
			t.Errorf("%s: %d pixels differ (most %d)", what, bad, d)
		}
	}
	check("dark")
	h.v.th = h.v.th.with(LightPalette)
	h.frame()
	if h.v.th.Palette.Name != LightPalette.Name {
		t.Fatal("the theme didn't change")
	}
	check("light")

	// Panned by a part of a pixel and more: the kept layers drawn under the offset look as if
	// built afresh where the nodes now are.
	g.manual = true // panned once, and settled: the folding is now the user's view's
	for range 200 {
		h.frame()
	}
	for _, d := range []f32.Point{f32.Pt(37.3, -21.7), f32.Pt(-80.5, 12.25)} {
		g.centre = g.centre.Sub(d.Mul(1 / g.scale))
		h.frame()
		if !g.kept || g.unmoved || g.shift == (f32.Point{}) {
			t.Fatalf("pan %v: kept %v, unmoved %v, shift %v", d, g.kept, g.unmoved, g.shift)
		}
		kept := h.screenshot()
		g.stillCut = nil
		h.frame()
		if g.kept {
			t.Fatalf("pan %v: not built afresh", d)
		}
		if px, bad := compare(kept, h.screenshot()); bad > 0 {
			t.Errorf("pan %v: %d pixels differ (most %d)", d, bad, px)
		}
	}
}

// Zoomed in, a long pan brings in edges built only near the pane (#87): however far the kept layers
// have moved, the pieces drawn cover all of every edge that is in the pane.
func TestGraphPanBringsEdgesIn(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.4)
	g := &h.v.graph
	h.scroll(busiest(t, h), 8)
	for range 200 {
		h.frame()
	}
	kept, longest := 0, float32(0)
	for i := range 48 {
		step := [4]f32.Point{{X: 90}, {Y: 90}, {X: -90}, {Y: -90}}[i/6%4]
		g.centre = g.centre.Add(step.Mul(1 / g.scale))
		h.frame()
		if g.kept {
			kept++
		}
		var drawn, want float32
		for tier, segs := range g.segs {
			for j := 0; j < len(segs); j += 2 {
				want += lengthIn(segs[j], segs[j+1], layout.FPt(g.size))
				d := segs[j+1].Sub(segs[j])
				longest = max(longest, abs32(d.X), abs32(d.Y))
			}
			for ps := g.pieces[tier]; len(ps) > 0; ps = ps[2:] {
				drawn += lengthIn(ps[0].Add(g.shift), ps[1].Add(g.shift), layout.FPt(g.size))
			}
		}
		if abs32(drawn-want) > 1+want/1000 {
			t.Fatalf("pan %d, layers moved by %v: %.0f px of edges drawn in the pane, want %.0f", i, g.shift, drawn, want)
		}
	}
	if kept == 0 || longest < 1000 {
		t.Errorf("%d pans kept the layers, the longest edge %.0f px: the case tests little", kept, longest)
	}
}

// Marking only an edge's steps inside the grid marks the cells that marking all of them does (#87).
func TestEdgeGridMarksInside(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	for trial := range 2000 {
		var got, want edgeGrid
		got.reset(image.Pt(700, 400), 9)
		want.reset(image.Pt(700, 400), 9)
		far := float32(math.Pow(10, 2+3*r.Float64()))
		pt := func() f32.Point { return f32.Pt(350+far*(r.Float32()-0.5), 200+far*(r.Float32()-0.5)) }
		a, b := pt(), pt()
		if trial%10 == 0 {
			b.X = a.X
		}
		got.mark([]f32.Point{a, b})
		d := b.Sub(a)
		n := int(math.Hypot(float64(d.X), float64(d.Y))/4.5) + 1
		for k := range n + 1 {
			p := a.Add(d.Mul(float32(k) / float32(n)))
			if x, y := int(p.X/9), int(p.Y/9); x >= 0 && y >= 0 && x < want.cols && y < want.rows {
				want.on[y*want.cols+x] = true
			}
		}
		if !slices.Equal(got.on, want.on) {
			t.Fatalf("%v–%v marks other cells", a, b)
		}
	}
}

// Labels keep off the findings' rings and the selection's ring as off nodes (D78, #49), placed
// beside the rings rather than left out: net-small with every endpoint ringed at the strongest
// grade and its busiest endpoint selected, the Graph swept across pane sizes.
func TestGraphLabelsAvoidRings(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
	c, g := h.v.capture, &h.v.graph
	var fs []engine.Finding
	busiest := engine.EndpointID(0)
	for i := range c.Endpoints() {
		id := engine.EndpointID(i)
		var flows []engine.FlowID
		for j, f := range c.Flows() {
			if f.A == id || f.B == id {
				flows = append(flows, engine.FlowID(j))
			}
		}
		fs = append(fs, engine.Finding{Kind: kindOf(t, "scan.port"), Grade: engine.GradeHigh,
			Subject: engine.Selection{Endpoints: []engine.EndpointID{id}}, Flows: flows, Spans: []engine.Window{c.Span()}})
		if g.epPackets[id] > g.epPackets[busiest] {
			busiest = id
		}
	}
	standInWords(t)
	standIn(t, c, fs)
	h.v.selectOnly(selEndpoints, uint32(busiest))
	ringed, labelled := 0, 0
	sweepGraph(h, func(where string) {
		labelled += len(g.labels) - 1 // the legend is g.labels[0]
		grades := g.ringGrades()
		for i := range int32(len(g.cut.nodes)) {
			if !g.visible(i) {
				continue
			}
			out := g.radius[i]
			if grades[i] > 0 {
				out = g.radius[i] + 3 + float32(grades[i]) // 2.5 dp out, 0.5 + grade wide, at 1 px/dp
				ringed++
			}
			if g.nodeStr[i] == selected {
				out = max(out, g.radius[i]+1.5)
			}
			for _, l := range g.labels {
				if discOverlaps(g.scr[i], out, l) {
					t.Errorf("%s: %s, drawn %.1f out, touches the label at %v", where, g.cut.name[i], out, l)
				}
			}
		}
	})
	t.Logf("%d rings drawn, %d labels placed", ringed, labelled)
	if ringed < 1000 || labelled < 400 {
		t.Errorf("%d rings drawn, %d labels placed: the case tests little", ringed, labelled)
	}
}

// The one selected endpoint keeps its label, across edges on a plate if need be, and where it has
// none no other label sits in its places to read as its name (D240): net-small with its findings,
// the strongest finding picked as the visual pass has it (its subject labelled), every endpoint
// of the default layout selected in turn, then the strongest again and the Graph swept across
// pane sizes.
func TestGraphSelectedKeepsLabel(t *testing.T) {
	h := detectedIn(t, "../../testdata/net-small.pcapng", DarkPalette, image.Pt(1280, 800))
	p := h.v.panes[PaneFindings].(*Findings)
	if len(p.shown) == 0 {
		t.Fatal("no findings on net-small")
	}
	p.pick(0, true)
	g := &h.v.graph
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	labelled, sizes, acrossEdges := 0, 0, 0
	check := func(where string) {
		texts = texts[:0]
		h.frame()
		sizes++
		grades := g.ringGrades()
		for i := range int32(len(g.cut.nodes)) {
			if !g.visible(i) || g.nodeStr[i] != selected {
				continue
			}
			name := g.cut.name[i]
			sz, gap, c := g.labelSz[name], g.ringOut(i, grades, 1)+3, g.scr[i]
			// Its label in the Graph, not its address in Findings or Details.
			if slices.ContainsFunc(texts, func(s shownText) bool { return s.s == name && s.pane == paneAt(h, PaneGraph) }) {
				labelled++
				for _, x := range []float32{c.X + gap, c.X - gap - float32(sz.X)} {
					at := f32.Pt(x, c.Y-float32(sz.Y)/2).Round()
					if box := (image.Rectangle{Min: at, Max: at.Add(sz)}); slices.Contains(g.labels, box) && g.inked.any(box.Inset(-int(look.labelPad))) {
						acrossEdges++
					}
				}
				continue
			}
			for _, x := range []float32{c.X + gap, c.X - gap - float32(sz.X)} {
				at := f32.Pt(x, c.Y-float32(sz.Y)/2).Round()
				place := image.Rectangle{Min: at, Max: at.Add(sz)}
				for _, l := range g.labels[1:] { // the legend is g.labels[0]
					if l.Overlaps(place.Inset(-1)) {
						t.Errorf("%s: the selected %s has no label, and another is at %v, in its place", where, name, l)
					}
				}
			}
		}
	}
	// The visual pass's view: the strongest finding's subject is named, above, below or on a
	// diagonal where nodes block both its sides.
	check("the default layout, the strongest finding picked")
	if labelled != 1 {
		t.Fatalf("the default layout: the strongest finding's subject has no label")
	}
	labelled, sizes = 0, 0
	// Where nodes leave it no room: each endpoint drawn in the default layout selected in turn,
	// found by the test rather than assumed, as the layout moves with other panes' changes.
	var ids []uint32
	for i := range int32(len(g.cut.nodes)) {
		if g.visible(i) && g.cut.size[i] == 1 {
			ids = append(ids, uint32(g.cut.first[i]))
		}
	}
	for _, id := range ids {
		h.v.selectOnly(selEndpoints, id)
		h.frame()
		check(fmt.Sprintf("the default layout, endpoint %d selected", id))
	}
	if acrossEdges == 0 {
		t.Error("no selected endpoint's label crosses an edge: the plate is untested")
	}
	if blocked := sizes - labelled; blocked < 5 {
		t.Errorf("only %d of %d endpoints selected in turn had no room: the places kept clear are barely tested", blocked, sizes)
	} else {
		t.Logf("%d of %d endpoints selected in turn had no room; %d labelled across edges", blocked, sizes, acrossEdges)
	}
	p.pick(0, true)
	labelled, sizes = 0, 0
	sweepGraph(h, check)
	t.Logf("the selected endpoint labelled at %d of %d sizes", labelled, sizes)
	if labelled < 37 {
		t.Errorf("the selected endpoint labelled at %d of %d sizes, want 37 or more", labelled, sizes)
	}
}

// paneAt is the content rectangle of pane k in dock coordinates, as texts record it.
func paneAt(h *harness, k PaneKind) image.Rectangle {
	for _, r := range h.v.dockUI.panes {
		if r.kind == k {
			return r.r
		}
	}
	return image.Rectangle{}
}

// sweepGraph docks the Graph beside the Findings pane over the Timeline at a range of sizes and
// calls check with each one's name once the fit has eased in.
func sweepGraph(h *harness, check func(where string)) {
	for fx := float32(0.3); fx < 0.95; fx += 0.05 {
		for _, fy := range []float32{0.5, 0.7, 0.9} {
			h.v.dock = &Dock{Root: &dockNode{Axis: SplitRows, Frac: fy,
				A: &dockNode{Axis: SplitColumns, Frac: fx, A: &dockNode{Tabs: []PaneKind{PaneGraph}}, B: &dockNode{Tabs: []PaneKind{PaneFindings}}},
				B: &dockNode{Tabs: []PaneKind{PaneTimeline}}}}
			for range 200 {
				h.frame()
			}
			check(fmt.Sprintf("Graph at %v %% × %v %%", int(fx*100), int(fy*100)))
		}
	}
}

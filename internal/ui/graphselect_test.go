package ui

import (
	"fmt"
	"image"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// toWindow turns a point in the Graph pane into window coordinates.
func toWindow(t *testing.T, h *harness, p f32.Point) f32.Point {
	t.Helper()
	r := graphRect(t, h)
	return p.Add(f32.Pt(float32(r.Min.X), float32(r.Min.Y)))
}

// edgePoint is the middle of a drawn edge with no node under it, in pane coordinates.
func edgePoint(t *testing.T, g *Graph) (f32.Point, engine.ConversationID) {
	t.Helper()
	for i, e := range g.cut.edges {
		if !g.visible(e.a) || !g.visible(e.b) || e.convs != 1 {
			continue
		}
		mid := g.scr[e.a].Add(g.scr[e.b]).Mul(0.5)
		if g.nodeAt(mid) < 0 && g.edgeAt(mid) == i {
			for ci, ce := range g.cut.convEdge {
				if ce == int32(i) {
					return mid, engine.ConversationID(ci)
				}
			}
		}
	}
	t.Fatal("no edge to click")
	return f32.Point{}, 0
}

// A click selects an endpoint, an edge's conversation or a subnet's endpoints; Ctrl adds or
// removes; a click on empty space clears; a drag pans and selects nothing (P5, D89(1)). The
// selection's items and those carrying its packets are lit (D89(3)).
func TestGraphClickSelects(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	id := uint32(g.cut.nodes[0].members[0])
	h.click(busiest(t, h), 0)
	if h.v.sel.kind != selEndpoints || h.v.sel.count() != 1 || !h.v.sel.has(selEndpoints, id) {
		t.Fatalf("click on the busiest node: %+v", h.v.sel)
	}
	partner := false
	for _, cv := range g.convs {
		if uint32(cv.A) == id && h.v.strength(selEndpoints, uint32(cv.B)) == carriesSelected ||
			uint32(cv.B) == id && h.v.strength(selEndpoints, uint32(cv.A)) == carriesSelected {
			partner = true
		}
	}
	if !partner {
		t.Fatal("no partner of the selected endpoint is lit")
	}
	h.click(busiest(t, h), key.ModShortcut)
	if h.v.sel.count() != 0 {
		t.Fatal("Ctrl+click didn't take the endpoint out")
	}

	mid, conv := edgePoint(t, g)
	h.click(toWindow(t, h, mid), 0)
	if h.v.sel.kind != selConversations || !h.v.sel.has(selConversations, uint32(conv)) {
		t.Fatalf("click on an edge: %+v", h.v.sel)
	}
	cv := g.convs[conv]
	if h.v.strength(selEndpoints, uint32(cv.A)) != carriesSelected {
		t.Fatal("the conversation's endpoint isn't lit")
	}

	if len(g.subLabels) == 0 {
		t.Fatal("no subnet named")
	}
	l := g.subLabels[0]
	c := l.r.Min.Add(l.r.Max).Div(2)
	h.click(toWindow(t, h, f32.Pt(float32(c.X), float32(c.Y))), 0)
	pfx := netip.MustParsePrefix(g.cut.prefix[l.grp])
	want := 0
	for _, ep := range g.eps {
		if pfx.Contains(ep.Addr) {
			want++
			if !h.v.sel.has(selEndpoints, uint32(ep.ID)) {
				t.Fatalf("%v in %v not selected", ep.Addr, pfx)
			}
		}
	}
	if h.v.sel.count() != want {
		t.Fatalf("subnet %v: %d selected, %d in it", pfx, h.v.sel.count(), want)
	}

	// A drag pans and keeps the selection.
	r := graphRect(t, h)
	from := f32.Pt(float32(r.Max.X-8), float32(r.Min.Y+8))
	if g.nodeAt(from.Sub(f32.Pt(float32(r.Min.X), float32(r.Min.Y)))) >= 0 {
		t.Fatal("the corner has a node")
	}
	h.drag(from, from.Sub(f32.Pt(60, -40)), true)
	if h.v.sel.count() != want {
		t.Fatal("a drag changed the selection")
	}
	// A click on empty space clears.
	empty := toWindow(t, h, f32.Pt(float32(g.size.X-8), 8))
	if p := empty.Sub(f32.Pt(float32(r.Min.X), float32(r.Min.Y))); g.nodeAt(p) >= 0 || g.edgeAt(p) >= 0 {
		t.Fatal("the corner isn't empty")
	}
	h.click(empty, 0)
	if h.v.sel.count() != 0 {
		t.Fatal("a click on empty space kept the selection")
	}
}

// Headless render check, dark and light: one endpoint selected, its partners and edges lit.
func TestRenderGraphSelected(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.click(busiest(t, h), 0)
			h.r.Queue(pointer.Event{Kind: pointer.Leave, Source: pointer.Mouse}) // no hover in the picture
			h.frame()
			checkGraphRender(t, "graph_selected", p, h.screenshot())
		})
	}
}

// A folded node selects its endpoints and its tooltip tells its traffic with the rest and within;
// a summed edge selects its conversations (D140).
func TestGraphFoldedSelects(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c := g.cut
	node := int32(-1)
	for i, n := range c.nodes {
		if len(n.members) > 1 && g.visible(int32(i)) && g.nodeAt(g.scr[i]) == int32(i) && c.inside[i][0] > 0 {
			node = int32(i)
			break
		}
	}
	if node < 0 {
		t.Fatal("no folded node with traffic inside it to click")
	}
	n := c.nodes[node]
	h.pointer(pointer.Move, toWindow(t, h, g.scr[node]).X, toWindow(t, h, g.scr[node]).Y)
	tip := g.hovered(h.gtx(), h.v.th)
	if len(tip) != 3 || tip[0] != c.name[node]+" endpoints" || tip[2] != totals(c.inside[node][0], c.inside[node][1])+" within" {
		t.Fatalf("tooltip %q", tip)
	}
	h.click(toWindow(t, h, g.scr[node]), 0)
	if h.v.sel.kind != selEndpoints || h.v.sel.count() != len(n.members) {
		t.Fatalf("click on %s: %d selected", c.name[node], h.v.sel.count())
	}
	for _, id := range n.members {
		if !h.v.sel.has(selEndpoints, uint32(id)) {
			t.Fatalf("endpoint %d of %s not selected", id, c.name[node])
		}
	}
	if g.nodeStr[node] != selected {
		t.Fatal("the folded node isn't drawn selected")
	}
	h.click(toWindow(t, h, g.scr[node]), key.ModShortcut)
	if h.v.sel.count() != 0 {
		t.Fatal("Ctrl+click didn't take the folded node's endpoints out")
	}

	// A summed edge: two or more conversations.
	for i, e := range c.edges {
		if e.convs < 2 || !g.visible(e.a) || !g.visible(e.b) {
			continue
		}
		mid := g.scr[e.a].Add(g.scr[e.b]).Mul(0.5)
		if g.nodeAt(mid) >= 0 || g.edgeAt(mid) != i {
			continue
		}
		h.click(toWindow(t, h, mid), 0)
		if h.v.sel.kind != selConversations || h.v.sel.count() != int(e.convs) {
			t.Fatalf("click on a summed edge of %d conversations: %d selected", e.convs, h.v.sel.count())
		}
		for ci, cv := range g.convs {
			a, b := c.nodeOf(cv.A), c.nodeOf(cv.B)
			in := g.convPacks[ci] > 0 && (a == e.a && b == e.b || a == e.b && b == e.a)
			if in != h.v.sel.has(selConversations, uint32(ci)) {
				t.Fatalf("conversation %d: in the edge %v, selected %v", ci, in, !in)
			}
		}
		return
	}
	t.Fatal("no summed edge to click")
}

// Headless render check, dark and light: net-small (622 endpoints) folded at the fitted view and
// zoomed in two notches, where the busiest subnets have unfolded in place (D140).
func TestRenderGraphFolded(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
			checkFolding(t, &h.v.graph)
			checkGraphRender(t, "graph_folded", p, h.screenshot())
			r := graphRect(t, h)
			h.scroll(f32.Pt(float32(r.Min.X+r.Max.X)/2, float32(r.Min.Y+r.Max.Y)/2), 2)
			h.v.graph.hovering = false // no tooltip from the wheel's pointer in the picture
			h.frame()
			checkFolding(t, &h.v.graph)
			checkGraphRender(t, "graph_folded_zoomed", p, h.screenshot())
		})
	}
}

// doubleClick presses twice at pt, 150 ms apart.
func (h *harness) doubleClick(pt f32.Point) {
	at := 10 * time.Second
	for _, ev := range []struct {
		k pointer.Kind
		t time.Duration
	}{{pointer.Press, at}, {pointer.Release, at + 50*time.Millisecond}, {pointer.Press, at + 150*time.Millisecond}, {pointer.Release, at + 200*time.Millisecond}} {
		h.r.Queue(pointer.Event{Kind: ev.k, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: pt, Time: ev.t})
		h.frame()
	}
	h.frame()
}

// A double-click opens a folded node whatever its traffic, its busiest part where it was and the
// rest on a spiral around it, nothing else moved but the quietest nodes folded to stay within
// drawnMost; "Fold (Graph)" on its parts closes it again (D142).
func TestGraphDoubleClickUnfolds(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 60
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c := g.cut
	node := int32(-1)
	for i := range c.nodes { // the quietest folded node
		if len(c.nodes[i].members) > 1 && g.visible(int32(i)) && g.nodeAt(g.scr[i]) == int32(i) {
			node = int32(i)
		}
	}
	if node < 0 {
		t.Fatal("no folded node to open")
	}
	beforeTree, beforePos, at, name := slices.Clone(c.tree), slices.Clone(g.pos), g.pos[node], c.name[node]
	members := c.nodes[node].members
	h.doubleClick(toWindow(t, h, g.scr[node]))
	c = g.cut
	checkFolding(t, g)
	if len(c.nodes) > drawnMost {
		t.Fatalf("%d nodes, at most %d", len(c.nodes), drawnMost)
	}
	parts := map[int32]bool{}
	for _, id := range members {
		parts[c.nodeOf(engine.EndpointID(id))] = true
	}
	if len(parts) < 2 {
		t.Fatalf("double-click on %s didn't open it", name)
	}
	busiest := int32(-1)
	for p := range parts {
		if busiest < 0 || c.nodes[p].packets > c.nodes[busiest].packets ||
			c.nodes[p].packets == c.nodes[busiest].packets && comparePrefix(c.nodes[p].prefix, c.nodes[busiest].prefix) < 0 {
			busiest = p
		}
	}
	if g.pos[busiest] != at {
		t.Fatalf("%s's busiest part is at %v, the node was at %v", name, g.pos[busiest], at)
	}
	for i, tr := range c.tree { // a node the open didn't change is where it was
		if j := slices.Index(beforeTree, tr); tr >= 0 && j >= 0 && g.pos[i] != beforePos[j] {
			t.Fatalf("%s moved from %v to %v as %s opened", c.name[i], beforePos[j], g.pos[i], name)
		}
	}
	if h.v.sel.count() != len(members) {
		t.Fatalf("the double-click selected %d, want the node's %d endpoints", h.v.sel.count(), len(members))
	}
	h.run("Fold (Graph)")
	h.frame()
	if !slices.Equal(g.cut.tree, beforeTree) {
		t.Fatalf("Fold didn't close %s again", name)
	}
	if g.pos[node] != at {
		t.Fatalf("folded again, %s is at %v, was at %v", name, g.pos[node], at)
	}
}

// A subnet the user opens with more parts than the 500 leaves room for shows the busiest that fit
// and one node for the rest, and says so (D142, until the product owner decides).
func TestGraphUnfoldTooBig(t *testing.T) {
	defer func(n int) { drawnMost = n }(drawnMost)
	drawnMost = 20
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c := g.cut
	node := int32(-1)
	for i := range c.nodes {
		if t := c.tree[i]; t >= 0 && len(g.order.tree[t].kids) > drawnMost && g.nodeAt(g.scr[i]) == int32(i) {
			node = int32(i)
			break
		}
	}
	if node < 0 {
		t.Fatal("no node with more parts than drawnMost")
	}
	name := c.nodes[node].prefix
	h.click(toWindow(t, h, g.scr[node]), 0)
	h.run("Unfold (Graph)")
	h.frame()
	c = g.cut
	checkFolding(t, g)
	if len(c.nodes) > drawnMost {
		t.Fatalf("%d nodes, at most %d", len(c.nodes), drawnMost)
	}
	rest := -1
	for i := range c.nodes {
		if c.restOf[i] >= 0 {
			rest = i
		}
	}
	if rest < 0 || c.nodes[rest].prefix != name || !strings.HasSuffix(c.name[rest], fmt.Sprintf("· %d more", len(c.nodes[rest].members))) {
		t.Fatalf("no node for the rest of %v", name)
	}
	if len(c.short) != 1 {
		t.Fatalf("the note lists %q", c.short)
	}
}

// Headless render check, dark and light: net-small with the quietest folded node opened by a
// double-click and zoomed in on, its parts on a spiral where it was; then, with room for 20, a
// subnet opened only in part, its rest one node and the note saying so (D142).
func TestRenderGraphOpened(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
			g := &h.v.graph
			node := int32(-1)
			for i := range g.cut.nodes {
				if len(g.cut.nodes[i].members) > 1 && g.visible(int32(i)) && g.nodeAt(g.scr[i]) == int32(i) {
					node = int32(i)
				}
			}
			at := toWindow(t, h, g.scr[node])
			h.doubleClick(at)
			h.scroll(at, 3)
			g.hovering = false
			h.frame()
			checkGraphRender(t, "graph_opened", p, h.screenshot())

			defer func(n int) { drawnMost = n }(drawnMost)
			drawnMost = 20
			h.run("Fit to view (Graph)")
			h.v.clearSelection()
			h.frame()
			for i := range g.cut.nodes {
				if tr := g.cut.tree[i]; tr >= 0 && len(g.order.tree[tr].kids) > drawnMost && g.nodeAt(g.scr[i]) == int32(i) {
					h.click(toWindow(t, h, g.scr[i]), 0)
					break
				}
			}
			h.run("Unfold (Graph)")
			g.hovering = false
			h.frame()
			h.frame()
			checkGraphRender(t, "graph_opened_part", p, h.screenshot())
		})
	}
}

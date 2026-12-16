package ui

import (
	"image"
	"net/netip"
	"testing"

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
	for i, ci := range g.edges {
		cv := g.convs[ci]
		if !g.visible(cv.A) || !g.visible(cv.B) {
			continue
		}
		mid := g.scr[cv.A].Add(g.scr[cv.B]).Mul(0.5)
		if g.nodeAt(mid) < 0 && g.edgeAt(mid) == i {
			return mid, engine.ConversationID(ci)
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
	id := uint32(g.drawn[0])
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
	pfx := netip.MustParsePrefix(g.prefix[l.grp])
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
			checkRender(t, "graph_selected", p, h.screenshot())
		})
	}
}

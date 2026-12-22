package ui

import (
	"image"
	"slices"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/key"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// menuOn right-clicks at pt and checks the menu opened with Copy giving text, and the selection
// is exactly kind's ids.
func menuOn(t *testing.T, h *harness, pt f32.Point, kind selKind, ids []uint32) {
	t.Helper()
	h.rightClick(pt)
	if !h.v.menu.open || !slices.Contains(h.v.menu.titles(), "Copy") {
		t.Fatalf("right-click at %v: menu open %v %v", pt, h.v.menu.open, h.v.menu.titles())
	}
	if h.v.sel.kind != kind || h.v.sel.count() != len(ids) {
		t.Fatalf("right-click selected %d of kind %v, want %d of %v", h.v.sel.count(), h.v.sel.kind, len(ids), kind)
	}
	for _, id := range ids {
		if !h.v.sel.has(kind, id) {
			t.Fatalf("%d not selected", id)
		}
	}
}

// The Graph's menu (D141): a folded node's selects its endpoints and offers "Unfold (Graph)",
// which opens it (D142); a summed edge's selects its conversations; Copy gives the prefix or the
// two names.
func TestGraphMenu(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1000, 640), 0.5)
	g := &h.v.graph
	c := g.cut
	node := int32(-1)
	for i, n := range c.nodes { // the quietest folded node a click reaches
		if len(n.members) > 1 && g.visible(int32(i)) && g.nodeAt(g.scr[i]) == int32(i) {
			node = int32(i)
		}
	}
	if node < 0 {
		t.Fatal("no folded node to right-click")
	}
	n := c.nodes[node]
	var ids []uint32
	for _, id := range n.members {
		ids = append(ids, uint32(id))
	}
	if it, _ := (graphPane{h.v}).menuAt(g.scr[node].Round()); it.text != n.prefix.String() {
		t.Fatalf("Copy on %s gives %q", c.name[node], it.text)
	}
	menuOn(t, h, toWindow(t, h, g.scr[node]), selEndpoints, ids)
	if titles := h.v.menu.titles(); !slices.Contains(titles, "Unfold (Graph)") || slices.Contains(titles, "Fold (Graph)") {
		t.Fatalf("menu on folded %s: %v", c.name[node], titles)
	}
	h.chooseEntry("Unfold (Graph)")
	h.frame()
	if m := g.cut.nodeOf(engine.EndpointID(n.members[0])); int(g.cut.size[m]) >= len(n.members) {
		t.Fatalf("Unfold from the menu left %s folded", c.name[node])
	}

	c = g.cut
	for i, e := range c.edges {
		if e.convs < 2 || !g.visible(e.a) || !g.visible(e.b) {
			continue
		}
		mid := g.scr[e.a].Add(g.scr[e.b]).Mul(0.5)
		if g.nodeAt(mid) >= 0 || g.edgeAt(mid) != i {
			continue
		}
		var convs []uint32
		for ci := range g.convs {
			if ce, _ := c.edgeOf(engine.ConversationID(ci)); ce == int32(i) {
				convs = append(convs, uint32(ci))
			}
		}
		if it, _ := (graphPane{h.v}).menuAt(mid.Round()); it.text != c.name[e.a]+" ↔ "+c.name[e.b] {
			t.Fatalf("Copy on a summed edge gives %q", it.text)
		}
		h.press(key.NameEscape, 0)
		menuOn(t, h, toWindow(t, h, mid), selConversations, convs)
		return
	}
	t.Fatal("no summed edge to right-click")
}

// The Matrix's menu (D141): a cell's selects its conversation, a label's its endpoint;
// Shift+F10 opens the cell cursor's.
func TestMatrixMenu(t *testing.T) {
	h, p := openMatrix(t, DarkPalette, image.Pt(1000, 800))
	col, row := -1, -1
	for r := range p.shown {
		for c := range p.shown {
			if _, ok := p.cell(c, r); ok && col < 0 {
				col, row = c, r
			}
		}
	}
	cell, _ := p.cell(col, row)
	menuOn(t, h, cellAt(t, h, p, col, row), selConversations, []uint32{uint32(cell.conv)})
	h.press(key.NameEscape, 0)
	menuOn(t, h, cellAt(t, h, p, -1, 3), selEndpoints, []uint32{uint32(p.shown[3])})
	h.press(key.NameEscape, 0)
	h.v.clearSelection()
	h.v.focus, p.cur = PaneMatrix, image.Pt(col, row)
	h.press(key.NameF10, key.ModShift)
	if !h.v.menu.open || !h.v.sel.has(selConversations, uint32(cell.conv)) {
		t.Fatalf("Shift+F10 on the cell cursor: menu %v, selection %d", h.v.menu.open, h.v.sel.count())
	}
}

// The Lanes' menu (D141): a lane's selects its conversation; Shift+F10 opens the lane cursor's.
func TestLanesMenu(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 800))
	menuOn(t, h, lanePoint(t, h, p, 2, false), selConversations, []uint32{uint32(p.data.lanes[p.top+2].Conv)})
	h.press(key.NameEscape, 0)
	menuOn(t, h, lanePoint(t, h, p, 1, true), selConversations, []uint32{uint32(p.data.lanes[p.top+1].Conv)})
	h.press(key.NameEscape, 0)
	h.v.clearSelection()
	h.v.focus, p.cur = PaneLanes, p.top+4
	h.press(key.NameF10, key.ModShift)
	if !h.v.menu.open || !h.v.sel.has(selConversations, uint32(p.data.lanes[p.top+4].Conv)) {
		t.Fatalf("Shift+F10 on the lane cursor: menu %v, selection %d", h.v.menu.open, h.v.sel.count())
	}
}

// The Flows menu (D141): a row's selects its flow, Copy gives its protocol and ends; Shift+F10
// opens the cursor row's; the header has none.
func TestFlowsMenu(t *testing.T) {
	h, p := openFlows(t, DarkPalette, image.Pt(1000, 960))
	id := uint32(p.row(p.t.top + 2).Flow)
	if it, _ := p.menuAt(rowAt(t, h, p, 2, 0).Round().Sub(flowsRect(t, h).Min)); it.text != itemCopyText(h.v.capture, selFlows, id) || it.text == "" {
		t.Fatalf("Copy on a flow gives %q", it.text)
	}
	menuOn(t, h, rowAt(t, h, p, 2, 1), selFlows, []uint32{id})
	h.press(key.NameEscape, 0)
	if _, ok := p.menuAt(image.Pt(10, 2)); ok {
		t.Fatal("the header has a menu")
	}
	h.v.clearSelection()
	h.v.focus, p.t.cursor = PaneFlows, p.t.top+5
	h.press(key.NameF10, key.ModShift)
	if !h.v.menu.open || !h.v.sel.has(selFlows, uint32(p.row(p.t.top+5).Flow)) {
		t.Fatalf("Shift+F10 on the cursor row: menu %v, selection %d", h.v.menu.open, h.v.sel.count())
	}
}

package ui

import (
	"context"
	"image"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// paneArea is pane kind's content in window coordinates.
func paneArea(t *testing.T, h *harness, kind PaneKind) image.Rectangle {
	t.Helper()
	for _, p := range h.v.dockUI.panes {
		if p.kind == kind {
			return p.r.Add(image.Pt(0, dockTop))
		}
	}
	t.Fatalf("no %s pane drawn", kind)
	return image.Rectangle{}
}

// openMatrix opens small.pcap with the Matrix in front, in the main stack.
func openMatrix(t *testing.T, pal Palette, size image.Point) (*harness, *Matrix) {
	t.Helper()
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock.Show(PaneMatrix)
	h.frame()
	h.frame()
	p := h.v.panes[PaneMatrix].(*Matrix)
	if len(p.shown) < 10 {
		t.Fatalf("only %d endpoints fit", len(p.shown))
	}
	return h, p
}

// cellAt is the middle of the cell in column col and row row, in window coordinates; −1 for a
// row's or a column's label.
func cellAt(t *testing.T, h *harness, p *Matrix, col, row int) f32.Point {
	t.Helper()
	r := paneArea(t, h, PaneMatrix)
	x, y := p.grid.Min.X+col*p.cs+p.cs/2, p.grid.Min.Y+row*p.cs+p.cs/2
	if col < 0 {
		x = p.grid.Min.X - p.gap - 8
	}
	if row < 0 {
		y = p.grid.Min.Y - p.gap - 8
	}
	return f32.Pt(float32(r.Min.X+x), float32(r.Min.Y+y))
}

// sentBy is the packets each endpoint sent each other in w, from the engine's lanes: a lane's
// FromA is sent by its conversation's A.
func sentBy(v *engine.View, w engine.Window) map[[2]engine.EndpointID]int64 {
	convs := v.Conversations()
	ids := make([]engine.ConversationID, len(convs))
	for i := range ids {
		ids[i] = engine.ConversationID(i)
	}
	out := map[[2]engine.EndpointID]int64{}
	for _, l := range v.Lanes(context.Background(), w, 1, ids) {
		cv := convs[l.Conv]
		out[[2]engine.EndpointID{cv.A, cv.B}] += l.FromA[0].Packets
		out[[2]engine.EndpointID{cv.B, cv.A}] += l.FromB[0].Packets
	}
	return out
}

// checkMatrix compares every drawn cell with the engine's counts each way, checks the shown
// endpoints are the busiest in address order, and that at least one pair is lopsided, so a
// transposed matrix fails.
func checkMatrix(t *testing.T, h *harness, p *Matrix) {
	t.Helper()
	want := sentBy(h.v.view(), h.v.window())
	lopsided := false
	for r, a := range p.shown {
		for c, b := range p.shown {
			got, _ := p.cell(c, r)
			if w := want[[2]engine.EndpointID{a, b}]; got.packets != w {
				t.Fatalf("%v → %v: cell %d packets, engine %d", p.eps[a].Addr, p.eps[b].Addr, got.packets, w)
			}
			if got.packets != want[[2]engine.EndpointID{b, a}] {
				lopsided = true
			}
		}
		if r > 0 && p.eps[p.shown[r-1]].Addr.Compare(p.eps[a].Addr) >= 0 {
			t.Fatal("rows not in address order")
		}
	}
	if !lopsided {
		t.Fatal("no lopsided pair drawn: a transposed matrix would pass")
	}
	tot := h.v.totals()
	least := int64(1 << 62)
	in := map[engine.EndpointID]bool{}
	for _, id := range p.shown {
		a, _ := tot.endpoint(id)
		least, in[id] = min(least, a.Packets), true
	}
	for _, a := range tot.endpoints {
		if !in[a.Endpoint] && a.Packets > least {
			t.Fatalf("%v (%d packets) not shown but busier than a shown one (%d)", p.eps[a.Endpoint].Addr, a.Packets, least)
		}
	}
	if p.data.all-len(p.shown) != len(tot.endpoints)-len(p.shown) {
		t.Fatal("the count of endpoints not shown is wrong")
	}
}

// The Matrix shows the busiest endpoints that fit, by address; a cell is what its row sent its
// column (D126).
func TestMatrixCells(t *testing.T) {
	h, p := openMatrix(t, DarkPalette, image.Pt(1000, 900))
	checkMatrix(t, h, p)
}

// The Matrix follows the filter: cells count only matching packets (D120).
func TestMatrixFollowsFilter(t *testing.T) {
	h, p := openMatrix(t, DarkPalette, image.Pt(1000, 900))
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	h.waitFilter()
	h.frame()
	if p.data.totals.filter != f {
		t.Fatal("the Matrix still shows the unfiltered count")
	}
	checkMatrix(t, h, p)
}

// A click on a cell selects its conversation, on a label its endpoint; Ctrl adds or removes;
// a click elsewhere clears (D89(1)).
func TestMatrixClickSelects(t *testing.T) {
	h, p := openMatrix(t, DarkPalette, image.Pt(1000, 900))
	col, row := -1, -1
	for r := range p.shown {
		for c := range p.shown {
			if _, ok := p.cell(c, r); ok && col < 0 {
				col, row = c, r
			}
		}
	}
	cl, _ := p.cell(col, row)
	h.click(cellAt(t, h, p, col, row), 0)
	if h.v.sel.kind != selConversations || h.v.sel.count() != 1 || !h.v.sel.has(selConversations, uint32(cl.conv)) {
		t.Fatalf("click on a cell: %+v", h.v.sel)
	}
	h.click(cellAt(t, h, p, col, row), key.ModShortcut)
	if h.v.sel.count() != 0 {
		t.Fatal("Ctrl+click didn't take the conversation out")
	}
	h.click(cellAt(t, h, p, -1, 2), 0)
	if !h.v.sel.has(selEndpoints, uint32(p.shown[2])) || h.v.sel.count() != 1 {
		t.Fatalf("click on a row's label: %+v", h.v.sel)
	}
	h.click(cellAt(t, h, p, 4, -1), key.ModShortcut)
	if !h.v.sel.has(selEndpoints, uint32(p.shown[4])) || h.v.sel.count() != 2 {
		t.Fatalf("Ctrl+click on a column's label: %+v", h.v.sel)
	}
	r := paneArea(t, h, PaneMatrix)
	h.click(f32.Pt(float32(r.Max.X-20), float32(r.Max.Y-20)), 0)
	if h.v.sel.count() != 0 {
		t.Fatal("a click on empty space didn't clear")
	}
}

// With focus the arrows move a cell cursor and Enter selects the cell's conversation.
func TestMatrixKeyboard(t *testing.T) {
	h, p := openMatrix(t, DarkPalette, image.Pt(1000, 900))
	h.v.focus = PaneMatrix
	for p.cur.X < len(p.shown)-1 {
		if _, ok := p.cell(p.cur.X, p.cur.Y); ok {
			break
		}
		h.press(key.NameRightArrow, 0)
	}
	h.press(key.NameDownArrow, 0)
	h.press(key.NameUpArrow, 0)
	cl, ok := p.cell(p.cur.X, p.cur.Y)
	if !ok {
		t.Fatal("no cell with packets in the first row")
	}
	h.press(key.NameReturn, 0)
	if !h.v.sel.has(selConversations, uint32(cl.conv)) {
		t.Fatalf("Enter: %+v", h.v.sel)
	}
	h.press(key.NameReturn, key.ModShortcut)
	if h.v.sel.count() != 0 {
		t.Fatal("Ctrl+Enter didn't take it out")
	}
}

// Headless render check, dark and light: the Matrix, then with its busiest endpoint selected and
// a cell hovered (D126, D89(3)).
func TestRenderMatrix(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, p := openMatrix(t, pal, image.Pt(1000, 900))
			checkRender(t, "matrix", pal, h.screenshot())
			busiest := p.data.ranked[0]
			for i, id := range p.shown {
				if id == busiest {
					h.click(cellAt(t, h, p, -1, i), 0)
				}
			}
			h.r.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: cellAt(t, h, p, 3, 1)})
			h.frame()
			checkRender(t, "matrix_selected", pal, h.screenshot())
		})
	}
}

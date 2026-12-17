package ui

import (
	"image"
	"strings"
	"testing"
)

// paneSweep lays kind out beside the Graph and above the Timeline, as the splitters drag it from
// nearly nothing to nearly everything, on a capture with many endpoints, and calls check at each
// size with the pane's content size (#36).
func paneSweep(t *testing.T, kind PaneKind, check func(h *harness, size image.Point)) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
	sweepDock(t, h, kind, func(size image.Point) { check(h, size) })
}

// sweepDock is paneSweep's layouts on h.
func sweepDock(t *testing.T, h *harness, kind PaneKind, check func(size image.Point)) {
	for fy := float32(0.06); fy < 0.97; fy += 0.07 {
		for fx := float32(0.03); fx < 0.98; fx += 0.03 {
			h.v.dock = &Dock{Root: &dockNode{Axis: SplitRows, Frac: fy,
				A: &dockNode{Axis: SplitColumns, Frac: fx,
					A: &dockNode{Tabs: []PaneKind{kind}},
					B: &dockNode{Tabs: []PaneKind{PaneGraph}}},
				B: &dockNode{Tabs: []PaneKind{PaneTimeline}},
			}}
			h.frame()
			h.frame()
			for _, r := range h.v.dockUI.panes {
				if r.kind == kind {
					check(r.r.Size())
				}
			}
		}
	}
}

// The Matrix at every pane size (#36): its texts stay inside the pane, none overlaps another,
// none is cut but with "…", and below the room for a few endpoints it says so instead of
// drawing a grid.
func TestMatrixSmallSizes(t *testing.T) {
	var grids, tooSmall int
	paneSweep(t, PaneMatrix, func(h *harness, size image.Point) {
		p := h.v.panes[PaneMatrix].(*Matrix)
		if len(p.shown) == 0 {
			tooSmall++
			return
		}
		grids++
		if len(p.shown) < matrixFewest {
			t.Fatalf("%v: a grid of %d endpoints", size, len(p.shown))
		}
		bounds := image.Rectangle{Max: size}
		for i, a := range p.texts {
			if !a.r.In(bounds) {
				t.Fatalf("%v: %q at %v leaves the pane", size, a.s, a.r)
			}
			if a.s != a.whole && !strings.HasSuffix(a.s, "…") {
				t.Fatalf("%v: %q cut from %q without …", size, a.s, a.whole)
			}
			for _, b := range p.texts[i+1:] {
				if a.r.Overlaps(b.r) {
					t.Fatalf("%v: %q at %v overlaps %q at %v", size, a.s, a.r, b.s, b.r)
				}
			}
		}
	})
	if grids == 0 || tooSmall == 0 {
		t.Fatalf("%d sizes drew a grid, %d said too small: the sweep misses a case", grids, tooSmall)
	}
}

// The Findings pane at every pane size (#36): it draws its toolbar, two rows and its footer, every
// control inside the pane, or says it is too small.
func TestFindingsSmallSizes(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	var drawn, small int
	sweepDock(t, h, PaneFindings, func(size image.Point) {
		if p.tooSmall(h.gtx(), h.v.th, size) {
			small++
			return
		}
		drawn++
		if p.toolH+int(findingFootH)+2*int(findingRowH) > size.Y {
			t.Fatalf("%v: toolbar %d px, no room for the footer and two rows", size, p.toolH)
		}
		ws := []int{
			toolButtonWidth(h.gtx(), h.v.th, "Strength: "+findingStrengths[p.s.choice.minGrade]),
			toolButtonWidth(h.gtx(), h.v.th, p.kindsLabel()),
			toggleWidth(h.gtx(), h.v.th, "In window"),
			toggleWidth(h.gtx(), h.v.th, "Matching filter"),
		}
		for i, w := range ws {
			if p.controlAt[i].X+w > size.X {
				t.Fatalf("%v: control %d runs to %d", size, i, p.controlAt[i].X+w)
			}
		}
	})
	if drawn == 0 || small == 0 {
		t.Fatalf("%d sizes drawn, %d too small: the sweep misses a case", drawn, small)
	}
}

package ui

import (
	"fmt"
	"image"
	"slices"
	"strings"
	"testing"
	"time"
)

// sweepState is what a pane showed at one size of a sweep.
type sweepState int

const (
	sweepLoading  sweepState = iota // still counting: frame again
	sweepDrew                       // its drawing
	sweepTooSmall                   // its too-small note
)

// paneSweep lays kind out beside the Graph and above the Timeline, as the splitters drag it from
// nearly nothing to nearly everything, on a capture with many endpoints (#36, #39).
func paneSweep(t *testing.T, kind PaneKind, state func(h *harness, size image.Point) sweepState) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
	sweepDock(t, h, []PaneKind{kind}, 0, func(size image.Point) sweepState { return state(h, size) })
}

// sweepDock is paneSweep's layouts on h, with tabs in the swept stack, tabs[active] shown.
// At each size it frames until state says the pane has settled, then checks every text drawn
// that frame, the tab strip's and the other panes' included (checkTexts). Both a drawing and the
// too-small note must turn up.
func sweepDock(t *testing.T, h *harness, tabs []PaneKind, active int, state func(size image.Point) sweepState) {
	t.Helper()
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	var counts [3]int
	beside := PaneGraph
	if slices.Contains(tabs, PaneGraph) {
		beside = PaneMatrix
	}
	for fy := float32(0.06); fy < 0.97; fy += 0.07 {
		for fx := float32(0.03); fx < 0.98; fx += 0.03 {
			h.v.dock = &Dock{Root: &dockNode{Axis: SplitRows, Frac: fy,
				A: &dockNode{Axis: SplitColumns, Frac: fx,
					A: &dockNode{Tabs: tabs, Active: active},
					B: &dockNode{Tabs: []PaneKind{beside}}},
				B: &dockNode{Tabs: []PaneKind{PaneTimeline}},
			}}
			st := sweepLoading
			for i := 0; st == sweepLoading; i++ {
				if i == 400 {
					t.Fatalf("%v of the dock: %s still counting", image.Pt(int(fx*100), int(fy*100)), tabs[active].Title())
				}
				if i > 1 {
					time.Sleep(5 * time.Millisecond)
				}
				texts = texts[:0]
				h.frame()
				for _, r := range h.v.dockUI.panes {
					if r.kind == tabs[active] {
						st = state(r.r.Size())
					}
				}
				if i == 0 {
					st = sweepLoading // the first frame lays the dock out
				}
			}
			counts[st]++
			checkTexts(t, fmt.Sprintf("%s at %d %% × %d %%", tabs[active].Title(), int(fx*100), int(fy*100)), texts)
		}
	}
	if counts[sweepDrew] == 0 || counts[sweepTooSmall] == 0 {
		t.Fatalf("%s: %d sizes drawn, %d too small: the sweep misses a case", tabs[active].Title(), counts[sweepDrew], counts[sweepTooSmall])
	}
}

// checkTexts fails unless every text lies in its room and its room in its pane, none overlaps
// another, and each is whole or shortened with "…" (#36, #39).
func checkTexts(t *testing.T, where string, texts []shownText) {
	t.Helper()
	for i, a := range texts {
		if !a.r.In(a.room) || !a.room.In(a.pane) {
			t.Fatalf("%s: %q at %v, room %v, pane %v", where, a.s, a.r, a.room, a.pane)
		}
		if a.s != a.whole && !strings.HasSuffix(a.s, "…") {
			t.Fatalf("%s: %q cut from %q without …", where, a.s, a.whole)
		}
		for _, b := range texts[i+1:] {
			if a.r.Overlaps(b.r) {
				t.Fatalf("%s: %q at %v overlaps %q at %v", where, a.s, a.r, b.s, b.r)
			}
		}
	}
}

// The Matrix at every pane size (#36): every text checked, and below the room for a few
// endpoints it says so instead of drawing a grid.
func TestMatrixSmallSizes(t *testing.T) {
	paneSweep(t, PaneMatrix, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneMatrix].(*Matrix)
		switch {
		case len(p.shown) >= matrixFewest:
			return sweepDrew
		case len(p.shown) > 0:
			t.Fatalf("%v: a grid of %d endpoints", size, len(p.shown))
		case p.tooSmall:
			return sweepTooSmall
		}
		return sweepLoading
	})
}

// The Findings pane at every pane size (#36): it draws its toolbar, two rows and its footer, every
// control inside the pane, or says it is too small.
func TestFindingsSmallSizes(t *testing.T) {
	h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 800))
	sweepDock(t, h, []PaneKind{PaneFindings}, 0, func(size image.Point) sweepState {
		if p.rows == nil {
			return sweepLoading
		}
		if p.tooSmall(h.gtx(), h.v.th, size, 0) {
			return sweepTooSmall
		}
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
		return sweepDrew
	})
}

// Lanes at every pane size (#39): every text checked, and too small for the chips, a lane, or a
// short name beside a few bars, it says so.
func TestLanesSmallSizes(t *testing.T) {
	paneSweep(t, PaneLanes, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneLanes].(*Lanes)
		switch {
		case p.small:
			return sweepTooSmall
		case p.data == nil || p.job != nil || p.data.n != p.wantN:
			return sweepLoading
		}
		return sweepDrew
	})
}

// Flows at every pane size (#39): every header, cell and the footer checked, and too small for
// the header, two rows and the footer, or the protocol and some of A, it says so.
func TestFlowsSmallSizes(t *testing.T) {
	paneSweep(t, PaneFlows, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneFlows].(*Flows)
		switch {
		case p.small:
			return sweepTooSmall
		case p.shown.totals == nil || p.sorting:
			return sweepLoading
		}
		return sweepDrew
	})
}

// The Graph at every pane size (#39): its names, subnet names and legend checked; the legend
// left out where it would take more than half the pane; and below room for a few nodes it says so.
func TestGraphSmallSizes(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
	sweepDock(t, h, []PaneKind{PaneGraph}, 0, func(size image.Point) sweepState {
		if h.v.graph.small {
			return sweepTooSmall
		}
		if h.v.graph.graphData == nil {
			return sweepLoading
		}
		return sweepDrew
	})
}

// The tab strip at every stack width (#39): three tabs in the swept stack, the first and then the
// last shown, every title and × checked; titles shorten with "…" before their ×, a tab with no
// room is left out, and the shown pane's tab is always among those drawn (else it couldn't be
// closed or switched by mouse).
func TestTabStripSmallSizes(t *testing.T) {
	tabs := []PaneKind{PaneDetails, PaneFlows, PaneLanes}
	for _, active := range []int{0, 2} {
		h := newHarness(t, DarkPalette, "../../testdata/net-small.pcapng", image.Pt(1280, 800), 0.5)
		sweepDock(t, h, tabs, active, func(size image.Point) sweepState {
			drawn := map[PaneKind]bool{}
			for _, tr := range h.v.dockUI.tabs {
				if slices.Contains(tabs, tr.kind) && tr.r.Dx() > 0 {
					drawn[tr.kind] = true
				}
			}
			if !drawn[tabs[active]] && size.X > 60 {
				t.Fatalf("%v: the shown pane's tab %s isn't drawn", size, tabs[active].Title())
			}
			if len(drawn) == len(tabs) {
				return sweepDrew
			}
			return sweepTooSmall
		})
	}
}

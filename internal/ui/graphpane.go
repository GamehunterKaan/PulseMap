package ui

import (
	"image"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
)

// The Graph on the pane seam (D88): what the window needs to draw it and the commands it offers.
// The Graph itself stays in View.graph, reset in place, so its commands keep pointing at it.

func init() {
	registerPane(PaneGraph, func(v *View) pane {
		v.graph.wake, v.graph.s = v.redraw, &v.shared
		return graphPane{v}
	})
}

type graphPane struct{ v *View }

// graphFewestDp is the smallest pane the Graph draws in.
var graphFewestDp = struct{ X, Y unit.Dp }{140, 100}

func (p graphPane) layout(gtx layout.Context, th *Theme) {
	v := p.v
	if v.capture == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	sz := gtx.Constraints.Max // below room for a few nodes and their names, say so (#39)
	if v.graph.small = sz.X < gtx.Dp(graphFewestDp.X) || sz.Y < gtx.Dp(graphFewestDp.Y); v.graph.small {
		hint(gtx, th, "Too small for the graph: make the pane larger.")
		return
	}
	v.graph.Layout(gtx, th, v.view(), v.window(), p.pulseClock(gtx), v.travel())
}

// pulseClock is the time the pulses are drawn at: the playhead, but once the playhead is at the
// end of a capture indexed to its end, it runs on at the playing speed for one crossing, so the
// pulses in flight finish their trip and then none is left (D146). A pause elsewhere freezes it.
func (p graphPane) pulseClock(gtx layout.Context) time.Duration {
	v, g := p.v, &p.v.graph
	if v.playhead < v.capture.Span().End || !v.capture.Progress().Done {
		g.endAt = time.Time{}
		return v.playhead
	}
	if g.endAt.IsZero() {
		g.endAt = gtx.Now
	}
	over := time.Duration(float64(gtx.Now.Sub(g.endAt)) * v.speed())
	travel := v.travel()
	last := travel + travel/pulseSlicesPerTravel // a pulse leaves mid-slice, up to half a slice past the end
	if over < last {
		gtx.Execute(op.InvalidateCmd{})
		return v.playhead + over
	}
	return v.playhead + last
}

func (p graphPane) reset() {
	p.v.graph.stop()
	p.v.graph = Graph{wake: p.v.redraw, s: &p.v.shared}
}

func (p graphPane) stop() { p.v.graph.stop() }

// menuAt is the item at pt for a right-click menu (D141): see Graph.itemAt. A pane too small for
// the graph draws none.
func (p graphPane) menuAt(pt image.Point) (menuItem, bool) {
	if p.v.graph.small {
		return menuItem{}, false
	}
	return p.v.graph.itemAt(layout.FPt(pt))
}

// menuFocused: the Graph has no keyboard cursor, so Shift+F10 opens no menu on it.
func (p graphPane) menuFocused() (menuItem, image.Point, bool) {
	return menuItem{}, image.Point{}, false
}

func (p graphPane) commands() []command {
	g := &p.v.graph
	ctrl := key.ModShortcut
	return []command{
		// The arrows pan (D70) while the Graph has focus.
		{title: "Pan left (Graph)", keys: []key.Filter{{Name: key.NameLeftArrow}}, run: func() { g.pan(-0.1, 0) }, focused: true},
		{title: "Pan right (Graph)", keys: []key.Filter{{Name: key.NameRightArrow}}, run: func() { g.pan(0.1, 0) }, focused: true},
		{title: "Pan up (Graph)", keys: []key.Filter{{Name: key.NameUpArrow}}, run: func() { g.pan(0, -0.1) }, focused: true},
		{title: "Pan down (Graph)", keys: []key.Filter{{Name: key.NameDownArrow}}, run: func() { g.pan(0, 0.1) }, focused: true},
		// Ctrl+=, Ctrl+− and Ctrl+0 act on the focused pane, Graph or Timeline (D125).
		{title: "Zoom in (Graph)", keys: []key.Filter{{Name: "+", Required: ctrl, Optional: key.ModShift}, {Name: "=", Required: ctrl, Optional: key.ModShift}}, run: func() { g.zoom(+1) }, focused: true},
		{title: "Zoom out (Graph)", keys: []key.Filter{{Name: "-", Required: ctrl}}, run: func() { g.zoom(-1) }, focused: true},
		{title: "Fit to view (Graph)", keys: []key.Filter{{Name: "0", Required: ctrl}}, run: g.fit, focused: true},
		// A selected folded subnet opens and closes by hand (D142).
		{title: "Unfold (Graph)", run: func() { g.eachSelected(g.unfold) }, ok: func() bool { return g.eachSelected(g.canUnfold) }, onSelection: true},
		{title: "Fold (Graph)", run: func() { g.eachSelected(g.fold) }, ok: func() bool { return g.eachSelected(g.canFold) }, onSelection: true},
	}
}

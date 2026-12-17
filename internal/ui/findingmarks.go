package ui

import (
	"image"
	"time"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Findings outside their pane (D148(5), D192(2), D198(4)): the Graph rings each finding's subject
// in the findings' colour, thicker the stronger it is; the Timeline marks every finding on the
// overview strip and at its start over the activity, and tints the selected finding's span.
// Context findings, which qualify the capture as a whole, are marked nowhere.

// findingRings is each node's strongest finding, for one list and one cut of the Graph.
type findingRings struct {
	list  []engine.Finding
	cut   *graphCut
	grade []engine.Grade // by node; 0: none
}

// ringGrades is the grade each node of the current cut is ringed with, worked out again only
// when the list or the cut changes. A finding rings its subject's endpoints: a conversation's
// or flow's two ends; a folded node takes its strongest member's.
func (g *Graph) ringGrades() []engine.Grade {
	if g.s == nil || g.s.capture == nil || g.cut == nil {
		return nil
	}
	list, _, _ := g.s.view().Findings()
	r := &g.rings
	if r.cut == g.cut && sameList(r.list, list) {
		return r.grade
	}
	c := g.cut
	r.list, r.cut = list, c
	r.grade = grow(r.grade[:0], len(c.nodes))[:len(c.nodes)]
	clear(r.grade)
	convs, flows := g.s.capture.Conversations(), g.s.capture.Flows()
	ring := func(id engine.EndpointID, gr engine.Grade) {
		if n := c.nodeOf(id); n >= 0 {
			r.grade[n] = max(r.grade[n], gr)
		}
	}
	for i := range list {
		f := &list[i]
		if f.Kind.Context() {
			continue
		}
		for _, id := range f.Subject.Endpoints {
			ring(id, f.Grade)
		}
		for _, id := range f.Subject.Conversations {
			if int(id) < len(convs) {
				ring(convs[id].A, f.Grade)
				ring(convs[id].B, f.Grade)
			}
		}
		for _, id := range f.Subject.Flows {
			if int(id) < len(flows) {
				ring(flows[id].A, f.Grade)
				ring(flows[id].B, f.Grade)
			}
		}
	}
	return r.grade
}

// drawRings rings the visible nodes with findings: an annulus 2.5 dp out from the node, 1.5,
// 2.5 or 3.5 dp wide by grade, one path a grade.
func (g *Graph) drawRings(gtx layout.Context, th *Theme) {
	grades := g.ringGrades()
	if len(grades) == 0 {
		return
	}
	dp := gtx.Metric.PxPerDp
	for gr := engine.GradeLow; gr <= engine.GradeHigh; gr++ {
		var p clip.Path
		p.Begin(gtx.Ops)
		any := false
		for i, ng := range grades {
			if ng != gr || !g.visible(int32(i)) {
				continue
			}
			in := g.radius[i] + 2.5*dp
			out := in + (0.5+float32(gr))*dp
			circle(&p, g.scr[i], out)
			circleBack(&p, g.scr[i], in)
			any = true
		}
		spec := clip.Outline{Path: p.End()}.Op()
		if any {
			paint.FillShape(gtx.Ops, th.Finding, spec)
		}
	}
}

// circleBack adds a circle wound the other way from circle's: inside one of circle's, a hole.
func circleBack(p *clip.Path, c f32.Point, r float32) {
	const k = 0.5523
	p.MoveTo(f32.Pt(c.X+r, c.Y))
	p.CubeTo(f32.Pt(c.X+r, c.Y-k*r), f32.Pt(c.X+k*r, c.Y-r), f32.Pt(c.X, c.Y-r))
	p.CubeTo(f32.Pt(c.X-k*r, c.Y-r), f32.Pt(c.X-r, c.Y-k*r), f32.Pt(c.X-r, c.Y))
	p.CubeTo(f32.Pt(c.X-r, c.Y+k*r), f32.Pt(c.X-k*r, c.Y+r), f32.Pt(c.X, c.Y+r))
	p.CubeTo(f32.Pt(c.X+k*r, c.Y+r), f32.Pt(c.X+r, c.Y+k*r), f32.Pt(c.X+r, c.Y))
	p.Close()
}

// stripMarks marks every finding on the overview strip, size wide and high, mapping time with
// toX: a line along the bottom over each span and a tick at its start, taller the stronger.
func (t *Timeline) stripMarks(gtx layout.Context, th *Theme, size image.Point, toX func(time.Duration) float32) {
	list, _, _ := t.s.view().Findings()
	dp := func(v float32) int { return gtx.Dp(unit.Dp(v)) }
	var spans, ticks []image.Rectangle
	for i := range list {
		f := &list[i]
		if f.Kind.Context() {
			continue
		}
		for j, s := range f.Spans {
			x0, x1 := int(toX(s.Start)), int(toX(s.End))
			spans = append(spans, image.Rect(x0, size.Y-dp(2), max(x1, x0+1), size.Y))
			if j == 0 {
				ticks = append(ticks, image.Rect(x0, size.Y-dp(3+3*float32(f.Grade)), x0+dp(2), size.Y))
			}
		}
	}
	rects(gtx.Ops, spans, withAlpha(th.Finding, 0xa0))
	rects(gtx.Ops, ticks, th.Finding)
}

// activityMarks tints the selected finding's spans over the activity and puts a small triangle
// at each finding's start in the window, size wide and high.
func (t *Timeline) activityMarks(gtx layout.Context, th *Theme, size image.Point, win engine.Window) {
	width := win.End - win.Start
	if width <= 0 {
		return
	}
	toX := func(d time.Duration) float32 { return float32(d-win.Start) / float32(width) * float32(size.X) }
	if f := t.s.selectedFinding(); f != nil {
		var tint []image.Rectangle
		for _, s := range f.Spans {
			if s.End < win.Start || s.Start > win.End {
				continue
			}
			x0, x1 := int(max(toX(s.Start), 0)), int(min(toX(s.End), float32(size.X)))
			tint = append(tint, image.Rect(x0, 0, max(x1, x0+1), size.Y))
		}
		rects(gtx.Ops, tint, withAlpha(th.Playhead, 0x22))
	}
	list, _, _ := t.s.view().Findings()
	r := float32(gtx.Dp(4))
	var p clip.Path
	p.Begin(gtx.Ops)
	any := false
	for i := range list {
		f := &list[i]
		if f.Kind.Context() || len(f.Spans) == 0 {
			continue
		}
		s := f.Spans[0].Start
		if s < win.Start || s > win.End {
			continue
		}
		x := toX(s)
		p.MoveTo(f32.Pt(x-r, 0))
		p.LineTo(f32.Pt(x+r, 0))
		p.LineTo(f32.Pt(x, r*1.2))
		p.Close()
		any = true
	}
	spec := clip.Outline{Path: p.End()}.Op()
	if any {
		paint.FillShape(gtx.Ops, th.Finding, spec)
	}
}

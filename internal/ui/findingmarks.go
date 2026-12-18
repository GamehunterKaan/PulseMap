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
// Context findings, which qualify the capture as a whole, are marked nowhere, and neither are
// findings the pane's Strength and Kinds choices hide (D203).

// findingRings is each node's strongest finding, for one list and one cut of the Graph.
type findingRings struct {
	list   []engine.Finding
	cut    *graphCut
	choice int
	grade  []engine.Grade // by node; 0: none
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
	if r.cut == g.cut && sameList(r.list, list) && r.choice == g.s.choice.gen {
		return r.grade
	}
	c := g.cut
	r.list, r.cut, r.choice = list, c, g.s.choice.gen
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
		if f.Kind.Context() || !g.s.choice.shows(f) {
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

// findingMarks is where the Timeline marks findings, in pixel columns, for one list, time range
// and width: up to 10,000 findings become at most one mark a column, worked out when one of
// those changes rather than every frame.
type findingMarks struct {
	list  []engine.Finding
	gen   int // the choice's
	over  engine.Window
	width int
	cover []bool         // by column: inside some finding's span; nil when not asked for
	start []engine.Grade // by column: the strongest finding starting there; 0: none
}

// update works the columns out again if list, over or width differ from the last time; spans
// only if cover.
func (m *findingMarks) update(list []engine.Finding, choice *findingChoice, over engine.Window, width int, cover bool) {
	if sameList(m.list, list) && m.gen == choice.gen && m.over == over && m.width == width {
		return
	}
	m.list, m.gen, m.over, m.width = list, choice.gen, over, width
	m.start = grow(m.start[:0], width)[:width]
	clear(m.start)
	m.cover = m.cover[:0]
	if cover {
		m.cover = grow(m.cover, width)[:width]
		clear(m.cover)
	}
	d := over.End - over.Start
	if d <= 0 || width <= 0 {
		return
	}
	col := func(t time.Duration) int { return int(float64(t-over.Start) / float64(d) * float64(width)) }
	for i := range list {
		f := &list[i]
		if f.Kind.Context() || !choice.shows(f) {
			continue
		}
		for j, s := range f.Spans {
			if s.End < over.Start || s.Start > over.End {
				continue
			}
			if cover {
				for x := max(col(s.Start), 0); x <= min(col(s.End), width-1); x++ {
					m.cover[x] = true
				}
			}
			if j == 0 && s.Start >= over.Start {
				x := min(col(s.Start), width-1)
				m.start[x] = max(m.start[x], f.Grade)
			}
		}
	}
}

// runs is the covered columns as rectangles from y0 to y1.
func (m *findingMarks) runs(y0, y1 int, out []image.Rectangle) []image.Rectangle {
	for x := 0; x < len(m.cover); {
		if !m.cover[x] {
			x++
			continue
		}
		x0 := x
		for x < len(m.cover) && m.cover[x] {
			x++
		}
		out = append(out, image.Rect(x0, y0, x, y1))
	}
	return out
}

// stripMarks marks every finding on the overview strip, size wide and high, over the capture's
// span: a line along the bottom over each span and a tick at its start, taller the stronger.
func (t *Timeline) stripMarks(gtx layout.Context, th *Theme, size image.Point, span engine.Window) {
	list, _, _ := t.s.view().Findings()
	m := &t.stripM
	m.update(list, &t.s.choice, span, size.X, true)
	dp := func(v float32) int { return gtx.Dp(unit.Dp(v)) }
	t.rs = m.runs(size.Y-dp(2), size.Y, t.rs[:0])
	rects(gtx.Ops, t.rs, withAlpha(th.Finding, 0xa0))
	t.rs = t.rs[:0]
	for x, g := range m.start {
		if g > 0 {
			t.rs = append(t.rs, image.Rect(x, size.Y-dp(3+3*float32(g)), x+dp(2), size.Y))
		}
	}
	rects(gtx.Ops, t.rs, th.Finding)
}

// spanTint tints the selected finding's spans in the window, size wide and high: drawn before the
// activity, so the bars keep their colour and only the background marks the span (#48).
func (t *Timeline) spanTint(gtx layout.Context, th *Theme, size image.Point, win engine.Window) {
	width := win.End - win.Start
	f := t.s.selectedFinding()
	if width <= 0 || f == nil {
		return
	}
	toX := func(d time.Duration) float32 { return float32(d-win.Start) / float32(width) * float32(size.X) }
	t.rs = t.rs[:0]
	for _, s := range f.Spans {
		if s.End < win.Start || s.Start > win.End {
			continue
		}
		x0, x1 := int(max(toX(s.Start), 0)), int(min(toX(s.End), float32(size.X)))
		t.rs = append(t.rs, image.Rect(x0, 0, max(x1, x0+1), size.Y))
	}
	rects(gtx.Ops, t.rs, th.Tint)
}

// activityMarks puts a small triangle at each finding's start in the window, size wide and high.
func (t *Timeline) activityMarks(gtx layout.Context, th *Theme, size image.Point, win engine.Window) {
	if win.End <= win.Start {
		return
	}
	list, _, _ := t.s.view().Findings()
	m := &t.winM
	m.update(list, &t.s.choice, win, size.X, false)
	r := float32(gtx.Dp(4))
	var p clip.Path
	p.Begin(gtx.Ops)
	any := false
	for xi, g := range m.start {
		if g == 0 {
			continue
		}
		x := float32(xi)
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

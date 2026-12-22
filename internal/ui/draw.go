package ui

import (
	"image"
	"image/color"
	"math"

	"gioui.org/f32"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
)

// Drawing helpers. Each style is drawn as one batched path per frame (lessons: Gio), and
// only one path is ever open on the ops at a time.

func fillRect(ops *op.Ops, r image.Rectangle, c color.NRGBA) {
	paint.FillShape(ops, c, clip.Rect(r).Op())
}

// frame outlines r with a border w pixels wide, inside r, as one path.
func frame(ops *op.Ops, r image.Rectangle, w int, c color.NRGBA) {
	var p clip.Path
	p.Begin(ops)
	for _, q := range []image.Rectangle{
		{Min: r.Min, Max: image.Pt(r.Max.X, r.Min.Y+w)},
		{Min: image.Pt(r.Min.X, r.Max.Y-w), Max: r.Max},
		{Min: image.Pt(r.Min.X, r.Min.Y+w), Max: image.Pt(r.Min.X+w, r.Max.Y-w)},
		{Min: image.Pt(r.Max.X-w, r.Min.Y+w), Max: image.Pt(r.Max.X, r.Max.Y-w)},
	} {
		p.MoveTo(f32.Pt(float32(q.Min.X), float32(q.Min.Y)))
		p.LineTo(f32.Pt(float32(q.Max.X), float32(q.Min.Y)))
		p.LineTo(f32.Pt(float32(q.Max.X), float32(q.Max.Y)))
		p.LineTo(f32.Pt(float32(q.Min.X), float32(q.Max.Y)))
		p.Close()
	}
	paint.FillShape(ops, c, clip.Outline{Path: p.End()}.Op())
}

// lines draws every segment in segs (pairs of points) as one filled path of thin quads.
// Quads, not clip.Stroke: stroking many open segments in one path leaves faint vertical
// streaks below them (lessons: Gio). Every quad winds the same way, so crossings stay filled
// under the non-zero rule.
func lines(ops *op.Ops, segs []f32.Point, width float32, c color.NRGBA) {
	paint.ColorOp{Color: c}.Add(ops)
	lineShapes(ops, segs, width)
}

// lineShapes is lines in the colour set last.
func lineShapes(ops *op.Ops, segs []f32.Point, width float32) {
	if len(segs) < 2 {
		return
	}
	var p clip.Path
	p.Begin(ops)
	for i := 0; i+1 < len(segs); i += 2 {
		a, b := segs[i], segs[i+1]
		d := b.Sub(a)
		l := float32(math.Hypot(float64(d.X), float64(d.Y)))
		if l == 0 {
			continue
		}
		n := f32.Pt(-d.Y, d.X).Mul(width / 2 / l)
		p.MoveTo(a.Add(n))
		p.LineTo(b.Add(n))
		p.LineTo(b.Sub(n))
		p.LineTo(a.Sub(n))
		p.Close()
	}
	defer clip.Outline{Path: p.End()}.Op().Push(ops).Pop()
	paint.PaintOp{}.Add(ops)
}

// dots fills a circle of radius r[i] at each centre as one path.
func dots(ops *op.Ops, centres []f32.Point, radii []float32, c color.NRGBA) {
	if len(centres) == 0 {
		return
	}
	var p clip.Path
	p.Begin(ops)
	for i, ctr := range centres {
		circle(&p, ctr, radii[i])
	}
	paint.FillShape(ops, c, clip.Outline{Path: p.End()}.Op())
}

// area fills discs and the bands joining pairs of them as one shape, so overlaps don't darken:
// every part winds the same way. links pairs disc indices; width is each band's half-width.
func area(ops *op.Ops, centres []f32.Point, radii []float32, links [][2]int32, width []float32, c color.NRGBA) {
	if len(centres) == 0 {
		return
	}
	var p clip.Path
	p.Begin(ops)
	for i, ctr := range centres {
		circle(&p, ctr, radii[i])
	}
	for i, l := range links {
		a, b := centres[l[0]], centres[l[1]]
		d := b.Sub(a)
		n := float32(math.Hypot(float64(d.X), float64(d.Y)))
		if n == 0 {
			continue
		}
		w := f32.Pt(-d.Y, d.X).Mul(width[i] / n)
		p.MoveTo(a.Sub(w))
		p.LineTo(b.Sub(w))
		p.LineTo(b.Add(w))
		p.LineTo(a.Add(w))
		p.Close()
	}
	paint.FillShape(ops, c, clip.Outline{Path: p.End()}.Op())
}

// circle adds a closed circle to p from four cubic Béziers.
func circle(p *clip.Path, c f32.Point, r float32) {
	const k = 0.5523
	p.MoveTo(f32.Pt(c.X+r, c.Y))
	p.CubeTo(f32.Pt(c.X+r, c.Y+k*r), f32.Pt(c.X+k*r, c.Y+r), f32.Pt(c.X, c.Y+r))
	p.CubeTo(f32.Pt(c.X-k*r, c.Y+r), f32.Pt(c.X-r, c.Y+k*r), f32.Pt(c.X-r, c.Y))
	p.CubeTo(f32.Pt(c.X-r, c.Y-k*r), f32.Pt(c.X-k*r, c.Y-r), f32.Pt(c.X, c.Y-r))
	p.CubeTo(f32.Pt(c.X+k*r, c.Y-r), f32.Pt(c.X+r, c.Y-k*r), f32.Pt(c.X+r, c.Y))
	p.Close()
}

// shape is a pulse's outline: each protocol has its own (D72, D74).
type shape uint8

const (
	shapeCircle shape = iota
	shapeSquare
	shapeDiamond
	shapeTriangle
)

// shapes fills shape s at each centre as one path. r is the radius of a circle of the same area,
// so no shape looks bigger than another.
func shapes(ops *op.Ops, centres []f32.Point, s shape, r float32, c color.NRGBA) {
	if len(centres) == 0 {
		return
	}
	var p clip.Path
	p.Begin(ops)
	for _, ctr := range centres {
		switch s {
		case shapeCircle:
			circle(&p, ctr, r)
			continue
		case shapeSquare:
			h := r * float32(math.Sqrt(math.Pi)) / 2
			p.MoveTo(ctr.Add(f32.Pt(-h, -h)))
			p.LineTo(ctr.Add(f32.Pt(h, -h)))
			p.LineTo(ctr.Add(f32.Pt(h, h)))
			p.LineTo(ctr.Add(f32.Pt(-h, h)))
		case shapeDiamond:
			h := r * float32(math.Sqrt(math.Pi/2))
			p.MoveTo(ctr.Add(f32.Pt(0, -h)))
			p.LineTo(ctr.Add(f32.Pt(h, 0)))
			p.LineTo(ctr.Add(f32.Pt(0, h)))
			p.LineTo(ctr.Add(f32.Pt(-h, 0)))
		case shapeTriangle: // equilateral, centred on its centroid
			side := r * float32(math.Sqrt(4*math.Pi/math.Sqrt(3)))
			h := side * float32(math.Sqrt(3)) / 2
			p.MoveTo(ctr.Add(f32.Pt(0, -2*h/3)))
			p.LineTo(ctr.Add(f32.Pt(side/2, h/3)))
			p.LineTo(ctr.Add(f32.Pt(-side/2, h/3)))
		}
		p.Close()
	}
	paint.FillShape(ops, c, clip.Outline{Path: p.End()}.Op())
}

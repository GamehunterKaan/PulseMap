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
	paint.FillShape(ops, c, clip.Outline{Path: p.End()}.Op())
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

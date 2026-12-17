// Command icon draws PulseMap's logo (D166, D167) and writes everything made from it: the SVGs,
// the multi-size .ico, the README and social-preview PNGs, and the exe's resource objects
// (cmd/pulsemap/rsrc_windows_<arch>.syso), which give the exe its icon and Gio's window its own.
//
// Run from the repository's root after changing the mark: go run ./scripts/icon
// The test checks that the committed files are what this program makes.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// The Observatory dark palette (internal/ui/theme.go, D52).
var (
	tile    = rgb(0x0b1220, 0xff)
	border  = rgb(0x2f4a6e, 0xff)
	bright  = rgb(0x8fb8e8, 0xff) // structure
	dim     = rgb(0x3d5a80, 0xff) // the quieter edges
	nodeIn  = rgb(0x13223a, 0xff) // inside a ring
	warm    = rgb(0xffb547, 0xff) // the pulse
	halo    = rgb(0xffb547, 0x59)
	finding = rgb(0xff6b6b, 0xff) // the Graph's finding ring (D198)
	text    = rgb(0xdbe6f5, 0xff)
	muted   = rgb(0x7f91ab, 0xff)
)

func rgb(c uint32, a uint8) color.NRGBA {
	return color.NRGBA{R: uint8(c >> 16), G: uint8(c >> 8), B: uint8(c), A: a}
}

// Sizes the .ico carries; those under 32 px use the small drawing.
var sizes = []int{16, 20, 24, 32, 40, 48, 64, 256}

const smallBelow = 32

// A shape in the 256-unit square.
type shape struct {
	kind           int // disc, ring (a stroke centred on r), capsule (a line with round ends), rrect
	x, y, r, w     float64
	x1, y1, corner float64
	c              color.NRGBA
}

const (
	disc = iota
	ring
	capsule
	rrect
)

type pt struct{ x, y float64 }

// edge joins two nodes from rim to rim.
func edge(a pt, ra float64, b pt, rb float64, w float64, c color.NRGBA) shape {
	dx, dy := b.x-a.x, b.y-a.y
	d := math.Hypot(dx, dy)
	ux, uy := dx/d, dy/d
	return shape{kind: capsule, x: a.x + ux*ra, y: a.y + uy*ra, x1: b.x - ux*rb, y1: b.y - uy*rb, w: w, c: c}
}

func along(a, b pt, t float64) pt { return pt{a.x + (b.x-a.x)*t, a.y + (b.y-a.y)*t} }

// mark is C5a (D166): a filled hub and four endpoints, edges by weight, the warm pulse on the
// busiest edge and the finding ring around one endpoint. Under 32 px: three filled endpoints.
func mark(size int) []shape {
	if size < smallBelow {
		u := 256 / float64(size) // one pixel
		hub, a, b := pt{78, 168}, pt{180, 70}, pt{178, 184}
		return []shape{
			{kind: rrect, x: 0, y: 0, x1: 256, y1: 256, corner: 4 * u, c: border},
			{kind: rrect, x: u, y: u, x1: 256 - u, y1: 256 - u, corner: 3 * u, c: tile},
			edge(hub, 46, a, 30, 24, bright), edge(hub, 46, b, 20, 18, dim), edge(a, 30, b, 20, 12, dim),
			{kind: disc, x: hub.x, y: hub.y, r: 46, c: bright},
			{kind: disc, x: a.x, y: a.y, r: 30, c: bright},
			{kind: disc, x: b.x, y: b.y, r: 20, c: bright},
			{kind: ring, x: b.x, y: b.y, r: 20 + 16 + 8, w: 16, c: finding},
			{kind: disc, x: along(hub, a, 0.55).x, y: along(hub, a, 0.55).y, r: 24, c: warm},
		}
	}
	hub := pt{104, 148}
	type leaf struct {
		p    pt
		r, w float64
	}
	leaves := []leaf{{pt{192, 70}, 26, 12}, {pt{194, 190}, 16, 10}, {pt{56, 60}, 16, 10}, {pt{62, 214}, 14, 10}}
	s := []shape{
		{kind: rrect, x: 13, y: 13, x1: 243, y1: 243, corner: 55, c: border},
		{kind: rrect, x: 19, y: 19, x1: 237, y1: 237, corner: 49, c: tile},
	}
	for i, l := range leaves {
		c := dim
		if i == 0 {
			c = bright
		}
		s = append(s, edge(hub, 42, l.p, l.r, []float64{20, 14, 10, 8}[i], c))
	}
	s = append(s, edge(leaves[0].p, leaves[0].r, leaves[1].p, leaves[1].r, 8, dim))
	s = append(s, shape{kind: disc, x: hub.x, y: hub.y, r: 42, c: bright})
	for _, l := range leaves {
		s = append(s, shape{kind: disc, x: l.p.x, y: l.p.y, r: l.r, c: nodeIn},
			shape{kind: ring, x: l.p.x, y: l.p.y, r: l.r, w: l.w, c: bright})
	}
	b := leaves[1]
	s = append(s, shape{kind: ring, x: b.p.x, y: b.p.y, r: b.r + b.w/2 + 8 + 6, w: 12, c: finding})
	p := along(hub, leaves[0].p, 0.55)
	return append(s, shape{kind: disc, x: p.x, y: p.y, r: 32, c: halo}, shape{kind: disc, x: p.x, y: p.y, r: 18, c: warm})
}

// render draws shapes at size px with x/image/vector (exact-area antialiasing, no supersampling).
func render(shapes []shape, size int) *image.NRGBA {
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	f := float64(size) / 256
	for _, s := range shapes {
		z := vector.NewRasterizer(size, size)
		switch s.kind {
		case disc:
			circle(z, s.x*f, s.y*f, s.r*f, false)
		case ring:
			circle(z, s.x*f, s.y*f, (s.r+s.w/2)*f, false)
			circle(z, s.x*f, s.y*f, (s.r-s.w/2)*f, true) // the hole: wound the other way
		case capsule:
			line(z, s.x*f, s.y*f, s.x1*f, s.y1*f, s.w*f)
		case rrect:
			roundRect(z, s.x*f, s.y*f, s.x1*f, s.y1*f, s.corner*f)
		}
		z.Draw(dst, dst.Bounds(), image.NewUniform(s.c), image.Point{})
	}
	out := image.NewNRGBA(dst.Bounds()) // icons and PNGs want straight alpha
	draw.Draw(out, out.Bounds(), dst, image.Point{}, draw.Src)
	return out
}

const kappa = 0.5522847498307936 // a quarter circle as one cubic

// circle adds a circle, wound one way or, with reverse, the other.
func circle(z *vector.Rasterizer, cx, cy, r float64, reverse bool) {
	k := r * kappa
	p := func(x, y float64) (float32, float32) { return float32(cx + x), float32(cy + y) }
	if !reverse {
		z.MoveTo(p(r, 0))
		cube(z, p, r, k, k, r, 0, r)
		cube(z, p, -k, r, -r, k, -r, 0)
		cube(z, p, -r, -k, -k, -r, 0, -r)
		cube(z, p, k, -r, r, -k, r, 0)
	} else {
		z.MoveTo(p(r, 0))
		cube(z, p, r, -k, k, -r, 0, -r)
		cube(z, p, -k, -r, -r, -k, -r, 0)
		cube(z, p, -r, k, -k, r, 0, r)
		cube(z, p, k, r, r, k, r, 0)
	}
	z.ClosePath()
}

func cube(z *vector.Rasterizer, p func(x, y float64) (float32, float32), ax, ay, bx, by, cx, cy float64) {
	x1, y1 := p(ax, ay)
	x2, y2 := p(bx, by)
	x3, y3 := p(cx, cy)
	z.CubeTo(x1, y1, x2, y2, x3, y3)
}

// line adds a w-wide line with round ends, every part wound as circle winds, so they add up.
func line(z *vector.Rasterizer, x0, y0, x1, y1, w float64) {
	d := math.Hypot(x1-x0, y1-y0)
	nx, ny := -(y1-y0)/d*w/2, (x1-x0)/d*w/2
	q := [4][2]float64{{x0 + nx, y0 + ny}, {x1 + nx, y1 + ny}, {x1 - nx, y1 - ny}, {x0 - nx, y0 - ny}}
	area := 0.0
	for i := range q {
		j := (i + 1) % 4
		area += q[i][0]*q[j][1] - q[j][0]*q[i][1]
	}
	if area < 0 {
		q[1], q[3] = q[3], q[1]
	}
	z.MoveTo(float32(q[0][0]), float32(q[0][1]))
	for _, c := range q[1:] {
		z.LineTo(float32(c[0]), float32(c[1]))
	}
	z.ClosePath()
	circle(z, x0, y0, w/2, false)
	circle(z, x1, y1, w/2, false)
}

func roundRect(z *vector.Rasterizer, x0, y0, x1, y1, r float64) {
	k := r * kappa
	f := func(v float64) float32 { return float32(v) }
	z.MoveTo(f(x0+r), f(y0))
	z.LineTo(f(x1-r), f(y0))
	z.CubeTo(f(x1-r+k), f(y0), f(x1), f(y0+r-k), f(x1), f(y0+r))
	z.LineTo(f(x1), f(y1-r))
	z.CubeTo(f(x1), f(y1-r+k), f(x1-r+k), f(y1), f(x1-r), f(y1))
	z.LineTo(f(x0+r), f(y1))
	z.CubeTo(f(x0+r-k), f(y1), f(x0), f(y1-r+k), f(x0), f(y1-r))
	z.LineTo(f(x0), f(y0+r))
	z.CubeTo(f(x0), f(y0+r-k), f(x0+r-k), f(y0), f(x0+r), f(y0))
	z.ClosePath()
}

// svg writes shapes as an SVG drawn at size px (the 256 units scaled).
func svg(shapes []shape, size int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\" width=\"%d\" height=\"%d\">\n", size, size)
	n := func(v float64) string { return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.3f", v), "0"), ".") }
	paint := func(attr string, c color.NRGBA) string {
		s := fmt.Sprintf("%s=\"#%02x%02x%02x\"", attr, c.R, c.G, c.B)
		if c.A != 0xff {
			s += fmt.Sprintf(" %s-opacity=\"%s\"", attr, n(float64(c.A)/255))
		}
		return s
	}
	for _, s := range shapes {
		switch s.kind {
		case disc:
			fmt.Fprintf(&b, "<circle cx=\"%s\" cy=\"%s\" r=\"%s\" %s/>\n", n(s.x), n(s.y), n(s.r), paint("fill", s.c))
		case ring:
			fmt.Fprintf(&b, "<circle cx=\"%s\" cy=\"%s\" r=\"%s\" fill=\"none\" %s stroke-width=\"%s\"/>\n", n(s.x), n(s.y), n(s.r), paint("stroke", s.c), n(s.w))
		case capsule:
			fmt.Fprintf(&b, "<line x1=\"%s\" y1=\"%s\" x2=\"%s\" y2=\"%s\" %s stroke-width=\"%s\" stroke-linecap=\"round\"/>\n", n(s.x), n(s.y), n(s.x1), n(s.y1), paint("stroke", s.c), n(s.w))
		case rrect:
			fmt.Fprintf(&b, "<rect x=\"%s\" y=\"%s\" width=\"%s\" height=\"%s\" rx=\"%s\" %s/>\n", n(s.x), n(s.y), n(s.x1-s.x), n(s.y1-s.y), n(s.corner), paint("fill", s.c))
		}
	}
	b.WriteString("</svg>\n")
	return []byte(b.String())
}

func encodePNG(img image.Image) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err) // a bytes.Buffer doesn't fail
	}
	return b.Bytes()
}

// socialPreview is GitHub's repository image: 1280 by 640, the icon and the name.
func socialPreview() *image.NRGBA {
	dst := image.NewRGBA(image.Rect(0, 0, 1280, 640))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(tile), image.Point{}, draw.Src)
	// Every rasterizer stays at 512 px or less, where x/image/vector uses fixed-point math, so
	// the pixels are the same on every architecture.
	draw.Draw(dst, image.Rect(120, 160, 440, 480), render(mark(320), 320), image.Point{}, draw.Over)
	say(dst, gobold.TTF, 120, text, 500, 330, "PulseMap")
	say(dst, goregular.TTF, 36, muted, 506, 400, "See how traffic moves in a packet capture")
	out := image.NewNRGBA(dst.Bounds())
	draw.Draw(out, out.Bounds(), dst, image.Point{}, draw.Src)
	return out
}

func say(dst draw.Image, ttf []byte, size float64, c color.NRGBA, x, y int, s string) {
	f, err := opentype.Parse(ttf)
	if err != nil {
		panic(err) // the Go fonts are embedded and valid
	}
	face, err := opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingNone})
	if err != nil {
		panic(err)
	}
	defer face.Close()
	d := font.Drawer{Dst: dst, Src: image.NewUniform(c), Face: face, Dot: fixed.P(x, y)}
	d.DrawString(s)
}

// outputs is every file this program writes, by path from the repository's root.
func outputs() map[string][]byte {
	var imgs []image.Image
	for _, s := range sizes {
		imgs = append(imgs, render(mark(s), s))
	}
	ico := encodeICO(imgs)
	return map[string][]byte{
		"scripts/icon/pulsemap.svg":            svg(mark(256), 256),
		"scripts/icon/pulsemap-small.svg":      svg(mark(16), 24),
		"scripts/icon/pulsemap.ico":            ico,
		"scripts/icon/pulsemap-256.png":        encodePNG(imgs[len(imgs)-1]),
		"scripts/icon/social-preview.png":      encodePNG(socialPreview()),
		"cmd/pulsemap/rsrc_windows_amd64.syso": resourceObject(machineAMD64, ico),
		"cmd/pulsemap/rsrc_windows_arm64.syso": resourceObject(machineARM64, ico),
	}
}

func main() {
	review := flag.String("review", "", "also write every size as a PNG into this folder, to look at")
	flag.Parse()
	if _, err := os.Stat(filepath.Join("cmd", "pulsemap")); err != nil {
		log.Fatal("icon: run from the repository's root: go run ./scripts/icon")
	}
	for path, b := range outputs() {
		if err := os.WriteFile(filepath.FromSlash(path), b, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if *review != "" {
		for _, s := range sizes {
			if err := os.WriteFile(filepath.Join(*review, fmt.Sprintf("%d.png", s)), encodePNG(render(mark(s), s)), 0o644); err != nil {
				log.Fatal(err)
			}
		}
	}
}

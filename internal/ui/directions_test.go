package ui

import (
	"flag"
	"image"
	"image/color"
	"image/draw"
	"path/filepath"
	"testing"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Candidate looks for the product owner (D16, M0). Round 2: the product owner chose direction
// A (Observatory) over B and C; these vary how A draws. The chosen one moves into theme.go and
// this file goes. Protocol colours are Okabe–Ito, distinct under common colour-vision deficiencies.

var directionsOut = flag.String("directions", "", "render the candidate looks into this directory")

var (
	okBlue, okSky, okOrange, okPurple, okVermillion = rgb(0x0072b2), rgb(0x56b4e9), rgb(0xe69f00), rgb(0xcc79a7), rgb(0xd55e00)
)

var observatoryDark = Palette{
	Name: "observatory-dark", Background: rgb(0x0b1220), Surface: rgb(0x101a2c), Divider: rgb(0x1e2b42),
	Text: rgb(0xdbe6f5), TextMuted: rgb(0x7f91ab), Edge: withAlpha(rgb(0x3d5a80), 110), EdgeActive: withAlpha(rgb(0x8fb8e8), 220),
	Node: rgb(0x13223a), NodeStroke: rgb(0x8fb8e8), Bars: rgb(0x2f4a6e), Playhead: rgb(0xffb547),
	Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0xa3aec2), engine.ProtoTCP: okSky, engine.ProtoUDP: okOrange, engine.ProtoICMP: okPurple},
}

var observatoryLight = Palette{
	Name: "observatory-light", Background: rgb(0xf3f6fb), Surface: rgb(0xe6ecf5), Divider: rgb(0xc9d4e4),
	Text: rgb(0x14213a), TextMuted: rgb(0x5a6b85), Edge: withAlpha(rgb(0x7d93b5), 120), EdgeActive: withAlpha(rgb(0x2a5596), 220),
	Node: rgb(0xffffff), NodeStroke: rgb(0x2a5596), Bars: rgb(0x9fb2cf), Playhead: rgb(0xd55e00),
	Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0x6b7689), engine.ProtoTCP: okBlue, engine.ProtoUDP: okVermillion, engine.ProtoICMP: okPurple},
}

type look struct {
	name  string
	style Style
}

var looks = []look{
	// A1: straight edges weighted by traffic, rings, bigger pulses with a halo, labels beside.
	{"A1-refined", Style{PulseRadius: 3.5, PulseHalo: true, EdgeWeight: true, Labels: 20, LabelSide: true}},
	// A2: curved edges, solid nodes, halos.
	{"A2-curved-solid", Style{PulseRadius: 3, PulseHalo: true, Curved: true, FilledNodes: true, EdgeWeight: true, Labels: 20, LabelSide: true}},
	// A3: curved edges, rings, large plain pulses, few labels: the quietest.
	{"A3-quiet", Style{PulseRadius: 4, Curved: true, EdgeWeight: true, Labels: 10, LabelSide: true}},
}

// TestRenderDirections writes one image per look and theme, and a contact sheet (one row per
// look; dark left, light right). Run: go test ./internal/ui -run TestRenderDirections -directions <dir>
func TestRenderDirections(t *testing.T) {
	if *directionsOut == "" {
		t.Skip("set -directions to render the candidates")
	}
	size := image.Pt(1000, 640)
	sheet := image.NewRGBA(image.Rect(0, 0, 2*size.X, len(looks)*size.Y))
	for row, l := range looks {
		for col, p := range []Palette{observatoryDark, observatoryLight} {
			img := render(t, p, l.style, "../../testdata/small.pcapng", size, 0.5)
			writePNG(t, filepath.Join(*directionsOut, l.name+"-"+p.Name+".png"), img)
			at := image.Pt(col*size.X, row*size.Y)
			draw.Draw(sheet, image.Rectangle{Min: at, Max: at.Add(size)}, img, image.Point{}, draw.Src)
		}
	}
	writePNG(t, filepath.Join(*directionsOut, "sheet.png"), sheet)
}

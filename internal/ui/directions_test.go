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

// Candidate visual directions for the product owner to choose from (D16, M0). Each has a dark
// and a light variant. The chosen one moves into theme.go; this file then goes.
// Protocol colours come from the Okabe–Ito palette, which stays distinct under the common
// colour-vision deficiencies.

var directionsOut = flag.String("directions", "", "render the candidate directions into this directory")

var (
	okBlue, okSky, okOrange, okPurple, okVermillion, okGreen = rgb(0x0072b2), rgb(0x56b4e9), rgb(0xe69f00), rgb(0xcc79a7), rgb(0xd55e00), rgb(0x009e73)
)

var directions = []Palette{
	{ // A. Observatory: deep blue-black, cool light, a warm playhead.
		Name: "A-observatory-dark", Background: rgb(0x0b1220), Surface: rgb(0x101a2c), Divider: rgb(0x1e2b42),
		Text: rgb(0xdbe6f5), TextMuted: rgb(0x7f91ab), Edge: withAlpha(rgb(0x3d5a80), 110), EdgeActive: withAlpha(rgb(0x8fb8e8), 220),
		Node: rgb(0x13223a), NodeStroke: rgb(0x8fb8e8), Bars: rgb(0x2f4a6e), Playhead: rgb(0xffb547),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0xa3aec2), engine.ProtoTCP: okSky, engine.ProtoUDP: okOrange, engine.ProtoICMP: okPurple},
	},
	{
		Name: "A-observatory-light", Background: rgb(0xf3f6fb), Surface: rgb(0xe6ecf5), Divider: rgb(0xc9d4e4),
		Text: rgb(0x14213a), TextMuted: rgb(0x5a6b85), Edge: withAlpha(rgb(0x7d93b5), 120), EdgeActive: withAlpha(rgb(0x2a5596), 220),
		Node: rgb(0xffffff), NodeStroke: rgb(0x2a5596), Bars: rgb(0x9fb2cf), Playhead: rgb(0xd55e00),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0x6b7689), engine.ProtoTCP: okBlue, engine.ProtoUDP: okVermillion, engine.ProtoICMP: okPurple},
	},
	{ // B. Ink: paper and ink, quiet structure, colour only where traffic is.
		Name: "B-ink-dark", Background: rgb(0x1a1917), Surface: rgb(0x22211e), Divider: rgb(0x34322d),
		Text: rgb(0xece8df), TextMuted: rgb(0x9b958a), Edge: withAlpha(rgb(0x6d685f), 110), EdgeActive: withAlpha(rgb(0xd6d0c4), 200),
		Node: rgb(0xece8df), NodeStroke: rgb(0xece8df), Bars: rgb(0x55514a), Playhead: rgb(0xe69f00),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0xb5afa3), engine.ProtoTCP: okSky, engine.ProtoUDP: okOrange, engine.ProtoICMP: okPurple},
	},
	{
		Name: "B-ink-light", Background: rgb(0xfaf8f3), Surface: rgb(0xf0ece3), Divider: rgb(0xd9d3c6),
		Text: rgb(0x1f1d1a), TextMuted: rgb(0x6f695f), Edge: withAlpha(rgb(0x9c968b), 120), EdgeActive: withAlpha(rgb(0x2b2925), 200),
		Node: rgb(0x2b2925), NodeStroke: rgb(0x2b2925), Bars: rgb(0xc2bba9), Playhead: rgb(0xd55e00),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0x77716a), engine.ProtoTCP: okBlue, engine.ProtoUDP: okVermillion, engine.ProtoICMP: okPurple},
	},
	{ // C. Signal: neutral graphite, saturated protocol colours, high contrast.
		Name: "C-signal-dark", Background: rgb(0x121212), Surface: rgb(0x1b1b1b), Divider: rgb(0x2e2e2e),
		Text: rgb(0xf2f2f2), TextMuted: rgb(0x9e9e9e), Edge: withAlpha(rgb(0x5c5c5c), 130), EdgeActive: withAlpha(rgb(0xf2f2f2), 170),
		Node: rgb(0x121212), NodeStroke: rgb(0xf0e442), Bars: rgb(0x3d3d3d), Playhead: rgb(0xf0e442),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0xbdbdbd), engine.ProtoTCP: okSky, engine.ProtoUDP: okOrange, engine.ProtoICMP: okGreen},
	},
	{
		Name: "C-signal-light", Background: rgb(0xffffff), Surface: rgb(0xf2f2f2), Divider: rgb(0xd6d6d6),
		Text: rgb(0x111111), TextMuted: rgb(0x666666), Edge: withAlpha(rgb(0xa0a0a0), 140), EdgeActive: withAlpha(rgb(0x111111), 170),
		Node: rgb(0xffffff), NodeStroke: rgb(0x111111), Bars: rgb(0xc4c4c4), Playhead: rgb(0xd55e00),
		Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0x757575), engine.ProtoTCP: okBlue, engine.ProtoUDP: okOrange, engine.ProtoICMP: okGreen},
	},
}

// TestRenderDirections writes one image per candidate and a contact sheet (A, B, C rows;
// dark, light columns). Run: go test ./internal/ui -run TestRenderDirections -directions <dir>
func TestRenderDirections(t *testing.T) {
	if *directionsOut == "" {
		t.Skip("set -directions to render the candidates")
	}
	size := image.Pt(1000, 640)
	sheet := image.NewRGBA(image.Rect(0, 0, 2*size.X, 3*size.Y))
	for i, p := range directions {
		img := render(t, p, "../../testdata/small.pcapng", size, 0.5)
		writePNG(t, filepath.Join(*directionsOut, p.Name+".png"), img)
		at := image.Pt((i%2)*size.X, (i/2)*size.Y)
		draw.Draw(sheet, image.Rectangle{Min: at, Max: at.Add(size)}, img, image.Point{}, draw.Src)
	}
	writePNG(t, filepath.Join(*directionsOut, "sheet.png"), sheet)
}

package ui

import (
	"image/color"

	"gioui.org/font/gofont"
	"gioui.org/text"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Palette is every colour the panes draw with. The visual direction (D16) is a Palette.
type Palette struct {
	Name                string
	Background, Surface color.NRGBA
	Divider             color.NRGBA
	Text, TextMuted     color.NRGBA
	Edge, EdgeActive    color.NRGBA
	Node, NodeStroke    color.NRGBA
	Bars, Playhead      color.NRGBA
	Proto               [4]color.NRGBA // indexed by engine.Proto
}

// Theme is a palette plus the text shaper the panes share.
type Theme struct {
	Palette
	M *material.Theme
}

func rgb(c uint32) color.NRGBA {
	return color.NRGBA{R: uint8(c >> 16), G: uint8(c >> 8), B: uint8(c), A: 0xff}
}

func withAlpha(c color.NRGBA, a uint8) color.NRGBA { c.A = a; return c }

// DefaultPalette is a neutral dark palette used until the product owner picks a direction (D16).
var DefaultPalette = Palette{
	Name:       "default",
	Background: rgb(0x0f1419),
	Surface:    rgb(0x161c23),
	Divider:    rgb(0x2a323c),
	Text:       rgb(0xe6e9ee),
	TextMuted:  rgb(0x8a94a3),
	Edge:       withAlpha(rgb(0x5b6b80), 90),
	EdgeActive: withAlpha(rgb(0x9fb3cc), 200),
	Node:       rgb(0x1f2933),
	NodeStroke: rgb(0x9fb3cc),
	Bars:       rgb(0x4a5a6e),
	Playhead:   rgb(0xf5c451),
	Proto: [4]color.NRGBA{
		engine.ProtoOther: rgb(0xb0b8c4),
		engine.ProtoTCP:   rgb(0x4cc9f0),
		engine.ProtoUDP:   rgb(0xf4a259),
		engine.ProtoICMP:  rgb(0xe56b9f),
	},
}

// NewTheme uses only the embedded Go fonts, so rendering is the same on every machine.
func NewTheme(p Palette) *Theme {
	m := material.NewTheme()
	m.Shaper = text.NewShaper(text.NoSystemFonts(), text.WithCollection(gofont.Collection()))
	m.Palette.Fg = p.Text
	m.Palette.Bg = p.Background
	m.Palette.ContrastBg = p.Divider
	m.Palette.ContrastFg = p.Text
	return &Theme{Palette: p, M: m}
}

package ui

import (
	"image/color"
	"math"
	"slices"

	"gioui.org/font/gofont"
	"gioui.org/text"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Palette is every colour the panes draw with.
type Palette struct {
	Name                string
	Background, Surface color.NRGBA
	Divider             color.NRGBA // rules, and the fill behind buttons and the entry at the cursor
	Border              color.NRGBA // outlines and rules: Divider, but the text's colour in a contrast theme (D340)
	Text, TextMuted     color.NRGBA
	Edge, EdgeActive    color.NRGBA
	Node, NodeStroke    color.NRGBA
	Subnet              color.NRGBA // the faint area behind a subnet's endpoints in the Graph (D84)
	Bars, Playhead      color.NRGBA
	WarmText            color.NRGBA // text in the warm accent: 4.5:1 on Background, Surface and the selection's tints (#48)
	// The warm accent as a background, chosen by eye per theme: Gio blends in linear light, so one
	// alpha reads heavy over dark and faint over light (#48). Tint marks what carries the
	// selection, the selected finding's span and banners; TintStrong what is selected. Text and
	// WarmText stay 4.5:1 on both.
	Tint, TintStrong color.NRGBA
	Selection        color.NRGBA    // selected text in a text field: 3:1 against Background, Text 4.5:1 on it
	Finding          color.NRGBA    // findings' meters, Graph rings and Timeline marks (D198(5))
	Proto            [4]color.NRGBA // indexed by engine.Proto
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

// The visual direction is Observatory (D52): blue-black or pale blue-grey, cool light for
// structure and a warm playhead. Protocol colours are Okabe–Ito, which stay distinct under the
// common colour-vision deficiencies.
var (
	okBlue, okSky, okOrange = rgb(0x0072b2), rgb(0x56b4e9), rgb(0xe69f00)
	okPurple, okVermillion  = rgb(0xcc79a7), rgb(0xd55e00)
)

// DarkPalette is Observatory's dark theme.
var DarkPalette = Palette{
	Name: "observatory-dark", Background: rgb(0x0b1220), Surface: rgb(0x101a2c), Divider: rgb(0x1e2b42), Border: rgb(0x1e2b42),
	Text: rgb(0xdbe6f5), TextMuted: rgb(0x7f91ab), Edge: withAlpha(rgb(0x3d5a80), 110), EdgeActive: withAlpha(rgb(0x8fb8e8), 220),
	Node: rgb(0x13223a), NodeStroke: rgb(0x8fb8e8), Subnet: withAlpha(rgb(0x8fb8e8), 10), Bars: rgb(0x2f4a6e), Playhead: rgb(0xffb547), WarmText: rgb(0xffb547), Tint: withAlpha(rgb(0xffb547), 0x0c), TintStrong: withAlpha(rgb(0xffb547), 0x1c), Selection: rgb(0x35639f), Finding: rgb(0xff6b6b),
	Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0xa3aec2), engine.ProtoTCP: okSky, engine.ProtoUDP: okOrange, engine.ProtoICMP: okPurple},
}

// LightPalette is Observatory's light theme.
var LightPalette = Palette{
	Name: "observatory-light", Background: rgb(0xf3f6fb), Surface: rgb(0xe6ecf5), Divider: rgb(0xc9d4e4), Border: rgb(0xc9d4e4),
	Text: rgb(0x14213a), TextMuted: rgb(0x5a6b85), Edge: withAlpha(rgb(0x7d93b5), 120), EdgeActive: withAlpha(rgb(0x2a5596), 220),
	Node: rgb(0xffffff), NodeStroke: rgb(0x2a5596), Subnet: withAlpha(rgb(0x2a5596), 14), Bars: rgb(0x9fb2cf), Playhead: rgb(0xd55e00), WarmText: rgb(0x9a3d00), Tint: withAlpha(rgb(0xd55e00), 0x30), TintStrong: withAlpha(rgb(0xd55e00), 0x60), Selection: rgb(0x638ec9), Finding: rgb(0xc8283c),
	Proto: [4]color.NRGBA{engine.ProtoOther: rgb(0x6b7689), engine.ProtoTCP: okBlue, engine.ProtoUDP: okVermillion, engine.ProtoICMP: okPurple},
}

// sysColors are the colours of the Windows contrast theme in use.
type sysColors struct {
	Window, WindowText, Highlight, GrayText, HotLight color.NRGBA
}

// contrastPalette is a palette in a contrast theme's colours (D340): its window, text, disabled
// text and link colours, and its highlight as the warm accent. Each is moved towards the text
// until it reads. Protocol colours stay, dark's or light's, whichever stands out more.
func contrastPalette(s sysColors) Palette {
	bg, fg := s.Window, s.WindowText
	from := DarkPalette
	if least(LightPalette.Proto, bg) > least(DarkPalette.Proto, bg) {
		from = LightPalette
	}
	warm := readable(s.Highlight, bg, fg, 6)                  // leaves room for the tints under it
	solid := func(c color.NRGBA, ratio float64) color.NRGBA { // c as strong as leaves text at ratio on it
		return linearOver(tint(c, bg, 0xff, ratio, fg), bg)
	}
	return Palette{
		Name: "observatory-contrast", Background: bg, Surface: bg, Divider: solid(fg, max(4.5, contrast(fg, bg)/2)), Border: fg,
		Text: fg, TextMuted: readable(s.GrayText, bg, fg, 4.5), Edge: withAlpha(fg, 110), EdgeActive: readable(s.HotLight, bg, fg, 3),
		Node: bg, NodeStroke: readable(s.HotLight, bg, fg, 3), Subnet: withAlpha(fg, 14), Bars: solid(fg, 4.5),
		Playhead: warm, WarmText: warm, Tint: tint(warm, bg, 0x30, 4.5, fg, warm), TintStrong: tint(warm, bg, 0x60, 4.5, fg, warm),
		Selection: solid(s.Highlight, 4.5), Finding: readable(from.Finding, bg, fg, 3), Proto: from.Proto,
	}
}

// readable is c, moved towards the text colour fg as little as gives it ratio against bg.
func readable(c, bg, fg color.NRGBA, ratio float64) color.NRGBA {
	for i := range 20 {
		if m := lerpColor(c, fg, float32(i)/20); contrast(m, bg) >= ratio {
			return m
		}
	}
	return fg
}

// tint is c at the strongest alpha up to most that leaves every text at ratio on it over bg.
func tint(c, bg color.NRGBA, most uint8, ratio float64, texts ...color.NRGBA) color.NRGBA {
	for a := most; a > 0; a-- {
		on := linearOver(withAlpha(c, a), bg)
		if !slices.ContainsFunc(texts, func(t color.NRGBA) bool { return contrast(t, on) < ratio }) {
			return withAlpha(c, a)
		}
	}
	return withAlpha(c, 0)
}

// least is the lowest contrast of cs against bg.
func least(cs [4]color.NRGBA, bg color.NRGBA) float64 {
	m := math.Inf(1)
	for _, c := range cs {
		m = min(m, contrast(c, bg))
	}
	return m
}

// contrast is WCAG 2's contrast ratio between two opaque colours.
func contrast(a, b color.NRGBA) float64 {
	la, lb := luminance(a)+0.05, luminance(b)+0.05
	return max(la, lb) / min(la, lb)
}

func luminance(c color.NRGBA) float64 {
	return 0.2126*toLinear(c.R) + 0.7152*toLinear(c.G) + 0.0722*toLinear(c.B)
}

// NewTheme uses only the embedded Go fonts, so rendering is the same on every machine.
func NewTheme(p Palette) *Theme {
	m := material.NewTheme()
	m.Shaper = text.NewShaper(text.NoSystemFonts(), text.WithCollection(gofont.Collection()))
	return themeWith(m, p)
}

// with returns th in palette p, sharing its text shaper, which is costly to build.
func (th *Theme) with(p Palette) *Theme {
	m := *th.M
	return themeWith(&m, p)
}

func (p Palette) dark() bool { return luminance(p.Background) < luminance(p.Text) }

func themeWith(m *material.Theme, p Palette) *Theme {
	m.Palette.Fg = p.Text
	m.Palette.Bg = p.Background
	m.Palette.ContrastBg = p.Divider
	m.Palette.ContrastFg = p.Text
	return &Theme{Palette: p, M: m}
}

// colorRole names a text colour by its meaning, so widgets that take one stay theme-neutral.
type colorRole int

const (
	roleText colorRole = iota
	roleMuted
	roleWarning
)

func (th *Theme) role(r colorRole) color.NRGBA {
	switch r {
	case roleMuted:
		return th.TextMuted
	case roleWarning:
		return th.WarmText
	}
	return th.Text
}

func toLinear(v uint8) float64 {
	x := float64(v) / 255
	if x <= 0.04045 {
		return x / 12.92
	}
	return math.Pow((x+0.055)/1.055, 2.4)
}

// linearOver is c over the opaque bg as Gio draws it: blended in linear light.
func linearOver(c, bg color.NRGBA) color.NRGBA {
	toSRGB := func(v float64) uint8 {
		if v <= 0.0031308 {
			v *= 12.92
		} else {
			v = 1.055*math.Pow(v, 1/2.4) - 0.055
		}
		return uint8(math.Round(min(max(v, 0), 1) * 255))
	}
	a := float64(c.A) / 255
	mix := func(f, b uint8) uint8 { return toSRGB(a*toLinear(f) + (1-a)*toLinear(b)) }
	return color.NRGBA{mix(c.R, bg.R), mix(c.G, bg.G), mix(c.B, bg.B), 0xff}
}

package ui

import (
	"image"
	"image/color"
	"math"
	"testing"
)

// The palette follows Windows unless the setting fixes it (D73).
func TestThemeFollowsSetting(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, DarkPalette, "", image.Pt(400, 300), 0)
	h.v.UseConfigDir(dir)
	if h.v.th.Name != DarkPalette.Name {
		t.Fatal("not following yet: keeps the palette it was given")
	}
	h.v.system.Store(1) // Windows switched to light
	h.frame()
	if h.v.th.Name != LightPalette.Name {
		t.Fatal("didn't follow Windows to light")
	}
	h.run("Theme: dark")
	if h.v.th.Name != DarkPalette.Name || loadSettings(dir).Theme != "dark" {
		t.Fatalf("Theme: dark gave %s, saved %q", h.v.th.Name, loadSettings(dir).Theme)
	}
	h.v.system.Store(2)
	h.v.system.Store(1)
	h.frame()
	if h.v.th.Name != DarkPalette.Name {
		t.Fatal("a fixed theme followed Windows")
	}
	h.run("Theme: follow Windows")
	if h.v.th.Name != LightPalette.Name {
		t.Fatal("follow didn't go back to Windows' light")
	}
	if h.v.th.M.Shaper == nil {
		t.Fatal("lost the shaper")
	}
}

// TestWarmTextContrast: text in the warm accent (labels of selected and connected items,
// warnings) and plain text read at 4.5:1 or better on the background, the surface and the
// selection's tints as Gio blends them, in linear light, in both themes (#48). Light's Playhead
// itself is 3.6:1 on its background, and dark's old selected-row tint left text at 4.0:1.
func TestWarmTextContrast(t *testing.T) {
	for _, p := range palettes {
		on := map[string]color.NRGBA{"background": p.Background, "surface": p.Surface,
			"tint": linearOver(p.Tint, p.Background), "strong tint": linearOver(p.TintStrong, p.Background)}
		for name, bg := range on {
			for what, fg := range map[string]color.NRGBA{"warm text": p.WarmText, "text": p.Text} {
				if c := contrast(fg, bg); c < 4.5 {
					t.Errorf("%s: %s %.2f:1 on the %s", p.Name, what, c, name)
				}
			}
		}
	}
}

// linearOver is c over the opaque bg as Gio draws it: blended in linear light.
func linearOver(c, bg color.NRGBA) color.NRGBA {
	toLin := func(v uint8) float64 {
		x := float64(v) / 255
		if x <= 0.04045 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	toSRGB := func(v float64) uint8 {
		if v <= 0.0031308 {
			v *= 12.92
		} else {
			v = 1.055*math.Pow(v, 1/2.4) - 0.055
		}
		return uint8(math.Round(min(max(v, 0), 1) * 255))
	}
	a := float64(c.A) / 255
	mix := func(f, b uint8) uint8 { return toSRGB(a*toLin(f) + (1-a)*toLin(b)) }
	return color.NRGBA{mix(c.R, bg.R), mix(c.G, bg.G), mix(c.B, bg.B), 0xff}
}

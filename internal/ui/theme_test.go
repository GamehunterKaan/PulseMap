package ui

import (
	"image"
	"image/color"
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
	if h.v.th.Name != DarkPalette.Name {
		t.Fatalf("Theme: dark gave %s", h.v.th.Name)
	}
	eventually(t, "Theme: dark wasn't saved", func() bool { return loadSettings(dir).Theme == "dark" })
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

// contrastThemes are Windows 11's four contrast themes: window, text, highlight, disabled text and
// links; and one whose highlight and links hardly show, as a theme made by hand may have.
var contrastThemes = map[string]sysColors{
	"aquatic":   {rgb(0x202020), rgb(0xffffff), rgb(0x8ee3f0), rgb(0xa6a6a6), rgb(0x75e9fc)},
	"desert":    {rgb(0xfffaef), rgb(0x3d3d3d), rgb(0x903909), rgb(0x676767), rgb(0x1c5e75)},
	"dusk":      {rgb(0x2d3236), rgb(0xffffff), rgb(0xa1bfde), rgb(0xa6a6a6), rgb(0x70ebde)},
	"night-sky": {rgb(0x000000), rgb(0xffffff), rgb(0xd6b4fd), rgb(0xa6a6a6), rgb(0x8080ff)},
	"by hand":   {rgb(0xffffff), rgb(0x000000), rgb(0xffff00), rgb(0xe0e0e0), rgb(0xf0f0ff)},
}

// A contrast theme's colours are followed while "follow Windows" is set, over its light or dark,
// and go when it does; a fixed theme keeps its own (D340, #101).
func TestThemeFollowsContrast(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(400, 300), 0)
	h.v.UseConfigDir(t.TempDir())
	aquatic, desert := contrastThemes["aquatic"], contrastThemes["desert"]
	h.v.system.Store(1)
	h.v.contrast.Store(&aquatic)
	h.frame()
	if h.v.th.Background != aquatic.Window || h.v.th.Text != aquatic.WindowText {
		t.Fatalf("didn't follow the contrast theme: %s", h.v.th.Name)
	}
	h.v.contrast.Store(&desert)
	h.frame()
	if h.v.th.Background != desert.Window {
		t.Fatal("didn't follow a change of contrast theme")
	}
	h.run("Theme: dark")
	if h.v.th.Name != DarkPalette.Name {
		t.Fatalf("Theme: dark gave %s", h.v.th.Name)
	}
	h.run("Theme: follow Windows")
	if h.v.th.Background != desert.Window {
		t.Fatal("follow didn't go back to the contrast theme")
	}
	h.v.contrast.Store(nil)
	h.frame()
	if h.v.th.Name != LightPalette.Name {
		t.Fatal("kept the contrast theme's colours after it was turned off")
	}
}

// Every contrast theme gives text 4.5:1 on whatever it is drawn on, and lines and marks 3:1 on the
// background, whatever its own colours are (D340).
func TestContrastPalette(t *testing.T) {
	for name, s := range contrastThemes {
		p := contrastPalette(s)
		on := map[string]color.NRGBA{"background": p.Background, "surface": p.Surface, "divider": p.Divider, "bars": p.Bars, "selection": p.Selection,
			"tint": linearOver(p.Tint, p.Background), "strong tint": linearOver(p.TintStrong, p.Background)}
		for where, bg := range on {
			if c := contrast(p.Text, bg); c < 4.5 {
				t.Errorf("%s: text %.2f:1 on the %s", name, c, where)
			}
		}
		for _, where := range []string{"background", "tint", "strong tint"} {
			if c := contrast(p.WarmText, on[where]); c < 4.5 {
				t.Errorf("%s: warm text %.2f:1 on the %s", name, c, where)
			}
		}
		if c := contrast(p.TextMuted, p.Background); c < 4.5 {
			t.Errorf("%s: muted text %.2f:1", name, c)
		}
		for what, c := range map[string]color.NRGBA{"border": p.Border, "node outline": p.NodeStroke, "active edge": p.EdgeActive, "playhead": p.Playhead, "finding": p.Finding} {
			if r := contrast(c, p.Background); r < 3 {
				t.Errorf("%s: %s %.2f:1", name, what, r)
			}
		}
		if p.Tint.A == 0 || p.TintStrong.A == 0 || p.Divider == p.Background {
			t.Errorf("%s: a tint or the divider doesn't show: %v %v %v", name, p.Tint, p.TintStrong, p.Divider)
		}
		t.Logf("%s: protocols at least %.1f:1, bars %.1f:1, divider %.1f:1", name, least(p.Proto, p.Background), contrast(p.Bars, p.Background), contrast(p.Divider, p.Background))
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

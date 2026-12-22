package ui

import (
	"image"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/key"
)

// helpButton is where the filter field's "?" is in the window: its right end, at 1 px per dp.
func helpButton(h *harness) f32.Point {
	at := h.v.filterBar.at // the field's lower left corner
	return f32.Pt(float32(at.X+filterFieldDp-11), float32(at.Y-14))
}

// The filter cheat sheet (D213(3), #42): F1 in the field, the "?" and the command open it with the
// caret in the field; the first Escape closes it and the next leaves the field; the caret leaving
// the field closes it.
func TestFilterCheatSheet(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
	f := &h.v.filterBar
	state := func(step string, sheet, caret bool) {
		t.Helper()
		h.frame()
		if f.sheet != sheet || f.hasCaret != caret {
			t.Fatalf("%s: sheet %v, caret %v; want %v, %v", step, f.sheet, f.hasCaret, sheet, caret)
		}
	}
	h.press("F", key.ModShortcut)
	h.press(key.NameF1, 0)
	state("F1 in the field", true, true)
	h.press(key.NameEscape, 0)
	state("Escape", false, true)
	h.press(key.NameEscape, 0)
	state("Escape again", false, false)
	h.press(key.NameF1, 0)
	state("F1 outside the field", false, false)

	h.click(helpButton(h), 0)
	state(`"?"`, true, true)
	h.click(helpButton(h), 0)
	state(`"?" again`, false, true)

	h.press(key.NameEscape, 0)
	h.run("Filter cheat sheet")
	state("the command", true, true)
	h.click(f32.Pt(300, 300), 0) // the Graph
	state("a click on a pane", false, false)

	h.press("P", key.ModShortcut|key.ModShift)
	h.typeText("cheat sheet")
	h.press(key.NameReturn, 0)
	state("the command from the command list", true, true)
}

// A click on the cheat sheet does nothing: it stays open and the field keeps the caret (#85). Its
// tag and the "?"'s were zero-size fields, and so one tag.
func TestCheatSheetKeepsItsClicks(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
	f := &h.v.filterBar
	h.run("Filter cheat sheet")
	h.frame()
	h.click(f32.Pt(float32(f.at.X+60), float32(f.at.Y+100)), 0)
	h.frame()
	if !f.sheet || !f.hasCaret || h.v.sel.count() != 0 {
		t.Fatalf("after a click on the sheet: open %v, caret %v, %d selected", f.sheet, f.hasCaret, h.v.sel.count())
	}
}

func TestRenderFilterCheatSheet(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.press("F", key.ModShortcut)
			h.typeFilter("host 10.0.0.1 and port")
			h.press(key.NameF1, 0)
			checkGraphRender(t, "filter_cheat_sheet", p, h.screenshot())
		})
	}
}

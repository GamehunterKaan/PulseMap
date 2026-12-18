package ui

import (
	"image"
	"testing"

	"gioui.org/io/key"
	"gioui.org/io/pointer"
)

func (h *harness) run(title string) {
	h.t.Helper()
	for i := range h.v.commands {
		if h.v.commands[i].title == title {
			if !h.v.commands[i].available() {
				h.t.Fatalf("%q is not available", title)
			}
			h.v.commands[i].run()
			h.frame()
			return
		}
	}
	h.t.Fatalf("no command %q", title)
}

func TestFocusKeys(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	if h.v.focused() != PaneGraph {
		t.Fatalf("first focus %q", h.v.focused())
	}
	h.press(key.NameF6, 0)
	if h.v.focused() != PaneTimeline {
		t.Fatalf("F6: %q", h.v.focused())
	}
	h.press(key.NameF6, key.ModShift)
	h.press(key.NameF6, key.ModShift)
	if h.v.focused() != PaneTimeline {
		t.Fatalf("Shift+F6 twice from Timeline wraps to Timeline: %q", h.v.focused())
	}
	h.press(key.NameTab, key.ModShortcut)
	if h.v.focused() != PaneFlows || h.v.dock.Root.B.Tabs[h.v.dock.Root.B.Active] != PaneFlows {
		t.Fatalf("Ctrl+Tab: %q", h.v.focused())
	}
	h.press(key.NameTab, key.ModShortcut|key.ModShift)
	if h.v.focused() != PaneTimeline {
		t.Fatalf("Ctrl+Shift+Tab: %q", h.v.focused())
	}
	h.press("W", key.ModShortcut)
	if h.v.dock.Open(PaneTimeline) || h.v.focused() == PaneTimeline {
		t.Fatalf("Ctrl+W: %s, focus %q", str(h.v.dock.Root), h.v.focused())
	}
}

// The arrows seek only while the Timeline has focus; Space, Home and End work anywhere.
func TestArrowsGoToTheFocusedPane(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	at := h.v.playhead
	h.press(key.NameRightArrow, 0) // Graph has focus
	if h.v.playhead != at {
		t.Fatal("→ seeked with the Graph focused")
	}
	h.press(key.NameHome, 0)
	if h.v.playhead != h.v.capture.Span().Start {
		t.Fatal("Home didn't rewind from the Graph")
	}
	// A click in the Timeline's content focuses it (the click also seeks there).
	tl := h.v.dockUI.panes[1].r
	x, y := float32(tl.Min.X+tl.Dx()/4), float32(dockTop+tl.Min.Y+tl.Dy()/2)
	h.pointer(pointer.Press, x, y)
	h.pointer(pointer.Release, x, y)
	if h.v.focused() != PaneTimeline {
		t.Fatalf("click focused %q", h.v.focused())
	}
	at = h.v.playhead
	h.press(key.NameRightArrow, 0)
	if h.v.playhead <= at {
		t.Fatal("→ didn't seek with the Timeline focused")
	}
	h.press(key.NameEnd, 0)
	if h.v.playhead != h.v.capture.Span().End {
		t.Fatal("End")
	}
}

// Docking by keyboard: move, resize and reopen, all through commands.
func TestDockingByKeyboard(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.run("Move pane right") // Graph: nothing to its right, so its stack splits
	if got := str(h.v.dock.Root); got != "rows(columns([matrix* lanes] | [graph*]) / [timeline* flows details])" {
		t.Fatal(got)
	}
	h.run("Move pane down") // into the stack below
	if got := str(h.v.dock.Root); got != "rows([matrix* lanes] / [timeline flows details graph*])" {
		t.Fatal(got)
	}
	h.run("Move pane up")
	if got := str(h.v.dock.Root); got != "rows([matrix lanes graph*] / [timeline flows details*])" {
		t.Fatal(got)
	}
	h.run("Grow pane")
	if f := h.v.dock.Root.Frac; f < 0.769 || f > 0.771 {
		t.Fatalf("grow: %v", f)
	}
	h.run("Move pane to next stack")
	h.run("Shrink pane")
	if f := h.v.dock.Root.Frac; f < 0.819 || f > 0.821 {
		t.Fatalf("shrinking a pane in B grows A: %v", f)
	}
	if h.v.focused() != PaneGraph {
		t.Fatalf("focus left the moved pane: %q", h.v.focused())
	}
}

// Every command is reachable from the keyboard: through the command list, which a key opens.
func TestEveryCommandInTheList(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.press("P", key.ModShortcut|key.ModShift)
	listed := map[int]bool{}
	for _, i := range h.v.palette.rows {
		listed[i] = true
	}
	for i, c := range h.v.commands {
		if i > 0 && c.available() && !listed[i] {
			t.Errorf("%q is available but not listed", c.title)
		}
	}
}

func TestRenderFocusRing(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
			h.press(key.NameF6, 0)
			checkGraphRender(t, "focus_timeline", p, h.screenshot())
		})
	}
}

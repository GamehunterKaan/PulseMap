package ui

import (
	"image"
	"image/draw"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// press queues a key press and release and draws the frames that handle them.
func (h *harness) press(name key.Name, mods key.Modifiers) {
	h.r.Queue(key.Event{Name: name, Modifiers: mods, State: key.Press})
	h.frame()
	h.r.Queue(key.Event{Name: name, Modifiers: mods, State: key.Release})
	h.frame()
}

// typeText types s at the end of the command list's search box, which has focus.
func (h *harness) typeText(s string) {
	for _, r := range s {
		n := h.v.palette.editor.Len()
		h.r.Queue(key.EditEvent{Range: key.Range{Start: n, End: n}, Text: string(r)})
		h.frame()
	}
	h.frame()
}

func TestCommandListRunsACommand(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.v.dock.Close(PaneGraph)
	h.frame()
	h.press("P", key.ModShortcut|key.ModShift)
	if !h.v.palette.open {
		t.Fatal("Ctrl+Shift+P didn't open the command list")
	}
	h.typeText("reset lay")
	if got := len(h.v.palette.rows); got != 1 || h.v.commands[h.v.palette.rows[0]].title != "Reset layout" {
		t.Fatalf("rows for %q: %d", h.v.palette.editor.Text(), got)
	}
	h.press(key.NameReturn, 0)
	if h.v.palette.open || !h.v.dock.Open(PaneGraph) {
		t.Fatalf("Enter didn't run Reset layout: open %v, %s", h.v.palette.open, str(h.v.dock.Root))
	}
}

// While the list is open, typed keys go to its search box, not to the window's shortcuts.
func TestCommandListTakesTheKeys(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.press("P", key.ModShortcut|key.ModShift)
	h.press(key.NameSpace, 0)
	h.typeText("show ")
	if h.v.playing {
		t.Fatal("Space toggled playback while the command list was open")
	}
	h.press(key.NameDownArrow, 0)
	h.press(key.NameDownArrow, 0)
	h.press(key.NameUpArrow, 0)
	if h.v.palette.sel != 1 {
		t.Fatalf("selection %d after ↓↓↑", h.v.palette.sel)
	}
	h.press(key.NameEscape, 0)
	if h.v.palette.open {
		t.Fatal("Escape didn't close the command list")
	}
	h.press(key.NameSpace, 0)
	if !h.v.playing {
		t.Fatal("Space doesn't play once the list is closed")
	}
}

// Every command with a shortcut is listed with it, and no two commands share a key.
func TestCommandShortcutsAreUnique(t *testing.T) {
	v := NewView(NewTheme(DarkPalette))
	seen := map[string]string{}
	for _, c := range v.commands {
		// A key may serve one command per pane, as the arrows do (D69): "(Timeline)", "(Graph)".
		scope := ""
		if i := strings.LastIndex(c.title, " ("); i >= 0 {
			scope = c.title[i:]
		}
		for _, f := range c.keys {
			k := shortcutText(f) + scope
			if other, dup := seen[k]; dup && other != c.title { // Return and keypad Enter are one key
				t.Errorf("%s is the key of both %q and %q", k, other, c.title)
			}
			seen[k] = c.title
		}
	}
	for _, k := range []string{"PageDown (Flows)", "Ctrl+Home (Flows)", "Enter (Details)", "Ctrl+Enter (Details)", "Esc"} {
		if seen[k] == "" {
			t.Errorf("no command lists %s", k)
		}
	}
	if seen["Ctrl+O"] != "Open capture…" || seen["Ctrl+Shift+P"] != "Show all commands" {
		t.Fatal(seen)
	}
}

// Opening off the frame: the result arrives on a later frame and wakes the window.
func TestOpenAsync(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(800, 500), 0)
	woke := make(chan struct{}, 1)
	h.v.wake = func() { // the Graph's layout wakes the window too
		select {
		case woke <- struct{}{}:
		default:
		}
	}
	h.v.openAsync("../../testdata/small.pcapng")
	if s, _ := h.v.status(); s != "Opening small.pcapng…" {
		t.Fatal(s)
	}
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("never woke the window")
	}
	h.frame()
	if h.v.capture == nil || h.v.Title() != "small.pcapng — PulseMap" {
		t.Fatalf("capture %v title %q", h.v.capture, h.v.Title())
	}
	h.v.openAsync("../../testdata/missing.pcap")
	for h.v.opening != "" {
		<-woke
		h.frame()
	}
	if s, r := h.v.status(); r != roleWarning || h.v.name != "small.pcapng" {
		t.Fatalf("a failed open should keep the capture and warn: %q", s)
	}
}

// TestRenderCommandList: the list open over the window, searched for "pane", second row chosen;
// and the window with no capture.
func TestRenderCommandListAndNoCapture(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
			h.press("P", key.ModShortcut|key.ModShift)
			h.typeText("pane")
			h.press(key.NameDownArrow, 0)
			checkGraphRender(t, "command_list", p, h.screenshot())

			h = newHarness(t, p, "", image.Pt(800, 500), 0)
			checkRender(t, "no_capture", p, h.screenshot())
		})
	}
}

// Cancelling indexing keeps what was indexed: the bar and panes keep answering.
func TestCancelKeepsIndexed(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.v.cancelled = false
	h.v.cancelIndexing() // indexing is already done: nothing to cancel
	if h.v.cancelled {
		t.Fatal("cancelled a finished capture")
	}
	h.v.capture.Cancel() // what the bar's Cancel does while indexing (D24)
	h.v.cancelled = true
	h.frame()
	if s, _ := h.v.status(); !strings.Contains(s, "490 packets") || !strings.Contains(s, "indexing cancelled") {
		t.Fatalf("status after cancel: %q", s)
	}
	if span := h.v.capture.Span(); span.End <= span.Start || len(h.v.capture.Endpoints()) == 0 {
		t.Fatal("a cancelled capture stopped answering")
	}
}

// An open that never returns (a pipe, a stalled share) doesn't lock the window (#18, 10b): Ctrl+O
// opens another in its place, "Cancel opening" gives up on it, and its late result is dropped
// and its capture closed.
func TestStuckOpen(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	h.v.hooks.pickOpen = func(uintptr) (string, error) { return "../../testdata/small.pcapng", nil }
	stuck := func() int { // what openAsync leaves while its goroutine is blocked
		h.v.opening, h.v.openGen = "pipe", h.v.openGen+1
		return h.v.openGen
	}
	late := func(gen int) *engine.Capture {
		c, err := engine.Open("../../testdata/small.pcap")
		if err != nil {
			t.Fatal(err)
		}
		h.v.opened <- openResult{gen: gen, path: "pipe", c: c}
		h.frame()
		return c
	}
	closed := func(c *engine.Capture) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); len(c.Endpoints()) != 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("a dropped open's capture was never closed")
			}
		}
	}

	g := stuck()
	h.press("O", key.ModShortcut)
	for deadline := time.Now().Add(5 * time.Second); h.v.name != "small.pcapng"; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Ctrl+O was refused while an open was stuck")
		}
		h.frame()
	}
	c := late(g)
	if h.v.name != "small.pcapng" || h.v.capture == c || h.v.opening != "" {
		t.Fatalf("the late open replaced the newer one: %q", h.v.name)
	}
	closed(c)

	g = stuck()
	h.run("Cancel opening")
	if s, _ := h.v.status(); strings.HasPrefix(s, "Opening") {
		t.Fatalf("still %q", s)
	}
	c = late(g)
	if h.v.capture == c {
		t.Fatal("a cancelled open's result was used")
	}
	closed(c)
}

// TestCommandListTakesTheCaret: opening the command list from the filter field draws the field as
// if it never had the caret, on the frame the list opens (#48).
func TestCommandListTakesTheCaret(t *testing.T) {
	field := func(typing bool) *image.RGBA {
		h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
		if typing {
			h.v.filterBar.focusField()
			h.frame()
		}
		h.v.palette.show()
		h.frame()
		img := h.screenshot()
		r := image.Rectangle{Min: h.v.filterBar.at, Max: h.v.filterBar.at.Add(image.Pt(300, barDp))}
		r.Min.Y = 0
		return img.SubImage(r).(*image.RGBA)
	}
	want, got := field(false), field(true)
	if _, bad := compare(atOrigin(got), atOrigin(want)); bad > 0 {
		t.Fatalf("the field differs by %d pixels when the list opens from it: its caret or focus shows behind the list", bad)
	}
}

// atOrigin copies img to an image at the origin, for compare.
func atOrigin(img *image.RGBA) *image.RGBA {
	out := image.NewRGBA(image.Rectangle{Max: img.Bounds().Size()})
	draw.Draw(out, out.Bounds(), img, img.Bounds().Min, draw.Src)
	return out
}

// The command pressed or chosen is the one that runs, or none, though the list changes before the
// button comes up or Enter arrives (#97): an open or indexing finishing takes its command away.
func TestCommandListRunsWhatWasPressed(t *testing.T) {
	open := func() (*harness, func(title string) int) {
		h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
		h.v.opening = "x.pcap" // "Cancel opening" is offered, above "Filter…"
		h.press("P", key.ModShortcut|key.ModShift)
		h.frame()
		return h, func(title string) int {
			for row, i := range h.v.palette.rows {
				if h.v.commands[i].title == title {
					return row
				}
			}
			t.Fatalf("%s isn't listed", title)
			return 0
		}
	}
	h, row := open()
	y := float32(48 + 44 + row("Filter…")*30 + 15)
	h.pointer(pointer.Press, 640, y)
	h.v.opening = "" // the open finished: the rows below move up
	h.frame()
	h.pointer(pointer.Release, 640, y)
	h.frame()
	if h.v.filterBar.sheet {
		t.Fatal(`"Filter…" pressed, "Filter cheat sheet" ran`)
	}

	h, row = open()
	h.v.palette.sel = row("Filter…")
	h.frame()
	h.v.opening = ""
	h.press(key.NameReturn, 0)
	h.frame()
	if h.v.filterBar.sheet || !h.v.filterBar.hasCaret || h.v.palette.open {
		t.Fatalf(`Enter on "Filter…": cheat sheet %v, caret %v`, h.v.filterBar.sheet, h.v.filterBar.hasCaret)
	}

	h, row = open()
	h.v.palette.sel = row("Cancel opening")
	h.frame()
	h.v.opening = ""
	h.press(key.NameReturn, 0)
	h.frame()
	if !h.v.palette.open || h.v.filterBar.hasCaret || h.v.filterBar.sheet {
		t.Fatal("Enter on a command that has gone ran another")
	}
}

// The next open says "Opening x…", not why the one before it failed (#97).
func TestOpeningAfterAFailedOpen(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 640), 0)
	h.v.Open("nope.pcap")
	if s, _ := h.v.status(); !strings.HasPrefix(s, "Couldn't open nope.pcap") {
		t.Fatal(s)
	}
	h.v.openAsync("../../testdata/small.pcapng")
	if s, _ := h.v.status(); s != "Opening small.pcapng…" {
		t.Error(s)
	}
	eventually(t, "never opened", func() bool { h.frame(); return h.v.name == "small.pcapng" })
}

// "Filter cheat sheet" needs a capture, as the field it opens under does (#97): before one it isn't
// offered, rather than opening once a capture does.
func TestCheatSheetNeedsACapture(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(1280, 640), 0)
	for i := range h.v.commands {
		if c := &h.v.commands[i]; c.title == "Filter cheat sheet" && c.available() {
			t.Fatal("offered with no capture open")
		}
	}
}

// An open capture's path doesn't depend on the working folder, which a file dialog changes while it
// is open (#97): one given relative on the command line still exports.
func TestRelativePathOutlivesTheWorkingFolder(t *testing.T) {
	b, err := os.ReadFile("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("here.pcap", b, 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h.v.openAsync("here.pcap")
	eventually(t, "never opened", func() bool { h.frame(); return h.v.capture != nil && h.v.capture.Progress().Done })
	t.Chdir(t.TempDir())
	dst := filepath.Join(t.TempDir(), "out.pcap")
	h.v.hooks.pickSave = func(uintptr, string) (string, error) { return dst, nil }
	h.run("Export shown packets…")
	h.waitExport()
	if n := h.v.capture.Stats().IP; packetsIn(t, dst) != n {
		t.Fatalf("exported %d of %d packets: %q", packetsIn(t, dst), n, h.v.notice.text)
	}
}

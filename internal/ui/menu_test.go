package ui

import (
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"slices"
	"strings"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/io/transfer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// rightClick presses and releases the secondary button at pt.
func (h *harness) rightClick(pt f32.Point) {
	h.r.Queue(pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonSecondary, Position: pt})
	h.frame()
	h.r.Queue(pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: pt})
	h.frame()
	h.frame()
}

// titles are the entries as the tests name them: "✓ " before a ticked one (a choice taken, a
// checklist item on), four spaces before one with its mark's room and no tick.
func (m *contextMenu) titles() (out []string) {
	for _, e := range m.entries {
		switch e.mark {
		case markTick, markBoxOn:
			out = append(out, "✓ "+e.title)
		case markBlank, markBoxOff:
			out = append(out, "    "+e.title)
		default:
			out = append(out, e.title)
		}
	}
	return out
}

// checkMarks reads the open menu's marks off a headless render: a ticked one has the tick's ink
// inside its box, an unticked one none, and a checklist box shows its frame either way (#28: the
// tick once came out as the font's empty box).
func checkMarks(t *testing.T, h *harness) {
	t.Helper()
	img := h.screenshot()
	th := h.v.th
	near := func(c color.RGBA, w color.NRGBA) bool {
		d := func(a, b uint8) int { return max(int(a)-int(b), int(b)-int(a)) }
		return d(c.R, w.R) < 48 && d(c.G, w.G) < 48 && d(c.B, w.B) < 48
	}
	for i, e := range h.v.menu.entries {
		if e.mark == markNone {
			continue
		}
		r := h.v.menu.markAt[i]
		ink, frame := 0, 0
		for y := r.Min.Y; y < r.Max.Y; y++ {
			for x := r.Min.X; x < r.Max.X; x++ {
				c := img.RGBAAt(x, y)
				in := x > r.Min.X+1 && x < r.Max.X-2 && y > r.Min.Y+1 && y < r.Max.Y-2
				if in && near(c, th.Text) {
					ink++
				}
				if !in && near(c, th.TextMuted) {
					frame++
				}
			}
		}
		ticked := e.mark == markTick || e.mark == markBoxOn
		boxed := e.mark == markBoxOn || e.mark == markBoxOff
		if ticked != (ink >= 4) || boxed != (frame >= 2*r.Dx()) {
			t.Fatalf("%q (mark %d): %d tick pixels and %d frame pixels in %v", e.title, e.mark, ink, frame, r)
		}
	}
}

// chooseEntry runs the menu entry title as the keyboard would: ↓ to it, then Enter.
func (h *harness) chooseEntry(title string) {
	h.t.Helper()
	i := slices.Index(h.v.menu.titles(), title)
	if i < 0 {
		h.t.Fatalf("no %q in the menu %v", title, h.v.menu.titles())
	}
	for n := 0; h.v.menu.sel != i; n++ {
		if n > len(h.v.menu.entries) {
			h.t.Fatalf("↓ never reached %q: at %d, menu open %v", title, h.v.menu.sel, h.v.menu.open)
		}
		h.press(key.NameDownArrow, 0)
	}
	h.press(key.NameReturn, 0)
}

// The menu on a Details item (D141): a right-click selects an unselected item first, the menu
// opens at the pointer with the selection's commands and Copy, Escape closes it without
// touching the selection, and an item already selected keeps the whole selection.
func TestMenuOnItem(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	ep := uint32(h.v.totals().endpoints[0].Endpoint)
	h.v.selectOnly(selEndpoints, ep)
	h.frame()
	items := p.items()
	if len(items) < 2 {
		t.Fatal("too few busiest conversations")
	}
	// at is where conversation id's line is in Details as it stands; selecting changes what it lists.
	at := func(id uint32) f32.Point {
		t.Helper()
		h.frame()
		i := slices.IndexFunc(p.doc.lines, func(l detailLine) bool { return l.kind == selConversations && l.id == id })
		if i < 0 {
			t.Fatalf("conversation %d isn't listed", id)
		}
		return detailsLineAt(t, h, p, i)
	}
	pt := at(items[0].id)
	h.rightClick(pt)
	if !h.v.menu.open || h.v.menu.at != pt.Round() {
		t.Fatalf("menu open %v at %v, want %v", h.v.menu.open, h.v.menu.at, pt.Round())
	}
	if h.v.sel.kind != selConversations || h.v.sel.count() != 1 || !h.v.sel.has(selConversations, items[0].id) {
		t.Fatal("the right-clicked item wasn't selected first")
	}
	if h.v.focused() != PaneDetails {
		t.Error("the pane didn't take focus")
	}
	want := []string{"Filter to selection", "Exclude from filter", "Export selected packets…", "Export without decryption secrets…", "Open in Wireshark", "Copy"}
	if got := h.v.menu.titles(); !slices.Equal(got, want) {
		t.Fatalf("entries %v, want %v", got, want)
	}
	for _, title := range want[:len(want)-1] {
		if !slices.ContainsFunc(h.v.commands, func(c command) bool { return c.title == title }) {
			t.Errorf("%q isn't in the command list", title)
		}
	}
	h.press(key.NameEscape, 0)
	if h.v.menu.open || h.v.sel.count() != 1 {
		t.Fatalf("Escape: menu open %v, %d selected", h.v.menu.open, h.v.sel.count())
	}

	// Copy: the conversation's two addresses.
	h.v.selectOnly(selEndpoints, ep)
	h.rightClick(at(items[0].id))
	h.chooseEntry("Copy")
	convs, eps := h.v.capture.Conversations(), h.v.capture.Endpoints()
	c := convs[items[0].id]
	if _, got, ok := h.r.WriteClipboard(); !ok || string(got) != eps[c.A].Addr.String()+" ↔ "+eps[c.B].Addr.String() {
		t.Errorf("Copy wrote %q", got)
	}

	// Two selected: right-clicking one of them keeps both.
	h.v.selectOnly(selConversations, items[0].id, items[1].id)
	h.rightClick(at(items[0].id))
	if h.v.sel.count() != 2 {
		t.Errorf("a right-click on a selected item left %d selected", h.v.sel.count())
	}
	h.press(key.NameEscape, 0)

	// Over a line that isn't an item: no menu.
	h.rightClick(detailsLineAt(t, h, p, 0))
	if h.v.menu.open {
		t.Error("a menu over a heading")
	}

	// An entry runs its command: Filter to selection.
	h.v.selectOnly(selEndpoints, ep)
	h.rightClick(at(items[0].id))
	h.chooseEntry("Filter to selection")
	if h.v.menu.open || h.v.filter == nil {
		t.Fatalf("the entry didn't run: menu %v, filter %v", h.v.menu.open, h.v.filter)
	}
}

// Shift+F10 and the Menu key open the menu for the focused pane's item, below its line; with
// nothing under the cursor they do nothing.
func TestMenuFromKeyboard(t *testing.T) {
	h, p := openDetails(t, DarkPalette, image.Pt(1000, 800))
	h.v.focus = PaneDetails
	h.press(key.NameF10, key.ModShift)
	if h.v.menu.open {
		t.Fatal("a menu with no item under the cursor")
	}
	h.v.selectOnly(selEndpoints, uint32(h.v.totals().endpoints[0].Endpoint))
	h.frame()
	h.press(key.NameDownArrow, 0) // the cursor to the first item
	below := detailsLineAt(t, h, p, p.cursor)
	h.press(key.NameF10, key.ModShift)
	if !h.v.menu.open || h.v.sel.kind != selConversations {
		t.Fatalf("Shift+F10: menu %v, selection kind %v", h.v.menu.open, h.v.sel.kind)
	}
	if at := h.v.menu.at; at.Y <= int(below.Y) || at.Y > int(below.Y)+int(detailsRowH) {
		t.Errorf("opened at %v, want just below line %v", at, below)
	}
	h.press(key.NameEscape, 0)
	h.v.selectOnly(selEndpoints, uint32(h.v.totals().endpoints[0].Endpoint)) // Details lists items again
	h.frame()
	h.press(key.NameDownArrow, 0)
	h.v.menuKey.Store(true) // what the Menu key's window message does (app_windows.go)
	h.frame()
	if !h.v.menu.open {
		t.Fatal("the Menu key didn't open the menu")
	}
}

// The menu stays in the window: moved left of, or above, a point near the edge.
func TestMenuPlace(t *testing.T) {
	m := contextMenu{at: image.Pt(990, 790)}
	r := m.place(image.Pt(1000, 800), image.Pt(260, 140))
	if !r.In(image.Rect(0, 0, 1000, 800)) || r.Max.Y != 790 {
		t.Fatalf("placed at %v", r)
	}
	m.at = image.Pt(10, 10)
	if r := m.place(image.Pt(1000, 800), image.Pt(260, 140)); r.Min != m.at {
		t.Fatalf("placed at %v", r)
	}
}

// A press on an entry that is off, or on the menu's edge, leaves it open; one outside closes it (#78).
func TestMenuPressInside(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	h.v.menu.show(image.Pt(300, 200), []menuEntry{{title: "off"}, {title: "on", enabled: true, run: func() {}}})
	h.frame()
	h.frame()
	for _, pt := range []f32.Point{{X: 340, Y: 200 + menuPadDp + menuRowDp/2}, {X: 340, Y: 201}} {
		h.click(pt, 0)
		if !h.v.menu.open {
			t.Fatalf("a click at %v, inside, closed the menu", pt)
		}
	}
	h.click(f32.Pt(290, 210), 0)
	if h.v.menu.open {
		t.Fatal("a click outside left the menu open")
	}
}

// A menu with more entries than the window has room for stays in it and scrolls: the wheel shows the
// last entries, a click runs the one under the pointer, and ↑ ↓ bring the chosen one into view (#77).
func TestMenuTallerThanWindow(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			size := image.Pt(1000, 400)
			h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
			m := &h.v.menu
			ran := -1
			entries := make([]menuEntry, 48)
			for i := range entries {
				entries[i] = menuEntry{title: fmt.Sprint("Entry ", i), mark: markBoxOn, enabled: true, run: func() { ran = i }}
			}
			inView := func(i int) bool { return !m.markAt[i].Empty() && m.markAt[i].In(image.Rectangle{Max: size}) }
			open := func() {
				m.show(image.Pt(300, 200), entries)
				h.frame()
				h.frame()
			}
			open()
			if !inView(0) || inView(47) || m.shown != 15 {
				t.Fatalf("opened: entry 0 at %v, 47 at %v, %d shown", m.markAt[0], m.markAt[47], m.shown)
			}
			checkGraphRender(t, "menu_tall", pal, h.screenshot())
			h.scroll(f32.Pt(340, 200), -100)
			if inView(0) || !inView(47) || !m.open {
				t.Fatalf("scrolled to the end: entry 0 at %v, 47 at %v, open %v", m.markAt[0], m.markAt[47], m.open)
			}
			at := m.markAt[46].Min
			h.click(f32.Pt(float32(at.X+40), float32(at.Y)), 0)
			if ran != 46 || m.open {
				t.Fatalf("a click on entry 46 ran %d, open %v", ran, m.open)
			}
			open()
			for i := range 20 {
				h.press(key.NameDownArrow, 0)
				if m.sel != i || !inView(i) {
					t.Fatalf("↓ %d times: entry %d chosen, at %v", i+1, m.sel, m.markAt[i])
				}
			}
			open()
			h.press(key.NameUpArrow, 0)
			if m.sel != 47 || !inView(47) {
				t.Fatalf("↑ from none: entry %d chosen", m.sel)
			}
		})
	}
}

// Exclude from filter (D141(5)) appends `and not …` for the selection to the filter in effect,
// leaving exactly the others' packets; it says so when the terms don't fit.
func TestExcludeFromFilter(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	sum := func() (n int64) {
		for _, f := range h.v.totals().flows {
			n += f.Packets
		}
		return n
	}
	convPackets := func(id uint32) (n int64) {
		for _, f := range h.v.totals().flows {
			if h.v.capture.Flows()[f.Flow].Conv == engine.ConversationID(id) {
				n += f.Packets
			}
		}
		return n
	}
	h.v.filterBar.setText("udp or tcp")
	h.v.applyFilter()
	h.waitFilter()
	before := sum()
	conv := uint32(h.v.totals().convs[0].Conv)
	gone := convPackets(conv)
	h.v.selectOnly(selConversations, conv)
	h.run("Exclude from filter")
	h.waitFilter()
	want := "(udp or tcp) and not (host " // the filter's or kept apart from the and
	if got := h.v.filter.String(); !strings.HasPrefix(got, want) {
		t.Fatalf("filter %q", got)
	}
	if got := sum(); got != before-gone || gone == 0 {
		t.Fatalf("%d packets shown, want %d - %d", got, before, gone)
	}

	// Without a filter: just the not.
	h.v.clearFilter()
	h.v.selectOnly(selConversations, conv)
	h.run("Exclude from filter")
	if got := h.v.filter.String(); !strings.HasPrefix(got, "not (host ") {
		t.Fatalf("filter %q", got)
	}

	// The filter's terms count too: four flows fill 32, so with a filter they don't fit.
	h.v.filterBar.setText("udp")
	h.v.applyFilter()
	var flows []uint32
	for _, f := range h.v.capture.Flows() {
		if f.APort != 0 && len(flows) < 4 {
			flows = append(flows, uint32(f.ID))
		}
	}
	h.v.selectOnly(selFlows, flows...)
	h.run("Exclude from filter")
	if h.v.filter.String() != "udp" || !strings.Contains(h.v.filterBar.note, "more than 32 terms") {
		t.Fatalf("filter %q, note %q", h.v.filter.String(), h.v.filterBar.note)
	}
}

// The filter field's menu (D141(4)): a right-click keeps the field's selection; Cut and Copy
// need one; Paste inserts the clipboard.
func TestFieldMenu(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	f := &h.v.filterBar
	h.press("F", key.ModShortcut)
	h.typeFilter("udp port 53")
	field := f32.Pt(float32(f.at.X+40), float32(f.at.Y)/2)
	h.rightClick(field)
	if !h.v.menu.open || !slices.Equal(h.v.menu.titles(), []string{"Cut", "Copy", "Paste"}) {
		t.Fatalf("menu %v %v", h.v.menu.open, h.v.menu.titles())
	}
	if h.v.menu.entries[0].enabled || h.v.menu.entries[1].enabled {
		t.Error("Cut and Copy offered with nothing selected")
	}
	h.press(key.NameEscape, 0)

	f.editor.SetCaret(len("udp "), len("udp port 53"))
	h.rightClick(field)
	if f.editor.SelectedText() != "port 53" || !h.v.menu.entries[0].enabled {
		t.Fatalf("the right-click lost the selection: %q", f.editor.SelectedText())
	}
	h.chooseEntry("Cut")
	if _, got, _ := h.r.WriteClipboard(); string(got) != "port 53" || f.editor.Text() != "udp " {
		t.Fatalf("Cut: clipboard %q, field %q", got, f.editor.Text())
	}
	h.frame()
	if !f.hasCaret {
		t.Error("the caret didn't return to the field")
	}

	h.rightClick(field)
	h.chooseEntry("Paste")
	h.frame()
	if !h.r.ClipboardRequested() {
		t.Fatal("Paste didn't ask for the clipboard")
	}
	h.r.Queue(transfer.DataEvent{Type: "application/text", Open: func() io.ReadCloser { return io.NopCloser(strings.NewReader("host 10.0.0.1")) }})
	h.frame()
	if got := f.editor.Text(); got != "udp host 10.0.0.1" {
		t.Fatalf("Paste: field %q", got)
	}

	// Shift+F10 in the field opens its menu under it.
	h.press(key.NameF10, key.ModShift)
	if !h.v.menu.open || h.v.menu.titles()[0] != "Cut" || h.v.menu.at != f.at {
		t.Fatalf("Shift+F10 in the field: %v at %v", h.v.menu.titles(), h.v.menu.at)
	}
}

func TestItemCopyText(t *testing.T) {
	c, err := engine.Open("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	for _, f := range c.Flows() {
		got := itemCopyText(c, selFlows, uint32(f.ID))
		a, b := c.Endpoints()[f.A].Addr, c.Endpoints()[f.B].Addr
		switch {
		case f.APort == 0 && f.BPort == 0:
			if !strings.HasSuffix(got, a.String()+" ↔ "+b.String()) {
				t.Fatalf("portless flow: %q", got)
			}
		case a.Is6() && !strings.Contains(got, "["+a.String()+"]:"):
			t.Fatalf("IPv6 flow: %q", got)
		}
	}
}

// Headless render checks, dark and light: a Details item's menu at the pointer, and the filter
// field's with Cut and Copy unavailable.
func TestRenderMenus(t *testing.T) {
	for _, pal := range palettes {
		t.Run(pal.Name, func(t *testing.T) {
			h, p := openDetails(t, pal, image.Pt(1000, 640))
			h.v.selectOnly(selEndpoints, uint32(h.v.totals().endpoints[0].Endpoint))
			h.frame()
			i := slices.IndexFunc(p.doc.lines, func(l detailLine) bool { return l.kind == selConversations })
			h.rightClick(detailsLineAt(t, h, p, i))
			h.press(key.NameDownArrow, 0)
			checkGraphRender(t, "menu_item", pal, h.screenshot())
			h.press(key.NameEscape, 0)
			h.v.filterBar.setText("udp")
			h.rightClick(f32.Pt(float32(h.v.filterBar.at.X+40), float32(h.v.filterBar.at.Y)/2))
			checkGraphRender(t, "menu_field", pal, h.screenshot())
		})
	}
}

// contrast is WCAG 2's contrast ratio between two opaque colours.
func contrast(a, b color.NRGBA) float64 {
	lum := func(c color.NRGBA) float64 {
		ch := func(v uint8) float64 {
			x := float64(v) / 255
			if x <= 0.03928 {
				return x / 12.92
			}
			return math.Pow((x+0.055)/1.055, 2.4)
		}
		return 0.2126*ch(c.R) + 0.7152*ch(c.G) + 0.0722*ch(c.B)
	}
	la, lb := lum(a)+0.05, lum(b)+0.05
	return max(la, lb) / min(la, lb)
}

// Selected text in a text field stands out (#19's hand check): the selection is 3:1 against the
// field (WCAG's non-text contrast), the text on it 4.5:1, and the field draws it in that colour.
func TestFieldSelectionVisible(t *testing.T) {
	for _, pal := range palettes {
		t.Run(pal.Name, func(t *testing.T) {
			if c := contrast(pal.Selection, pal.Background); c < 3 {
				t.Errorf("selection against the field %.2f:1, want 3:1", c)
			}
			if c := contrast(pal.Text, pal.Selection); c < 4.5 {
				t.Errorf("text on the selection %.2f:1, want 4.5:1", c)
			}
			h := newHarness(t, pal, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			f := &h.v.filterBar
			h.press("F", key.ModShortcut)
			h.typeFilter("udp port 53")
			f.editor.SetCaret(len("udp "), len("udp port 53"))
			h.frame()
			img := h.screenshot()
			n := 0
			for y := 0; y < f.at.Y; y++ {
				for x := f.at.X; x < f.at.X+300; x++ {
					if c := img.RGBAAt(x, y); c.R == pal.Selection.R && c.G == pal.Selection.G && c.B == pal.Selection.B {
						n++
					}
				}
			}
			if n < 200 {
				t.Errorf("%d pixels of the selection colour in the field", n)
			}
			checkGraphRender(t, "filter_selection", pal, img)
		})
	}
}

package ui

import (
	"image"
	"image/color"
	"io"
	"math"
	"net/netip"
	"strings"

	"gioui.org/f32"
	"gioui.org/io/clipboard"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Right-click menus (D141): a menu lists the commands that apply to the item under the pointer,
// every one of them also in the command list (D42), plus Copy for the item's text. Shift+F10 and
// the Menu key open it for the focused item; Escape or a press outside closes it.

// menuItem is what a right-click or Shift+F10 is on.
type menuItem struct {
	kind selKind  // selEndpoints, selConversations or selFlows
	ids  []uint32 // several for a subnet name or a Matrix label: its endpoints
	text string   // what the menu's Copy puts on the clipboard
	// frames: with no ids, it still has packets to export, a MAC finding's ARP frames (D191(1)),
	// so the window's selection commands are listed too
	frames bool
}

// menuer is a pane with items a right-click menu can name. The View does the rest: it selects
// the item first unless it is all selected already, focuses the pane and opens the menu.
type menuer interface {
	// menuAt is the item at p, pane-local, as the last frame drew it; false over nothing.
	menuAt(p image.Point) (menuItem, bool)
	// menuFocused is the item under the pane's keyboard cursor and where to open the menu,
	// pane-local.
	menuFocused() (menuItem, image.Point, bool)
}

// itemCopyText is what Copy puts on the clipboard for an item (D141(2)): an endpoint's address,
// a conversation's two, a flow's protocol and ends with their ports.
func itemCopyText(c *engine.Capture, k selKind, id uint32) string {
	switch k {
	case selEndpoints:
		if eps := c.Endpoints(); int(id) < len(eps) {
			return eps[id].Addr.String()
		}
	case selConversations:
		eps, convs := c.Endpoints(), c.Conversations()
		if int(id) < len(convs) {
			return eps[convs[id].A].Addr.String() + " ↔ " + eps[convs[id].B].Addr.String()
		}
	case selFlows:
		eps, flows := c.Endpoints(), c.Flows()
		if int(id) >= len(flows) {
			return ""
		}
		f := flows[id]
		a, b := eps[f.A].Addr, eps[f.B].Addr
		if f.APort == 0 && f.BPort == 0 {
			return protoText(f) + " " + a.String() + " ↔ " + b.String()
		}
		return protoText(f) + " " + netip.AddrPortFrom(a, f.APort).String() + " ↔ " + netip.AddrPortFrom(b, f.BPort).String()
	}
	return ""
}

// menuEntry is one line of a menu.
type menuEntry struct {
	title, keys string
	run         func()
	enabled     bool
	mark        menuMark
}

// menuMark is what an entry shows before its title, drawn as shapes: the UI font has no tick.
type menuMark uint8

const (
	markNone   menuMark = iota // no room kept
	markBlank                  // room kept: a choice not taken
	markTick                   // a tick: the choice taken
	markBoxOff                 // an empty box: a checklist item off
	markBoxOn                  // a ticked box: a checklist item on
)

type contextMenu struct {
	open    bool
	at      image.Point // where it was asked for, in the window
	entries []menuEntry
	sel     int               // the entry ↑ ↓ choose; -1: none
	top     int               // the first entry shown, in a window too low for them all (#77)
	shown   int               // entries that fit, last frame
	markAt  []image.Rectangle // each entry's mark, in the window, last frame; empty when not shown (tests)
	clicks  []widget.Clickable
	focus   bool // take the keys on the next frame
	wheel   wheelSteps
	keys    byte // event tags, not struct{}: those share one address (#78)
	scrim   byte
	panel   byte
}

func (m *contextMenu) show(at image.Point, entries []menuEntry) {
	*m = contextMenu{open: true, at: at, entries: entries, sel: -1, focus: true, clicks: m.clicks}
}

// openItemMenu opens the menu for item in pane k at the window point at.
// An item that selects nothing (a finding with no subject) still has its pane's commands and Copy,
// and the window's selection commands only if it has frames to export.
func (v *View) openItemMenu(k PaneKind, item menuItem, at image.Point) {
	if len(item.ids) == 0 && item.text == "" {
		return
	}
	all := true
	for _, id := range item.ids {
		all = all && v.sel.has(item.kind, id)
	}
	if !all { // as Windows Explorer does: the menu is for what was right-clicked
		v.selectOnly(item.kind, item.ids...)
	}
	v.focus = k
	var entries []menuEntry
	passes := []PaneKind{k, ""} // the pane's own first, then the window's
	if len(item.ids) == 0 && !item.frames {
		passes = passes[:1]
	}
	for _, pass := range passes {
		for i := range v.commands {
			c := &v.commands[i]
			if c.onSelection && c.pane == pass && c.available() {
				entries = append(entries, menuEntry{title: c.title, keys: commandKeys(c), run: c.run, enabled: true})
			}
		}
	}
	text := item.text
	entries = append(entries, menuEntry{title: "Copy", run: func() { v.toClipboard = &text }, enabled: text != ""})
	v.menu.show(at, entries)
}

// paneMenu opens a menu of entries at the point at in pane k (a pane's own drop-down menus).
func (v *View) paneMenu(k PaneKind, at image.Point, entries []menuEntry) {
	for _, r := range v.dockUI.panes {
		if r.kind == k {
			v.menu.show(r.r.Min.Add(at).Add(image.Pt(0, v.barH)), entries)
			return
		}
	}
}

// openFocusedMenu opens the menu for what has the keyboard (Shift+F10, the Menu key): the filter
// field when it has the caret, else the focused pane's item.
func (v *View) openFocusedMenu(typing bool) {
	if typing && v.filterBar.hasCaret {
		v.openFieldMenu(v.filterBar.at)
		return
	}
	k := v.focused()
	m, ok := v.panes[k].(menuer)
	if !ok || v.capture == nil {
		return
	}
	item, p, ok := m.menuFocused()
	if !ok {
		return
	}
	for _, r := range v.dockUI.panes {
		if r.kind == k {
			v.openItemMenu(k, item, r.r.Min.Add(p).Add(image.Pt(0, v.barH)))
			return
		}
	}
}

// openFieldMenu opens the filter field's menu: Cut, Copy and Paste (D141(4)).
func (v *View) openFieldMenu(at image.Point) {
	f := &v.filterBar
	sel := f.editor.SelectionLen() > 0
	v.menu.show(at, []menuEntry{
		{title: "Cut", keys: "Ctrl+X", enabled: sel, run: func() {
			s := f.editor.SelectedText()
			v.toClipboard = &s
			f.editor.Delete(1)
			f.focusField()
		}},
		{title: "Copy", keys: "Ctrl+C", enabled: sel, run: func() {
			s := f.editor.SelectedText()
			v.toClipboard = &s
			f.focusField()
		}},
		{title: "Paste", keys: "Ctrl+V", enabled: true, run: func() {
			v.pasteToField = true
			f.focusField()
		}},
	})
}

// commandKeys is a command's first shortcut as the command list writes it, or "".
func commandKeys(c *command) string {
	if len(c.keys) == 0 {
		return ""
	}
	return shortcutText(c.keys[0])
}

// moveSel moves the chosen entry by d, skipping disabled ones, and shows it.
func (m *contextMenu) moveSel(d int) {
	n := len(m.entries)
	i := m.sel
	if i < 0 && d < 0 {
		i = n
	}
	for range n {
		i = (i + d + n) % n
		if m.entries[i].enabled {
			m.sel = i
			m.top = max(min(m.top, i), i-m.shown+1)
			return
		}
	}
}

func (m *contextMenu) run(i int) {
	m.open = false
	if i >= 0 && i < len(m.entries) && m.entries[i].enabled {
		sel, top := m.sel, m.top
		m.entries[i].run()
		if m.open { // a checklist, shown again: it keeps its place
			m.sel, m.top = sel, top
		}
	}
}

const (
	menuWidthDp = 260
	menuRowDp   = 26
	menuPadDp   = 4 // over the first entry and under the last
)

// Layout draws the open menu over the window and handles its input.
func (m *contextMenu) Layout(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	w, rowH, pad := gtx.Dp(menuWidthDp), gtx.Dp(menuRowDp), gtx.Dp(menuPadDp)
	m.shown = max(min(len(m.entries), (size.Y-2*pad)/rowH), 1)
	if m.focus {
		gtx.Execute(key.FocusCmd{Tag: &m.keys})
		m.focus = false
	}
	for {
		ev, ok := gtx.Event(
			key.FocusFilter{Target: &m.keys},
			key.Filter{Focus: &m.keys, Name: key.NameUpArrow},
			key.Filter{Focus: &m.keys, Name: key.NameDownArrow},
			key.Filter{Focus: &m.keys, Name: key.NameReturn},
			key.Filter{Focus: &m.keys, Name: key.NameEnter},
			key.Filter{Name: key.NameEscape},
		)
		if !ok {
			break
		}
		e, ok := ev.(key.Event)
		if !ok || e.State != key.Press {
			continue
		}
		switch e.Name {
		case key.NameUpArrow:
			m.moveSel(-1)
		case key.NameDownArrow:
			m.moveSel(+1)
		case key.NameReturn, key.NameEnter:
			m.run(m.sel)
			return
		case key.NameEscape:
			m.open = false
			return
		}
	}
	for len(m.clicks) < len(m.entries) {
		m.clicks = append(m.clicks, widget.Clickable{})
	}
	for i := range m.entries {
		if m.clicks[i].Clicked(gtx) {
			m.run(i)
			return
		}
	}

	// A press anywhere outside closes it, as Windows' menus do.
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, &m.scrim)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &m.scrim, Kinds: pointer.Press})
		if !ok {
			break
		}
		if _, ok := ev.(pointer.Event); ok {
			m.open = false
			return
		}
	}

	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &m.panel, Kinds: pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32}})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok {
			m.top += m.wheel.add(e.Scroll.Y, tableWheel)
		}
	}
	m.top = max(min(m.top, len(m.entries)-m.shown), 0)

	r := m.place(size, image.Pt(w, m.shown*rowH+2*pad))
	fillRect(gtx.Ops, r, th.Surface)
	frame(gtx.Ops, r, gtx.Dp(1), th.Divider)
	area = clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &m.panel) // its own presses don't reach the scrim
	event.Op(gtx.Ops, &m.keys)  // the keys' target while it is open
	off := op.Offset(r.Min.Add(image.Pt(0, pad))).Push(gtx.Ops)
	m.markAt = m.markAt[:0]
	for i, e := range m.entries {
		if i < m.top || i >= m.top+m.shown {
			m.markAt = append(m.markAt, image.Rectangle{})
			continue
		}
		y := (i - m.top) * rowH
		at := r.Min.Add(image.Pt(gtx.Dp(12), pad+y+(rowH-gtx.Dp(menuMarkDp))/2))
		m.markAt = append(m.markAt, image.Rectangle{Min: at, Max: at.Add(image.Pt(gtx.Dp(menuMarkDp), gtx.Dp(menuMarkDp)))})
		row := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
		rg := gtx
		rg.Constraints = layout.Exact(image.Pt(w, rowH))
		m.row(rg, th, i, e)
		row.Pop()
	}
	off.Pop()
	if n := len(m.entries); n > m.shown { // where the entries shown are among them all
		h := m.shown * rowH
		a, b := h*m.top/n, h*(m.top+m.shown)/n
		fillRect(gtx.Ops, image.Rect(r.Max.X-gtx.Dp(5), r.Min.Y+pad+a, r.Max.X-gtx.Dp(1), r.Min.Y+pad+b), th.TextMuted)
	}
	area.Pop()
}

// place puts the menu at the point asked for, moved left or above it when it would leave the
// window.
func (m *contextMenu) place(win, size image.Point) image.Rectangle {
	p := m.at
	if p.X+size.X > win.X {
		p.X = max(win.X-size.X, 0)
	}
	if p.Y+size.Y > win.Y {
		p.Y = max(m.at.Y-size.Y, 0)
	}
	return image.Rectangle{Min: p, Max: p.Add(size)}
}

func (m *contextMenu) row(gtx layout.Context, th *Theme, i int, e menuEntry) {
	draw := func(gtx layout.Context) layout.Dimensions {
		size := gtx.Constraints.Max
		if e.enabled && (i == m.sel || m.clicks[i].Hovered()) {
			fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Divider)
		}
		color := th.Text
		if !e.enabled {
			color = th.TextMuted
		}
		left := unit.Dp(12)
		if e.mark != markNone {
			box := image.Rectangle{Min: image.Pt(gtx.Dp(12), (size.Y-gtx.Dp(menuMarkDp))/2)}
			box.Max = box.Min.Add(image.Pt(gtx.Dp(menuMarkDp), gtx.Dp(menuMarkDp)))
			drawMark(gtx, box, e.mark, color, th.TextMuted)
			left += menuMarkDp + 8
		}
		layout.Inset{Left: left, Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					l := material.Label(th.M, unit.Sp(13), e.title)
					l.Color, l.MaxLines = color, 1
					return layout.W.Layout(gtx, l.Layout)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					if e.keys == "" {
						return layout.Dimensions{}
					}
					l := material.Label(th.M, unit.Sp(12), e.keys)
					l.Color = th.TextMuted
					return layout.E.Layout(gtx, l.Layout)
				}),
			)
		})
		return layout.Dimensions{Size: size}
	}
	if !e.enabled {
		draw(gtx)
		return
	}
	m.clicks[i].Layout(gtx, draw)
}

// menuMarkDp is a mark's box.
const menuMarkDp = 12

// drawMark draws m in box: a tick in c, or a box in muted with a tick in c when on.
func drawMark(gtx layout.Context, box image.Rectangle, m menuMark, c, muted color.NRGBA) {
	tick := func() {
		w, x, y := float32(box.Dx()), float32(box.Min.X), float32(box.Min.Y)
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(f32.Pt(x+0.18*w, y+0.52*w))
		p.LineTo(f32.Pt(x+0.42*w, y+0.76*w))
		p.LineTo(f32.Pt(x+0.84*w, y+0.26*w))
		st := clip.Stroke{Path: p.End(), Width: max(float32(gtx.Dp(1.75)), 1.5)}.Op().Push(gtx.Ops)
		paint.ColorOp{Color: c}.Add(gtx.Ops)
		paint.PaintOp{}.Add(gtx.Ops)
		st.Pop()
	}
	switch m {
	case markTick:
		tick()
	case markBoxOff:
		frame(gtx.Ops, box, max(gtx.Dp(1), 1), muted)
	case markBoxOn:
		frame(gtx.Ops, box, max(gtx.Dp(1), 1), muted)
		tick()
	}
}

// flushClipboard carries out what a menu entry or a pane's Copy asked of the clipboard, which needs
// a frame's context. The last asked for wins.
func (v *View) flushClipboard(gtx layout.Context) {
	flows := v.panes[PaneFlows].(*Flows)
	if v.toClipboard != nil {
		flows.copied = nil // asked for before this: it would overwrite it
	} else {
		select {
		case s := <-flows.copied:
			v.toClipboard, flows.copied = &s, nil
		default:
		}
	}
	if v.toClipboard != nil {
		gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(*v.toClipboard))})
		v.toClipboard = nil
	}
	if v.pasteToField {
		gtx.Execute(clipboard.ReadCmd{Tag: &v.filterBar.editor})
		v.pasteToField = false
	}
}

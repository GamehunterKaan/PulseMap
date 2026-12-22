package ui

import (
	"image"
	"strings"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// command is one action. Every action the window offers is in View.commands: the command list
// shows them all with their shortcuts (D42), and the shortcuts are dispatched from the same
// table, so a key can't do something the list doesn't show.
type command struct {
	title string
	keys  []key.Filter // the first is shown in the list
	run   func()
	ok    func() bool // nil: always available
	// focused: a pane's command that listens only while its pane has focus (pane.go).
	focused bool
	// onSelection: it acts on the selection, so right-click menus list it when available (D141).
	onSelection bool
	pane        PaneKind // the pane whose command it is; "" for the window's
	// ticked: a setting it turns on and off, shown as a box in the command list; nil for none.
	ticked func() bool
}

func (c *command) available() bool { return c.ok == nil || c.ok() }

func (v *View) buildCommands() []command {
	hasCapture := func() bool { return v.capture != nil }
	anyPane := func() bool { return v.focused() != "" }
	ctrl := key.ModShortcut
	cmds := []command{
		{title: "Show all commands", keys: []key.Filter{{Name: "P", Required: ctrl | key.ModShift}}, run: v.palette.show},
		{title: "Open capture…", keys: []key.Filter{{Name: "O", Required: ctrl}}, run: v.chooseCapture},
		{title: "Play or pause", keys: []key.Filter{{Name: key.NameSpace}}, run: v.togglePlay, ok: hasCapture},
		{title: "Faster", keys: []key.Filter{{Name: "+", Optional: key.ModShift}, {Name: "=", Optional: key.ModShift}}, run: func() { v.changeSpeed(+1) }},
		{title: "Slower", keys: []key.Filter{{Name: "-"}}, run: func() { v.changeSpeed(-1) }},
		{title: "Go to start", keys: []key.Filter{{Name: key.NameHome}}, run: func() { v.seek(v.capture.Span().Start) }, ok: hasCapture},
		{title: "Go to end", keys: []key.Filter{{Name: key.NameEnd}}, run: func() { v.seek(v.capture.Span().End) }, ok: hasCapture},
		{title: "Cancel indexing", run: v.cancelIndexing, ok: v.indexing},
		{title: "Cancel opening", run: v.cancelOpening, ok: func() bool { return v.opening != "" }},
		{title: "Filter…", keys: []key.Filter{{Name: "F", Required: ctrl}}, run: v.filterBar.focusField, ok: hasCapture},
		{title: "Filter cheat sheet", run: v.filterBar.showSheet, ok: hasCapture},
		{title: "Clear filter", run: v.clearFilter, ok: func() bool { return v.filter != nil }},
		{title: "Filter to selection", run: v.filterToSelection, ok: func() bool { return v.capture != nil && v.sel.count() > 0 }, onSelection: true},
		{title: "Exclude from filter", run: v.excludeFromFilter, ok: func() bool { return v.capture != nil && v.sel.count() > 0 }, onSelection: true},
		{title: "Open menu", keys: []key.Filter{{Name: key.NameF10, Required: key.ModShift}}, run: func() { v.openFocusedMenu(v.wasTyping) }, ok: hasCapture},
		// Escape also cancels a tab drag (dockui.go): the drag comes first.
		{title: "Clear selection", keys: []key.Filter{{Name: key.NameEscape}}, run: v.clearSelection, ok: func() bool { return v.sel.count() > 0 && !v.dockUI.drag.pressed }},
	}
	cmds = append(cmds, v.exportCommands()...)
	cmds = append(cmds, v.updateCommands()...)
	// The panes' own: the arrows belong to the focused pane (D69).
	cmds = append(cmds, v.paneCommands()...)
	for _, k := range paneKinds {
		cmds = append(cmds, command{title: "Show " + k.Title() + " pane", run: func() { v.dock.Show(k) }})
	}
	for _, k := range paneKinds {
		cmds = append(cmds, command{title: "Close " + k.Title() + " pane", run: func() { v.dock.Close(k) }, ok: func() bool { return v.dock.Open(k) }})
	}
	cmds = append(cmds,
		command{title: "Next pane", keys: []key.Filter{{Name: key.NameF6}}, run: func() { v.cyclePane(+1) }, ok: anyPane},
		command{title: "Previous pane", keys: []key.Filter{{Name: key.NameF6, Required: key.ModShift}}, run: func() { v.cyclePane(-1) }, ok: anyPane},
		command{title: "Next tab", keys: []key.Filter{{Name: key.NameTab, Required: ctrl}}, run: func() { v.cycleTab(+1) }, ok: anyPane},
		command{title: "Previous tab", keys: []key.Filter{{Name: key.NameTab, Required: ctrl | key.ModShift}}, run: func() { v.cycleTab(-1) }, ok: anyPane},
		command{title: "Close pane", keys: []key.Filter{{Name: "W", Required: ctrl}}, run: v.closeFocused, ok: anyPane},
		command{title: "Move pane left", run: func() { v.moveFocused(ZoneLeft) }, ok: anyPane},
		command{title: "Move pane right", run: func() { v.moveFocused(ZoneRight) }, ok: anyPane},
		command{title: "Move pane up", run: func() { v.moveFocused(ZoneTop) }, ok: anyPane},
		command{title: "Move pane down", run: func() { v.moveFocused(ZoneBottom) }, ok: anyPane},
		command{title: "Move pane to next stack", run: v.moveFocusedToNextStack, ok: anyPane},
		command{title: "Grow pane", run: func() { v.resizeFocused(+1) }, ok: anyPane},
		command{title: "Shrink pane", run: func() { v.resizeFocused(-1) }, ok: anyPane},
		command{title: "Reset layout", run: func() { v.dock.Reset() }},
		command{title: "Save filter as watch rule", run: v.saveFilterAsRule, ok: v.canSaveFilterAsRule},
		command{title: makeDefaultTitle, run: v.makeDefault},
		command{title: "Clear index cache", run: v.clearCache, ok: func() bool { return v.cache != nil && !v.clearing }},
		command{title: "Theme: follow Windows", run: func() { v.setTheme("follow") }, ok: func() bool { return v.prefs.settings.Theme != "follow" }},
		command{title: "Theme: dark", run: func() { v.setTheme("dark") }, ok: func() bool { return v.prefs.settings.Theme != "dark" }},
		command{title: "Theme: light", run: func() { v.setTheme("light") }, ok: func() bool { return v.prefs.settings.Theme != "light" }},
	)
	return cmds
}

// shortcuts runs the command whose key was pressed. Only available commands listen, so a key a
// command doesn't want now (an arrow outside the Timeline) is left for whoever else wants it.
func (v *View) shortcuts(gtx layout.Context, typing bool) {
	var filters []event.Filter
	for _, c := range v.commands {
		if !c.available() {
			continue
		}
		for _, f := range c.keys {
			if !typing || whileTyping(f) {
				filters = append(filters, f)
			}
		}
	}
	for {
		ev, ok := gtx.Event(filters...)
		if !ok {
			return
		}
		e, ok := ev.(key.Event)
		if !ok || e.State != key.Press {
			continue
		}
		if c := v.commandFor(e); c != nil {
			gtx.Execute(op.InvalidateCmd{})
			c.run()
		}
	}
}

// whileTyping says whether a shortcut still works while a text field has the caret: Ctrl chords
// and F6 do; Escape is the field's own (S6).
func whileTyping(f key.Filter) bool {
	return f.Required.Contain(key.ModShortcut) || f.Name == key.NameF6 || f.Name == key.NameF10
}

// commandFor finds the available command a key runs; one key may serve a command per pane.
func (v *View) commandFor(e key.Event) *command {
	for i := range v.commands {
		if !v.commands[i].available() {
			continue
		}
		for _, f := range v.commands[i].keys {
			if f.Name == e.Name && e.Modifiers&^f.Optional == f.Required {
				return &v.commands[i]
			}
		}
	}
	return nil
}

// shortcutText writes a key filter the way Windows menus do: Ctrl+Shift+P.
func shortcutText(f key.Filter) string {
	var b strings.Builder
	if f.Required.Contain(key.ModShortcut) {
		b.WriteString("Ctrl+")
	}
	if f.Required.Contain(key.ModAlt) {
		b.WriteString("Alt+")
	}
	if f.Required.Contain(key.ModShift) {
		b.WriteString("Shift+")
	}
	switch f.Name {
	case key.NameLeftArrow:
		b.WriteString("←")
	case key.NameRightArrow:
		b.WriteString("→")
	case key.NameUpArrow:
		b.WriteString("↑")
	case key.NameTab:
		b.WriteString("Tab")
	case key.NameDownArrow:
		b.WriteString("↓")
	case "-":
		b.WriteString("−")
	// Words, not Gio's symbols (⇞ ⏎ ⌤…), which the Go fonts don't all draw.
	case key.NamePageUp:
		b.WriteString("PageUp")
	case key.NamePageDown:
		b.WriteString("PageDown")
	case key.NameHome:
		b.WriteString("Home")
	case key.NameEnd:
		b.WriteString("End")
	case key.NameReturn, key.NameEnter:
		b.WriteString("Enter")
	case key.NameEscape:
		b.WriteString("Esc")
	default:
		b.WriteString(string(f.Name))
	}
	return b.String()
}

// palette is the command list (D42): a search box over every available command, each with its
// shortcut. ↑ and ↓ choose, Enter runs, Escape or a click outside closes.
type palette struct {
	open, focus bool
	editor      widget.Editor
	list        widget.List
	rows        []int // indices into View.commands that match the search
	sel         int
	clicks      []widget.Clickable // by index into View.commands, so a press stays its command's (#97)
	scrim       struct{}
}

func (p *palette) show() {
	p.open, p.focus, p.sel, p.rows = true, true, 0, nil
	p.editor.SetText("")
}

// chosen is the chosen row's index into View.commands; -1 for none.
func (p *palette) chosen() int {
	if p.sel < 0 || p.sel >= len(p.rows) {
		return -1
	}
	return p.rows[p.sel]
}

// filter keeps the available commands whose title holds every word of the search, any case. The
// chosen command stays chosen as rows come and go.
func (p *palette) filter(cmds []command) {
	words := strings.Fields(strings.ToLower(p.editor.Text()))
	chosen := p.chosen()
	p.rows = p.rows[:0]
next:
	for i := range cmds {
		if !cmds[i].available() || i == 0 { // "Show all commands" is where we are
			continue
		}
		t := strings.ToLower(cmds[i].title)
		for _, w := range words {
			if !strings.Contains(t, w) {
				continue next
			}
		}
		if i == chosen {
			p.sel = len(p.rows)
		}
		p.rows = append(p.rows, i)
	}
	p.sel = min(max(p.sel, 0), max(len(p.rows)-1, 0))
}

func (p *palette) run(v *View, command int) {
	p.open = false
	if command >= 0 {
		v.commands[command].run()
	}
}

const paletteRows = 12

// takeFocus gives the search box the keyboard once the list has opened. The bar calls it before it
// draws the filter field, so the field's caret doesn't show behind the list (#48).
func (p *palette) takeFocus(gtx layout.Context) {
	if p.focus {
		gtx.Execute(key.FocusCmd{Tag: &p.editor})
		p.focus = false
	}
}

func (p *palette) Layout(gtx layout.Context, th *Theme, v *View) {
	size := gtx.Constraints.Max
	p.takeFocus(gtx)
	p.editor.SingleLine, p.editor.Submit = true, true

	// Keys: the editor has focus, so these filters name it.
	for {
		ev, ok := gtx.Event(
			key.Filter{Focus: &p.editor, Name: key.NameUpArrow},
			key.Filter{Focus: &p.editor, Name: key.NameDownArrow},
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
			p.sel--
		case key.NameDownArrow:
			p.sel++
		case key.NameEscape:
			p.open = false
			return
		}
	}
	for {
		ev, ok := p.editor.Update(gtx)
		if !ok {
			break
		}
		switch ev.(type) {
		case widget.ChangeEvent:
			p.sel, p.rows = 0, nil
		case widget.SubmitEvent:
			chosen := p.chosen()
			p.filter(v.commands)
			if chosen >= 0 && p.chosen() != chosen {
				continue // it went away since it was drawn: no other runs in its place
			}
			p.run(v, p.chosen())
			return
		}
	}
	p.filter(v.commands)

	// A scrim over the window: a press outside the list closes it.
	paintScrim := withAlpha(th.Background, 140)
	fillRect(gtx.Ops, image.Rectangle{Max: size}, paintScrim)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, &p.scrim)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &p.scrim, Kinds: pointer.Press})
		if !ok {
			break
		}
		if _, ok := ev.(pointer.Event); ok {
			p.open = false
		}
	}

	if p.clicks == nil {
		p.clicks = make([]widget.Clickable, len(v.commands))
	}
	for _, i := range p.rows {
		if p.clicks[i].Clicked(gtx) {
			p.run(v, i)
			return
		}
	}

	w := min(gtx.Dp(560), size.X-gtx.Dp(32))
	rowH := gtx.Dp(30)
	shown := min(len(p.rows), paletteRows)
	h := gtx.Dp(44) + max(shown, 1)*rowH + gtx.Dp(8)
	panel := image.Rectangle{Min: image.Pt((size.X-w)/2, gtx.Dp(48)), Max: image.Pt((size.X+w)/2, gtx.Dp(48)+h)}
	fillRect(gtx.Ops, panel, th.Surface)
	frame(gtx.Ops, panel, gtx.Dp(1), th.Divider)
	// The panel takes its own presses, so they don't reach the scrim.
	area = clip.Rect(panel).Push(gtx.Ops)
	event.Op(gtx.Ops, &p.rows)
	area.Pop()

	off := op.Offset(panel.Min).Push(gtx.Ops)
	pg := gtx
	pg.Constraints = layout.Exact(panel.Size())
	layout.Flex{Axis: layout.Vertical}.Layout(pg,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.UniformInset(unit.Dp(8)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				gtx.Constraints.Min.Y = gtx.Dp(28)
				r := image.Rectangle{Max: image.Pt(gtx.Constraints.Max.X, gtx.Dp(28))}
				fillRect(gtx.Ops, r, th.Background)
				return layout.Inset{Left: unit.Dp(8), Top: unit.Dp(5)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					e := material.Editor(th.M, &p.editor, "Type a command")
					e.TextSize = unit.Sp(14)
					e.Color, e.HintColor, e.SelectionColor = th.Text, th.TextMuted, th.Selection
					return e.Layout(gtx)
				})
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			if len(p.rows) == 0 {
				return layout.Inset{Left: unit.Dp(16), Top: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					l := material.Label(th.M, unit.Sp(13), "No command matches")
					l.Color = th.TextMuted
					return l.Layout(gtx)
				})
			}
			p.list.Axis = layout.Vertical
			if p.sel < p.list.Position.First {
				p.list.Position.First, p.list.Position.Offset = p.sel, 0
			} else if p.sel >= p.list.Position.First+paletteRows {
				p.list.Position.First, p.list.Position.Offset = p.sel-paletteRows+1, 0
			}
			return p.list.List.Layout(gtx, len(p.rows), func(gtx layout.Context, i int) layout.Dimensions {
				return p.row(gtx, th, v, i, rowH)
			})
		}),
	)
	off.Pop()
}

func (p *palette) row(gtx layout.Context, th *Theme, v *View, i, h int) layout.Dimensions {
	c := &v.commands[p.rows[i]]
	click := &p.clicks[p.rows[i]]
	return click.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		size := image.Pt(gtx.Constraints.Max.X, h)
		if i == p.sel || click.Hovered() {
			fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Divider)
		}
		gtx.Constraints = layout.Exact(size)
		layout.Inset{Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					l := material.Label(th.M, unit.Sp(13), c.title)
					l.Color = th.Text
					return layout.W.Layout(gtx, l.Layout)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					if c.ticked == nil {
						return layout.Dimensions{}
					}
					m, d := markBoxOff, gtx.Dp(menuMarkDp)
					if c.ticked() {
						m = markBoxOn
					}
					drawMark(gtx, image.Rect(0, (h-d)/2, d, (h+d)/2), m, th.Text, th.TextMuted)
					return layout.Dimensions{Size: image.Pt(d, h)}
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					if len(c.keys) == 0 {
						return layout.Dimensions{}
					}
					l := material.Label(th.M, unit.Sp(12), shortcutText(c.keys[0]))
					l.Color = th.TextMuted
					return layout.E.Layout(gtx, l.Layout)
				}),
			)
		})
		return layout.Dimensions{Size: size}
	})
}

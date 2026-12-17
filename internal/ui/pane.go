package ui

import (
	"image"

	"gioui.org/layout"
)

// The pane seam (D88): each kind of pane registers itself from its own file, with what draws it
// and the commands it offers, so a new pane joins the window without editing the window's files.
//
//	func init() { registerPane(PaneFlows, func(v *View) pane { return &Flows{s: &v.shared} }) }
//
// The View makes one of each registered kind when it is made and keeps it for its life; every
// kind is registered (TestRenderTabClickAndEmpty).

// pane is one kind of pane in the window.
type pane interface {
	// layout draws the pane into gtx.Constraints.Max, reading the shared state.
	layout(gtx layout.Context, th *Theme)
	// commands are the pane's own, asked for once when the View is made. A command whose
	// focused is set listens only while the pane has keyboard focus (as the arrows, D69); any
	// other only while the pane is open. Either needs a capture open.
	commands() []command
	// reset forgets everything about the previous capture: another one has opened.
	reset()
	// stop ends the pane's goroutines: the window is closing.
	stop()
}

// typer is a pane with a text field of its own. While the field has the caret, the window's
// shortcuts pause as they do for the filter field: only Ctrl chords and F6 still work. Keys the
// field itself filters with key.Filter{Focus: …} (Escape, Enter) reach it first.
type typer interface {
	typing(gtx layout.Context) bool
	// fieldAt reports whether p, pane-local, is on one of the pane's text fields as last drawn:
	// a press there keeps the caret it takes; a press elsewhere in a pane takes it away.
	fieldAt(p image.Point) bool
}

// typing reports whether a text field has the caret: the filter field or an open pane's own.
func (v *View) typing(gtx layout.Context) bool {
	if v.filterBar.typing(gtx) {
		return true
	}
	for _, k := range paneKinds {
		if t, ok := v.panes[k].(typer); ok && v.dock.Open(k) && t.typing(gtx) {
			return true
		}
	}
	return false
}

var paneMakers = map[PaneKind]func(v *View) pane{}

// registerPane makes kind k's panes with mk. Each pane file calls it from init.
func registerPane(k PaneKind, mk func(v *View) pane) {
	if !knownKind(k) || paneMakers[k] != nil {
		panic("ui: pane " + string(k) + " registered twice or unknown")
	}
	paneMakers[k] = mk
}

// makePanes makes one pane of each registered kind.
func (v *View) makePanes() {
	v.panes = map[PaneKind]pane{}
	for _, k := range paneKinds {
		if mk := paneMakers[k]; mk != nil {
			v.panes[k] = mk(v)
		}
	}
}

// paneCommands is every pane's commands, in paneKinds order, each available only while its pane
// is open (or focused) and a capture is open.
func (v *View) paneCommands() []command {
	var cmds []command
	for _, k := range paneKinds {
		p := v.panes[k]
		if p == nil {
			continue
		}
		for _, c := range p.commands() {
			c.pane = k
			ok, focused := c.ok, c.focused
			c.ok = func() bool {
				if v.capture == nil {
					return false
				}
				if focused && !v.hasFocus(k) || !focused && !v.dock.Open(k) {
					return false
				}
				return ok == nil || ok()
			}
			cmds = append(cmds, c)
		}
	}
	return cmds
}

// drawPane draws kind k's pane.
func (v *View) drawPane(gtx layout.Context, k PaneKind) {
	v.panes[k].layout(gtx, v.th)
}

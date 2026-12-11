package ui

import (
	"gioui.org/app"
	"gioui.org/io/event"
)

// platformEvent keeps the window handle, which owns the file dialog and has its title bar
// drawn in the theme.
func (v *View) platformEvent(e event.Event) {
	if e, ok := e.(app.Win32ViewEvent); ok {
		v.owner, v.titleBar = e.HWND, 0 // a new window handle needs its title bar set again
	}
}

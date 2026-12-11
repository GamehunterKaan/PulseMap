package ui

import (
	"gioui.org/app"
	"gioui.org/io/event"
)

// platformEvent keeps the window handle, which owns the file dialog.
func (v *View) platformEvent(e event.Event) {
	if e, ok := e.(app.Win32ViewEvent); ok {
		v.owner = e.HWND
	}
}

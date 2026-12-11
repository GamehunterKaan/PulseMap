// Package ui is PulseMap's Gio window: the panes, their layout and input (SPEC §6, §7).
// It reads the engine only through the contract in SPEC §2.1.
package ui

import (
	"gioui.org/app"
	"gioui.org/op"
	"gioui.org/unit"
)

// Run opens the window and returns when it is closed. It must not run on the main goroutine;
// the caller runs app.Main there.
func Run(v *View) error {
	w := new(app.Window)
	w.Option(app.Title(v.Title()), app.Size(unit.Dp(1280), unit.Dp(800)), app.MinSize(unit.Dp(640), unit.Dp(400)))
	defer v.Close()
	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			return e.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			v.Frame(gtx)
			e.Frame(gtx.Ops)
		}
	}
}

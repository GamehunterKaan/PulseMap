// Package ui is PulseMap's Gio window: the panes, their layout and input (SPEC §6, §7).
// It reads the engine only through the contract in SPEC §2.1.
package ui

import (
	"gioui.org/app"
	"gioui.org/op"
	"gioui.org/unit"
)

// Run opens the window, opens capture if it isn't empty, and returns when the window is closed.
// It must not run on the main goroutine; the caller runs app.Main there.
func Run(v *View, capture string) error {
	w := new(app.Window)
	title := v.Title()
	size := v.prefs.window
	if size.Width == 0 {
		size.Width, size.Height = 1280, 800
	}
	w.Option(app.Title(title), app.Size(unit.Dp(size.Width), unit.Dp(size.Height)), app.MinSize(unit.Dp(640), unit.Dp(400)))
	if size.Maximized {
		w.Option(app.Maximized.Option())
	}
	var pxPerDp float32 // unknown until the first frame; a size seen before it is not kept
	v.wake = w.Invalidate
	go cleanHandoffDir(v.hooks.handoffDir) // what earlier runs handed off (D122(4))
	v.followSystem()
	if capture != "" {
		v.openAsync(capture)
	}
	defer v.Close()
	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			if v.findingsDirty { // changed less than a second ago: keep it
				v.prefs.saveSettings()
			}
			v.prefs.flush(v.dock)
			return e.Err
		case app.ConfigEvent:
			// Keep the size to restore; a maximised window keeps the size it had before.
			v.prefs.window.Maximized = e.Config.Mode == app.Maximized
			if e.Config.Mode == app.Windowed && pxPerDp > 0 {
				v.prefs.window.Width = float32(e.Config.Size.X) / pxPerDp
				v.prefs.window.Height = float32(e.Config.Size.Y) / pxPerDp
			}
		case app.FrameEvent:
			pxPerDp = e.Metric.PxPerDp
			gtx := app.NewContext(&ops, e)
			v.Frame(gtx)
			e.Frame(gtx.Ops)
			if t := v.Title(); t != title {
				title = t
				w.Option(app.Title(t))
			}
		default:
			v.platformEvent(e)
		}
	}
}

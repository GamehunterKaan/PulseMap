package ui

import (
	"image"
	"testing"
	"unsafe"

	"gioui.org/app"
	"golang.org/x/sys/windows"
)

// Minimising a maximised window keeps its saved size and that it was maximised (#86): Gio says such
// a window is Windowed, at the maximised size. The window here is a real one, never shown.
func TestMinimisingKeepsTheSavedWindow(t *testing.T) {
	create := func(style uintptr) uintptr {
		h, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("STATIC"))), 0, style, 0, 0, 200, 200, 0, 0, 0, 0)
		if h == 0 {
			t.Fatal(err)
		}
		t.Cleanup(func() { user32.NewProc("DestroyWindow").Call(h) })
		return h
	}
	const overlapped, minimise = 0x00CF0000, 0x20000000 // WS_OVERLAPPEDWINDOW, WS_MINIMIZE
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	v.owner = create(overlapped)
	v.windowChanged(app.Config{Mode: app.Windowed, Size: image.Pt(1500, 900)}, 1.5)
	v.windowChanged(app.Config{Mode: app.Maximized, Size: image.Pt(1920, 1129)}, 1.5)
	want := windowState{Width: 1000, Height: 600, Maximized: true}
	if v.prefs.window != want {
		t.Fatalf("maximised: %+v, want %+v", v.prefs.window, want)
	}
	v.owner = create(overlapped | minimise)
	v.windowChanged(app.Config{Mode: app.Windowed, Size: image.Pt(1920, 1129)}, 1.5)
	if v.prefs.window != want {
		t.Fatalf("minimised: %+v, want %+v", v.prefs.window, want)
	}
}

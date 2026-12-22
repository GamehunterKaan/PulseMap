package ui

import (
	"sync"
	"syscall"

	"gioui.org/app"
	"gioui.org/io/event"
	"golang.org/x/sys/windows"
)

// platformEvent keeps the window handle, which owns the file dialog and has its title bar
// drawn in the theme, and watches it for the Menu key.
func (v *View) platformEvent(e event.Event) {
	if e, ok := e.(app.Win32ViewEvent); ok {
		v.owner, v.titleBar = e.HWND, 0 // a new window handle needs its title bar set again
		if e.HWND != 0 {
			watchMenuKey(e.HWND, v) // and key presses, for the bar's notice (D147(6))
		}
	}
}

// minimised reports whether the window is minimised.
func minimised(hwnd uintptr) bool {
	r, _, _ := procIsIconic.Call(hwnd)
	return r != 0
}

// The Menu key (D141): Gio 0.10 drops VK_APPS, but Windows then sends the window
// WM_CONTEXTMENU with lParam −1, the keyboard's form. A subclass of Gio's window procedure takes
// that message and hands everything else to Gio unchanged.
var (
	user32             = windows.NewLazySystemDLL("user32.dll")
	procSetWindowLongW = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProc = user32.NewProc("CallWindowProcW")
	procIsIconic       = user32.NewProc("IsIconic")

	menuKeyMu   sync.Mutex
	menuKeyWnd  uintptr // the window subclassed
	menuKeyPrev uintptr // Gio's window procedure
	menuKeyView *View
	menuKeyProc = syscall.NewCallback(menuKeyWndProc)
)

const (
	gwlpWndProc    = ^uintptr(3) // GWLP_WNDPROC, −4
	wmContextMenu  = 0x007B
	wmKeyDown      = 0x0100
	wmSysKeyDown   = 0x0104
	wmSysColor     = 0x0015     // WM_SYSCOLORCHANGE
	wmSetting      = 0x001A     // WM_SETTINGCHANGE
	wmTheme        = 0x031A     // WM_THEMECHANGED
	keyboardLParam = 0xFFFFFFFF // MAKELPARAM(−1, −1)
)

func watchMenuKey(hwnd uintptr, v *View) {
	menuKeyMu.Lock()
	defer menuKeyMu.Unlock()
	menuKeyView = v
	if hwnd == menuKeyWnd {
		return
	}
	prev, _, _ := procSetWindowLongW.Call(hwnd, gwlpWndProc, menuKeyProc)
	if prev != 0 {
		menuKeyWnd, menuKeyPrev = hwnd, prev
	}
}

func menuKeyWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	menuKeyMu.Lock()
	prev, v := menuKeyPrev, menuKeyView
	menuKeyMu.Unlock()
	if msg == wmContextMenu && uint32(lParam) == keyboardLParam && v != nil {
		v.menuKey.Store(true)
		v.redraw()
		return 0
	}
	if (msg == wmKeyDown || msg == wmSysKeyDown) && v != nil {
		v.keyDown.Store(true) // Gio routes keys to their handlers; the notice only needs to know one came
		v.redraw()
	}
	if (msg == wmSysColor || msg == wmSetting || msg == wmTheme) && v != nil {
		v.readSystem() // a contrast theme set, changed or cleared (D340)
		v.redraw()
	}
	r, _, _ := procCallWindowProc.Call(prev, hwnd, msg, wParam, lParam)
	return r
}

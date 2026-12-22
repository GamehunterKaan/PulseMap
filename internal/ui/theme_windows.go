package ui

import (
	"image/color"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Following the Windows app theme (D73, spike S16), through syscall and DLLs from System32 only
// (D230): the registry value AppsUseLightTheme, a change notification on its key, and a dark
// title bar through DWM.

var (
	advapi32                = windows.NewLazySystemDLL("advapi32.dll")
	regNotifyChangeKeyValue = advapi32.NewProc("RegNotifyChangeKeyValue")
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	createEventW            = kernel32.NewProc("CreateEventW")
	dwmapi                  = windows.NewLazySystemDLL("dwmapi.dll")
	dwmSetWindowAttribute   = dwmapi.NewProc("DwmSetWindowAttribute")
	systemParametersInfoW   = user32.NewProc("SystemParametersInfoW")
	getSysColor             = user32.NewProc("GetSysColor")
)

const (
	personalizeKey           = `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`
	regNotifyChangeLastSet   = 0x4
	dwmwaUseImmersiveDarkMod = 20 // DWMWA_USE_IMMERSIVE_DARK_MODE, Windows 10 20H1 and later
)

// readRegDWORD reads a DWORD value from HKCU\key.
func readRegDWORD(key, name string) (uint32, bool) {
	var h syscall.Handle
	k, _ := syscall.UTF16PtrFromString(key)
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, k, 0, syscall.KEY_READ, &h) != nil {
		return 0, false
	}
	defer syscall.RegCloseKey(h)
	n, _ := syscall.UTF16PtrFromString(name)
	var v, typ uint32
	size := uint32(4)
	if syscall.RegQueryValueEx(h, n, nil, &typ, (*byte)(unsafe.Pointer(&v)), &size) != nil || typ != syscall.REG_DWORD {
		return 0, false
	}
	return v, true
}

// watchRegKey calls changed every time a value under HKCU\key is set, until the process ends.
// It runs on its own goroutine and returns false if the key can't be watched.
func watchRegKey(key string, changed func()) bool {
	var h syscall.Handle
	k, _ := syscall.UTF16PtrFromString(key)
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, k, 0, syscall.KEY_NOTIFY, &h) != nil {
		return false
	}
	ev, _, _ := createEventW.Call(0, 0, 0, 0) // auto-reset
	if ev == 0 {
		syscall.RegCloseKey(h)
		return false
	}
	arm := func() bool {
		r, _, _ := regNotifyChangeKeyValue.Call(uintptr(h), 0, regNotifyChangeLastSet, ev, 1)
		return r == 0
	}
	if !arm() {
		syscall.RegCloseKey(h)
		syscall.CloseHandle(syscall.Handle(ev))
		return false
	}
	go func() {
		for {
			if s, err := syscall.WaitForSingleObject(syscall.Handle(ev), syscall.INFINITE); s != syscall.WAIT_OBJECT_0 || err != nil {
				return
			}
			// Re-arm before reading, so a change while we read isn't missed.
			if !arm() {
				return
			}
			changed()
		}
	}()
	return true
}

// systemDark reports whether Windows apps are set to dark. Without the value (older Windows)
// apps are light.
func systemDark() bool {
	v, ok := readRegDWORD(personalizeKey, "AppsUseLightTheme")
	return ok && v == 0
}

// systemContrast is the colours of the Windows contrast theme in use, or nil without one (D340).
func systemContrast() *sysColors {
	hc := struct { // HIGHCONTRASTW
		size, flags uint32
		scheme      *uint16
	}{}
	hc.size = uint32(unsafe.Sizeof(hc))
	const spiGetHighContrast, hcfHighContrastOn = 0x42, 0x1
	if r, _, _ := systemParametersInfoW.Call(spiGetHighContrast, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0); r == 0 || hc.flags&hcfHighContrastOn == 0 {
		return nil
	}
	c := func(index uintptr) color.NRGBA {
		v, _, _ := getSysColor.Call(index) // 0x00bbggrr
		return color.NRGBA{R: uint8(v), G: uint8(v >> 8), B: uint8(v >> 16), A: 0xff}
	}
	// COLOR_WINDOW, COLOR_WINDOWTEXT, COLOR_HIGHLIGHT, COLOR_GRAYTEXT, COLOR_HOTLIGHT
	return &sysColors{Window: c(5), WindowText: c(8), Highlight: c(13), GrayText: c(17), HotLight: c(26)}
}

// watchSystemTheme calls changed when the Windows app theme may have changed.
func watchSystemTheme(changed func()) { watchRegKey(personalizeKey, changed) }

// setTitleBarDark asks DWM to draw the window's title bar dark or light.
func setTitleBarDark(hwnd uintptr, dark bool) {
	if hwnd == 0 {
		return
	}
	var on int32
	if dark {
		on = 1
	}
	dwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersiveDarkMod, uintptr(unsafe.Pointer(&on)), 4)
}

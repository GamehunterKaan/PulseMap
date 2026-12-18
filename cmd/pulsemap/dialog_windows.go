package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var messageBoxW = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")

// showCrash shows the crash dialog: a plain Windows message box, since the app's window is gone.
// Tests replace it.
var showCrash = func(text string) {
	const mbIconError, mbSetForeground = 0x10, 0x10000
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString("PulseMap")
	messageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), mbIconError|mbSetForeground)
}

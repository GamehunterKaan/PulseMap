package main

import (
	"log"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	attachConsoleProc = windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	setStdHandleProc  = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetStdHandle")
)

// attachConsole gives the windowed build (-H=windowsgui) a stderr when it was started from a
// terminal: it attaches to the terminal's console and writes stderr there (D197(3), SPEC §8). A
// stderr it already has, redirected to a file or a pipe or in the console build, is kept; started
// from Explorer there is no console to attach to, and stderr stays nowhere, as before.
func attachConsole() {
	if h := syscall.Handle(os.Stderr.Fd()); h != 0 && h != syscall.InvalidHandle {
		return
	}
	const attachParentProcess, stdErrorHandle = ^uintptr(0), ^uintptr(11) // (DWORD)-1, -12
	if r, _, _ := attachConsoleProc.Call(attachParentProcess); r == 0 {
		return
	}
	f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return
	}
	// The runtime looks the handle up on every write, so its crash output reaches the console too.
	setStdHandleProc.Call(stdErrorHandle, f.Fd())
	os.Stderr = f
	log.SetOutput(f) // the standard logger took the old stderr when the program started
}

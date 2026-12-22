package main

import (
	"log"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	attachConsoleProc = windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	freeConsoleProc   = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole")
	setStdHandleProc  = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetStdHandle")
)

// attachConsole gives the windowed build (-H=windowsgui) a stderr and a stdout when it was started
// from a terminal: it attaches to the terminal's console and writes them there (D197(3), SPEC §8).
// A stream it already has, redirected to a file or a pipe or in the console build, is kept; started
// from Explorer there is no console to attach to, and both stay nowhere, as before. The returned
// func lets go of the console again, and the two streams of it: a process attached to a console
// ends with it, or on a Ctrl+C there (#92).
func attachConsole() (detach func()) {
	hasErr, hasOut := hasHandle(os.Stderr), hasHandle(os.Stdout)
	if hasErr && hasOut {
		return func() {}
	}
	const attachParentProcess = ^uintptr(0)                            // (DWORD)-1
	const stdOutputHandle, stdErrorHandle = ^uintptr(10), ^uintptr(11) // -11, -12
	if r, _, _ := attachConsoleProc.Call(attachParentProcess); r == 0 {
		return func() {}
	}
	f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		freeConsoleProc.Call()
		return func() {}
	}
	oldErr, oldOut := os.Stderr, os.Stdout
	// The runtime looks the handle up on every write, so its crash output reaches the console too.
	if !hasErr {
		setStdHandleProc.Call(stdErrorHandle, f.Fd())
		os.Stderr = f
		log.SetOutput(f) // the standard logger took the old stderr when the program started
	}
	if !hasOut {
		setStdHandleProc.Call(stdOutputHandle, f.Fd())
		os.Stdout = f
	}
	return func() {
		if !hasErr {
			log.SetOutput(runLog)
			setStdHandleProc.Call(stdErrorHandle, oldErr.Fd())
			os.Stderr = oldErr
		}
		if !hasOut {
			setStdHandleProc.Call(stdOutputHandle, oldOut.Fd())
			os.Stdout = oldOut
		}
		f.Close()
		freeConsoleProc.Call()
	}
}

func hasHandle(f *os.File) bool {
	h := syscall.Handle(f.Fd())
	return h != 0 && h != syscall.InvalidHandle
}

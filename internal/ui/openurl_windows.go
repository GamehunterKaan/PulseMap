//go:build windows

package ui

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32       = windows.NewLazySystemDLL("shell32.dll")
	shellExecuteW = shell32.NewProc("ShellExecuteW")
)

// openURL opens a release page in the default browser (D210(3)): only a link internal/update
// built, never text from the network.
func openURL(url string) error {
	if !releaseLink(url) {
		return fmt.Errorf("not a release page: %q", url)
	}
	return shellOpen(url)
}

// shellOpen hands uri to the shell's "open" verb, as a file to open, never as a command line: a
// link opens in its handler (a browser, the Settings app), nothing is run.
func shellOpen(uri string) error {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := syscall.UTF16PtrFromString(uri)
	if err != nil {
		return err
	}
	const swShowNormal = 1
	r, _, _ := shellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), 0, 0, swShowNormal)
	if r <= 32 { // ShellExecute's errors are the values up to 32
		return fmt.Errorf("ShellExecute: error %d", r)
	}
	return nil
}

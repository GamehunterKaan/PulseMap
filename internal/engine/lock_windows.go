package engine

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var lockFileEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("LockFileEx")

// lockFile waits for an exclusive lock on f's first byte; closing f releases it.
func lockFile(f *os.File) error {
	const exclusive = 2 // LOCKFILE_EXCLUSIVE_LOCK
	var ov syscall.Overlapped
	r, _, err := lockFileEx.Call(f.Fd(), exclusive, 0, 1, 0, uintptr(unsafe.Pointer(&ov)))
	if r == 0 {
		return err
	}
	return nil
}

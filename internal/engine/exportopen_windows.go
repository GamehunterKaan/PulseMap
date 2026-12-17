package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const errSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION

// openForExport opens the capture for an export's pass without write sharing, so no other program
// can write it meanwhile; one that already has it open for writing makes it fail with
// ErrCaptureInUse (D147(4)).
func openForExport(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	name := abs
	if len(abs) >= 248 { // past MAX_PATH less a file name: the extended form, as os.Open uses
		name = `\\?\` + abs
		if strings.HasPrefix(abs, `\\`) {
			name = `\\?\UNC\` + abs[2:]
		}
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, errSharingViolation) {
		return nil, ErrCaptureInUse
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

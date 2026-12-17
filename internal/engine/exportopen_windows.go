package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// extendedFrom is the length from which an absolute path is given in its extended form, past
// MAX_PATH less a file name, as os.Open does; a variable so a test can force that form.
var extendedFrom = 248

// extendedPath is abs in the extended (\\?\) form when it is long, so it opens on a system
// without long paths enabled.
func extendedPath(abs string) string {
	switch {
	case len(abs) < extendedFrom, strings.HasPrefix(abs, `\\?\`):
		return abs
	case strings.HasPrefix(abs, `\\`):
		return `\\?\UNC\` + abs[2:]
	}
	return `\\?\` + abs
}

const errSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION

// openForExport opens the capture for an export's pass without write sharing, so no other program
// can write it meanwhile; one that already has it open for writing makes it fail with
// ErrCaptureInUse (D147(4)).
func openForExport(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p, err := syscall.UTF16PtrFromString(extendedPath(abs))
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

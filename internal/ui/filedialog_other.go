//go:build !windows

package ui

import "errors"

// pickCapture has no dialog outside Windows (D5); the command line still opens captures.
func pickCapture(uintptr) (string, error) {
	return "", errors.New("no file dialog on this platform")
}

// pickSave has no dialog outside Windows (D5).
func pickSave(uintptr, string) (string, error) {
	return "", errors.New("no file dialog on this platform")
}

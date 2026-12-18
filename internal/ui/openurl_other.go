//go:build !windows

package ui

import "errors"

// openURL is Windows-only: PulseMap ships for Windows (D5).
func openURL(string) error { return errors.New("opening a link needs Windows") }

func shellOpen(string) error { return errors.New("opening a link needs Windows") }

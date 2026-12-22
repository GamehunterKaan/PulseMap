//go:build !windows

package ui

// lockSettings does nothing here: PulseMap ships for Windows only.
func lockSettings() (unlock func()) { return func() {} }

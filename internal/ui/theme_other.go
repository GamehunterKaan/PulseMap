//go:build !windows

package ui

func systemDark() bool              { return false }
func watchSystemTheme(func())       {}
func setTitleBarDark(uintptr, bool) {}

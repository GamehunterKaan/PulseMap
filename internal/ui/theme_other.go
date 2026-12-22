//go:build !windows

package ui

func systemDark() bool              { return false }
func watchSystemTheme(func())       {}
func systemContrast() *sysColors    { return nil }
func setTitleBarDark(uintptr, bool) {}

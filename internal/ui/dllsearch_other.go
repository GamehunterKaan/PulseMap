//go:build !windows

package ui

// RestrictDLLSearch is Windows' (D230); elsewhere there is nothing to restrict.
func RestrictDLLSearch() {}

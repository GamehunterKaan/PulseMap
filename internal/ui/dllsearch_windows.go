package ui

import "golang.org/x/sys/windows"

// RestrictDLLSearch makes every later load of a DLL by bare name with default flags search System32
// only, never the exe's folder, where a planted DLL could wait (D230, #35). main calls it first,
// before any window or DLL load. Windows 10 and later always have the call (SPEC §12).
func RestrictDLLSearch() {
	_ = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
}

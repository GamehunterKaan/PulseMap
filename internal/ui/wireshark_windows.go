package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// findWireshark looks for Wireshark where D122(5) says, in order: App Paths in HKLM, then HKCU,
// then %ProgramFiles%\Wireshark, then PATH (spike S23). It returns "" if it isn't found, and the
// places it looked, for the bar.
func findWireshark() (string, []string) {
	const key = `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe`
	return pickWireshark([]string{regDefault(syscall.HKEY_LOCAL_MACHINE, key), regDefault(syscall.HKEY_CURRENT_USER, key)},
		os.Getenv("ProgramFiles"), exec.LookPath)
}

// pickWireshark takes the first usable candidate: the App Paths values, then programFiles'
// Wireshark folder (skipped when programFiles is empty), then lookPath.
func pickWireshark(appPaths []string, programFiles string, lookPath func(string) (string, error)) (string, []string) {
	tried := []string{"App Paths"}
	for _, p := range appPaths {
		if usableExe(p) {
			return p, tried
		}
	}
	tried = append(tried, `%ProgramFiles%\Wireshark`, "PATH")
	if programFiles != "" {
		if p := filepath.Join(programFiles, "Wireshark", "Wireshark.exe"); usableExe(p) {
			return p, tried
		}
	}
	if p, err := lookPath("Wireshark.exe"); err == nil && usableExe(p) {
		return p, tried
	}
	return "", tried
}

// usableExe accepts only an absolute path to an existing .exe (#18, 7): a relative path would be
// resolved against the working folder, and a .cmd or .bat would run through cmd.exe, whose
// quoting Go's argument list doesn't hold for.
func usableExe(p string) bool {
	if !filepath.IsAbs(p) || !strings.EqualFold(filepath.Ext(p), ".exe") {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// regDefault reads a key's default string value; "" if there is none.
func regDefault(root syscall.Handle, key string) string {
	k16, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return ""
	}
	var h syscall.Handle
	if syscall.RegOpenKeyEx(root, k16, 0, syscall.KEY_QUERY_VALUE, &h) != nil {
		return ""
	}
	defer syscall.RegCloseKey(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf) * 2)
	var typ uint32
	if syscall.RegQueryValueEx(h, nil, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n) != nil ||
		(typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ) {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

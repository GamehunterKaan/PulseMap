package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

// findWireshark looks for Wireshark where D122(5) says, in order: App Paths in HKLM, then HKCU,
// then %ProgramFiles%\Wireshark, then PATH (spike S23). It returns "" if it isn't found, and the
// places it looked, for the bar.
func findWireshark() (string, []string) {
	const key = `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe`
	tried := []string{`App Paths (HKLM, HKCU)`}
	for _, root := range []syscall.Handle{syscall.HKEY_LOCAL_MACHINE, syscall.HKEY_CURRENT_USER} {
		if p := regDefault(root, key); p != "" && isFile(p) {
			return p, tried
		}
	}
	p := filepath.Join(os.Getenv("ProgramFiles"), "Wireshark", "Wireshark.exe")
	tried = append(tried, filepath.Dir(p), "PATH")
	if isFile(p) {
		return p, tried
	}
	if p, err := exec.LookPath("Wireshark.exe"); err == nil {
		return p, tried
	}
	return "", tried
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

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

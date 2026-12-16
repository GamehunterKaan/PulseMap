//go:build !windows

package ui

import (
	"os/exec"
	"path/filepath"
)

// findWireshark outside Windows looks on PATH only (D5), and takes only an absolute path (#18, 7).
func findWireshark() (string, []string) {
	if p, err := exec.LookPath("wireshark"); err == nil && filepath.IsAbs(p) {
		return p, []string{"PATH"}
	}
	return "", []string{"PATH"}
}

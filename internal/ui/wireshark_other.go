//go:build !windows

package ui

import "os/exec"

// findWireshark outside Windows looks on PATH only (D5).
func findWireshark() (string, []string) {
	if p, err := exec.LookPath("wireshark"); err == nil {
		return p, []string{"PATH"}
	}
	return "", []string{"PATH"}
}

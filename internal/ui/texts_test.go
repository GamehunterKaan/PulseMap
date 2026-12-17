package ui

import "testing"

// Footer counts take the singular for one: "1 flow", not "1 flows".
func TestCounted(t *testing.T) {
	for n, want := range map[int]string{0: "0 flows", 1: "1 flow", 2: "2 flows", 1234: "1234 flows"} {
		if got := counted(n, "flow", "flows"); got != want {
			t.Errorf("counted(%d) = %q, want %q", n, got, want)
		}
	}
}

//go:build !windows

package engine

import "os"

// openForExport opens the capture for an export's pass. Other systems have no share modes to
// refuse a writer with: the size-and-time check after the pass is what they get (D91, D147(4)).
func openForExport(path string) (*os.File, error) {
	return os.Open(path)
}

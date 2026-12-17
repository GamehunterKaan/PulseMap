//go:build !windows

package engine

import "os"

// tempRecords creates an uncached capture's records file: a new file in the temp folder,
// unlinked at once, so it is gone when its descriptor closes, a crash or kill included (D15, D201).
func tempRecords() (*os.File, error) {
	f, err := os.CreateTemp("", "pulsemap-*.records")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

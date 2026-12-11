package engine

import (
	"os"
	"path/filepath"
)

// Cache is the per-user index cache (D23, D62): the app passes %LOCALAPPDATA%\PulseMap\index.
type Cache struct {
	dir      string
	capBytes int64
}

// OpenCache uses dir, creating it if needed, as a cache of at most capBytes.
func OpenCache(dir string, capBytes int64) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Cache{dir: dir, capBytes: capBytes}, nil
}

// Open is Open(path), reusing a valid cached index of the capture or building one.
//
// Not built yet (M1 track A): it indexes in memory, as Open does.
func (k *Cache) Open(path string) (*Capture, error) {
	return Open(path)
}

// Clear deletes every cached index not in use ("Clear index cache").
func (k *Cache) Clear() error {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		os.RemoveAll(filepath.Join(k.dir, e.Name())) // an entry in use can't be deleted: skipped
	}
	return nil
}

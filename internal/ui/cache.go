package ui

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// indexCap is the index cache's size: older entries are evicted past it (SPEC §4, §9; D23).
const indexCap = 10_000_000_000

// IndexDir is where the index cache lives: %LOCALAPPDATA%\PulseMap\index (SPEC §4, §9).
func IndexDir() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "PulseMap", "index"), nil
}

// UseCacheDir opens captures through the index cache in dir, so a capture opened before opens
// at once (D23, D24). If the folder can't be used, captures open uncached and the bar says so.
// Without a call, as in tests, captures open uncached and nothing is said.
func (v *View) UseCacheDir(dir string) {
	if dir == "" {
		v.cacheNote, v.cacheFault = uncachedNote(errors.New("no local app data folder")), true
		return
	}
	k, err := engine.OpenCache(dir, indexCap)
	if err != nil {
		v.cacheNote, v.cacheFault = uncachedNote(err), true
		return
	}
	v.cache = k
}

func uncachedNote(err error) string { return "opened without the index cache: " + err.Error() }

// openCapture opens path through the cache if there is one. If the cache fails but the capture
// opens uncached, the cache was at fault: the capture opens anyway, with a note for the bar.
func (v *View) openCapture(path string) openResult {
	if v.cache == nil {
		c, err := engine.Open(path)
		return openResult{path: path, c: c, err: err}
	}
	c, err := v.cache.Open(path)
	if err == nil {
		return openResult{path: path, c: c}
	}
	if c, err2 := engine.Open(path); err2 == nil {
		return openResult{path: path, c: c, note: uncachedNote(err)}
	}
	return openResult{path: path, err: err}
}

// clearCache empties the index cache off the frame; entries in use are kept (SPEC §4).
func (v *View) clearCache() {
	if v.cache == nil || v.clearing {
		return
	}
	v.clearing = true
	go func() {
		v.cleared <- v.cache.Clear()
		v.redraw()
	}()
}

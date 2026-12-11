package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Cache is the per-user index cache (D23, D62, D66): the app passes %LOCALAPPDATA%\PulseMap\index.
// Each entry is a folder named by a hash of its capture's key (path, size, modification time and
// the SHA-256 of its first 64 KiB), so no capture path shows. An entry is built in a temporary
// folder and renamed when indexing ends; the first of two windows indexing the same capture wins.
type Cache struct {
	dir      string
	capBytes int64
	mu       sync.Mutex // serialises eviction within this process
}

const (
	tmpPrefix  = "tmp-"
	recordsFn  = "records"
	metaFn     = "meta"
	openedFn   = "opened" // the time the entry was last opened, for eviction (D66)
	headHashed = 64 << 10
)

// OpenCache uses dir, creating it if needed, as a cache of at most capBytes.
func OpenCache(dir string, capBytes int64) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Cache{dir: dir, capBytes: capBytes}, nil
}

// Open is Open(path), reusing a valid cached index of the capture, which then opens at once
// (D24), or building one. A damaged entry is deleted and the capture indexed again (D66).
func (k *Cache) Open(path string) (*Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	c, err := k.open(f, path)
	if err != nil {
		f.Close()
	}
	return c, err
}

func (k *Cache) open(f *os.File, path string) (*Capture, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	key, err := captureKey(f, path, info)
	if err != nil {
		return nil, err
	}
	final := filepath.Join(k.dir, hex.EncodeToString(key[:16]))
	if c := k.reopen(final, key, f); c != nil {
		return c, nil
	}
	os.RemoveAll(final) // missing or damaged; in use by another window: then the rename below fails
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var nonce [8]byte
	rand.Read(nonce[:])
	tmp := filepath.Join(k.dir, tmpPrefix+hex.EncodeToString(nonce[:]))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	rf, err := os.OpenFile(filepath.Join(tmp, recordsFn), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	e := &entry{k: k, key: key, tmp: tmp, final: final}
	c, err := start(f, f, info.Size(), rf, e.commit)
	if err != nil {
		rf.Close()
		os.RemoveAll(tmp)
		return nil, err
	}
	c.entry = e
	return c, nil
}

// captureKey is D23's key: path, size, modification time and a hash of the header.
func captureKey(f *os.File, path string, info os.FileInfo) ([32]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return [32]byte{}, err
	}
	head := sha256.New()
	if _, err := io.Copy(head, io.LimitReader(f, headHashed)); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(strings.ToLower(filepath.Clean(abs)))) // Windows paths ignore case
	h.Write(binary.LittleEndian.AppendUint64(nil, uint64(info.Size())))
	h.Write(binary.LittleEndian.AppendUint64(nil, uint64(info.ModTime().UnixNano())))
	h.Write(head.Sum(nil))
	return [32]byte(h.Sum(nil)), nil
}

// reopen opens a complete entry, or returns nil if there is none or it is damaged.
func (k *Cache) reopen(dir string, key [32]byte, capture *os.File) *Capture {
	mb, err := os.ReadFile(filepath.Join(dir, metaFn))
	if err != nil {
		return nil
	}
	rf, err := os.Open(filepath.Join(dir, recordsFn))
	if err != nil {
		return nil
	}
	info, err := rf.Stat()
	if err != nil {
		rf.Close()
		return nil
	}
	x, err := readMeta(mb, key, info.Size())
	if err != nil {
		rf.Close()
		return nil
	}
	x.file = rf
	x.read.Store(x.total)
	x.changes.Add(1)
	touch(dir)
	capture.Close() // a cached index doesn't need the capture
	done := make(chan struct{})
	close(done)
	return &Capture{View: &View{x: x}, cancel: func() {}, done: done}
}

// entry is a cache entry being built by a capture.
type entry struct {
	k          *Cache
	key        [32]byte
	tmp, final string
	kept       bool // renamed into place: kept after the capture closes
}

// commit runs on the indexing goroutine when indexing ended without cancel or error: it writes
// the meta file and renames the entry into place. An index larger than the whole cap is kept
// for the session only (D66).
func (e *entry) commit(x *index) {
	x.mu.RLock()
	meta := writeMeta(x, e.key)
	size := x.fileEnd + int64(len(meta))
	x.mu.RUnlock()
	if size > e.k.capBytes {
		x.notKept.Store(true)
		x.changes.Add(1)
		return
	}
	if os.WriteFile(filepath.Join(e.tmp, metaFn), meta, 0o600) != nil {
		return
	}
	touch(e.tmp)
	// The records file is open, and Windows won't rename a folder holding an open file: close it
	// under the write lock, so no query is reading, rename, and open it again.
	x.mu.Lock()
	x.file.Close()
	dir := e.tmp
	if os.Rename(e.tmp, e.final) == nil {
		dir, e.kept = e.final, true
	}
	rf, err := os.OpenFile(filepath.Join(dir, recordsFn), os.O_RDWR, 0)
	if err != nil {
		x.file = failed{err}
	} else {
		x.file = rf
	}
	x.mu.Unlock()
	if e.kept {
		e.k.evict(e.final)
	}
}

// discard deletes an entry that wasn't kept, after its capture closed its file.
func (e *entry) discard() {
	if !e.kept {
		os.RemoveAll(e.tmp)
	}
}

// failed is a file that couldn't be opened again: every read reports why.
type failed struct{ err error }

func (f failed) ReadAt([]byte, int64) (int, error)  { return 0, f.err }
func (f failed) WriteAt([]byte, int64) (int, error) { return 0, f.err }
func (f failed) Close() error                       { return nil }

func touch(dir string) {
	os.WriteFile(filepath.Join(dir, openedFn), []byte(strconv.FormatInt(time.Now().UnixNano(), 10)), 0o600)
}

// evict deletes the least recently opened entries until the cache fits its cap, never keep and
// skipping entries in use (Windows won't delete an open file, D66).
func (k *Cache) evict(keep string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	type ent struct {
		path   string
		size   int64
		opened int64
	}
	var all []ent
	var total int64
	names, _ := os.ReadDir(k.dir)
	for _, n := range names {
		p := filepath.Join(k.dir, n.Name())
		e := ent{path: p, size: dirSize(p)}
		if b, err := os.ReadFile(filepath.Join(p, openedFn)); err == nil {
			e.opened, _ = strconv.ParseInt(string(b), 10, 64)
		}
		total += e.size
		if p != keep && !strings.HasPrefix(n.Name(), tmpPrefix) {
			all = append(all, e)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].opened < all[j].opened })
	for _, e := range all {
		if total <= k.capBytes {
			return
		}
		if os.RemoveAll(e.path) == nil {
			total -= e.size
		}
	}
}

func dirSize(dir string) (n int64) {
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if i, err := e.Info(); err == nil {
			n += i.Size()
		}
	}
	return n
}

// Clear deletes every cached index not in use ("Clear index cache").
func (k *Cache) Clear() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		os.RemoveAll(filepath.Join(k.dir, e.Name())) // an entry in use can't be deleted: skipped
	}
	return nil
}

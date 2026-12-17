package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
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
	mu       *sync.Mutex // the folder's lock in this process: shared by every Cache on it
}

// cacheLocks holds one lock per cache folder, so two Caches on one folder in one process share it.
var cacheLocks sync.Map

const (
	tmpPrefix  = "tmp-"         // an entry being built
	delPrefix  = "del-"         // an entry being deleted
	tmpMaxAge  = 24 * time.Hour // a tmp- folder untouched this long was left by a crash
	metaFixed  = 1 << 10        // meta's fields other than its tables, generously
	recordsFn  = "records"
	metaFn     = "meta"
	openedFn   = "opened" // the time the entry was last opened, for eviction (D66)
	lockFn     = "lock"   // locked while an entry is committed or deleted, across processes
	headHashed = 64 << 10
)

// OpenCache uses dir, creating it if needed, as a cache of at most capBytes. It fails if the
// folder's lock file can't be locked (#12).
func OpenCache(dir string, capBytes int64) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	mu, _ := cacheLocks.LoadOrStore(strings.ToLower(filepath.Clean(abs)), &sync.Mutex{})
	k := &Cache{dir: dir, capBytes: capBytes, mu: mu.(*sync.Mutex)}
	unlock, err := k.lock()
	if err != nil {
		return nil, err
	}
	unlock()
	return k, nil
}

// Open is Open(path), reusing a valid cached index of the capture, which then opens at once
// (D24), or building one. A damaged entry is deleted and the capture indexed again (D66). It
// fails if the folder's lock file can't be locked (#12): the capture can still open uncached.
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
		c.path, c.key = path, key
		return c, nil
	}
	unlock, err := k.lock()
	if err != nil {
		return nil, err
	}
	k.remove(final) // missing or damaged; in use by another window: kept, and the commit below fails
	unlock()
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
	c.entry, c.path, c.key = e, path, key
	return c, nil
}

// captureKey is D23's key: path, size, modification time and a hash of the header.
func captureKey(f *os.File, path string, info os.FileInfo) ([32]byte, error) {
	if !info.Mode().IsRegular() { // a pipe, console or device can block the read for good (#18)
		return [32]byte{}, fmt.Errorf("%s: not a file", path)
	}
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
	rf, err := os.Open(filepath.Join(dir, recordsFn))
	if err != nil {
		return nil
	}
	info, err := rf.Stat()
	mi, merr := os.Stat(filepath.Join(dir, metaFn))
	if err != nil || merr != nil || mi.Size() > metaBound(info.Size()) {
		rf.Close()
		return nil
	}
	mb, err := os.ReadFile(filepath.Join(dir, metaFn))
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
	x.onDamage = deleteMeta(dir)
	x.read.Store(x.total)
	x.changes.Add(1)
	touch(dir)
	capture.Close() // a cached index doesn't need the capture
	done := make(chan struct{})
	close(done)
	return &Capture{View: &View{x: x}, cancel: func() {}, done: done, entry: &entry{k: k, key: key, final: dir, kept: true}}
}

// entry is a capture's cache entry: being built, or kept (built and renamed in this session, or
// reopened). kept and final are read under k.lock.
type entry struct {
	k          *Cache
	key        [32]byte
	tmp, final string
	kept       bool // renamed into place: kept after the capture closes

	saving  sync.Mutex // serialises the findings file's writes and reads, and guards the fields below
	onDisk  bool       // the findings file holds a set with diskKey
	diskKey [32]byte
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
	// under the write lock, so no query is reading, rename, and open it again. The folder's lock
	// keeps Clear and eviction, in any process, away meanwhile; without it the entry isn't kept.
	unlock, err := e.k.lock()
	if err != nil {
		return
	}
	x.mu.Lock()
	x.file.Close()
	dir := e.tmp
	if os.Rename(e.tmp, e.final) == nil {
		dir, e.kept = e.final, true
		x.onDamage = deleteMeta(e.final)
	}
	rf, err := os.OpenFile(filepath.Join(dir, recordsFn), os.O_RDWR, 0)
	if err != nil {
		x.file = failed{err}
	} else {
		x.file = rf
	}
	x.mu.Unlock()
	unlock()
	if e.kept {
		e.saveFindings(x) // a set handed over while the entry was being built
		e.k.evict(e.final)
	}
}

// discard deletes an entry that wasn't kept, after its capture closed its file.
func (e *entry) discard() {
	if !e.kept {
		os.RemoveAll(e.tmp)
	}
}

// lock takes the folder's lock, in this process and across processes (two PulseMaps), and
// returns its release. A lock file that can't be opened or locked is an error, never ignored:
// without it two PulseMaps could race (#9, #12).
func (k *Cache) lock() (func(), error) {
	k.mu.Lock()
	f, err := os.OpenFile(filepath.Join(k.dir, lockFn), os.O_RDWR|os.O_CREATE, 0o600)
	if err == nil {
		if err = lockFile(f); err != nil {
			f.Close()
		}
	}
	if err != nil {
		k.mu.Unlock()
		return nil, fmt.Errorf("index cache lock: %w", err)
	}
	return func() {
		f.Close()
		k.mu.Unlock()
	}, nil
}

// deleteMeta is an index's answer to a damaged block (D66): without its meta file the entry is
// deleted and built again the next time its capture opens.
func deleteMeta(dir string) func() {
	return func() { os.Remove(filepath.Join(dir, metaFn)) }
}

// metaBound is the largest meta file an entry whose records file is recordsSize bytes can have:
// its tables as large as its records and the caps allow (D34) and one directory entry per chunk
// and block. A larger one is refused unread.
func metaBound(recordsSize int64) int64 {
	eps, convs, flows, chunks := tableLimits(recordsSize / recordSize)
	blocks := recordsSize/recordSize/blockLen + chunks
	return metaFixed + eps*17 + convs*8 + flows*flowMetaSize + chunks*chunkMetaSize + blocks*int64(blockMetaSize) + macTableBound
}

// remove deletes the entry folder dir unless it is in use. It renames the folder first, which
// Windows refuses while a file in it is open, so an entry in use is skipped whole rather than
// losing some of its files. Under k.lock.
func (k *Cache) remove(dir string) bool {
	var nonce [8]byte
	rand.Read(nonce[:])
	gone := filepath.Join(k.dir, delPrefix+hex.EncodeToString(nonce[:]))
	if os.Rename(dir, gone) != nil {
		return false
	}
	os.RemoveAll(gone)
	return true
}

// leftover reports whether a folder in the cache is no entry's: a deletion that didn't finish,
// or a build untouched for tmpMaxAge, which a crash left behind. Builds in progress are not.
func leftover(dir, name string) bool {
	if strings.HasPrefix(name, delPrefix) {
		return true
	}
	if !strings.HasPrefix(name, tmpPrefix) {
		return false
	}
	newest := time.Time{}
	if i, err := os.Stat(dir); err == nil {
		newest = i.ModTime()
	}
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if i, err := e.Info(); err == nil && i.ModTime().After(newest) {
			newest = i.ModTime()
		}
	}
	return time.Since(newest) > tmpMaxAge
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
// skipping entries in use (D66). Builds in progress don't count: they are counted once kept.
// Leftovers are deleted.
func (k *Cache) evict(keep string) {
	unlock, err := k.lock()
	if err != nil {
		return
	}
	defer unlock()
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
		switch {
		case !n.IsDir(): // the lock
			continue
		case leftover(p, n.Name()):
			k.remove(p)
			continue
		case strings.HasPrefix(n.Name(), tmpPrefix):
			continue
		}
		e := ent{path: p, size: dirSize(p)}
		if b, err := os.ReadFile(filepath.Join(p, openedFn)); err == nil {
			e.opened, _ = strconv.ParseInt(string(b), 10, 64)
		}
		total += e.size
		if p != keep {
			all = append(all, e)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].opened < all[j].opened })
	for _, e := range all {
		if total <= k.capBytes {
			return
		}
		if k.remove(e.path) {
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

// Clear deletes every cached index not in use ("Clear index cache"), and leftovers. Indexes
// being built are left to finish.
func (k *Cache) Clear() error {
	unlock, err := k.lock()
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(k.dir, e.Name())
		if e.IsDir() && (leftover(p, e.Name()) || !strings.HasPrefix(e.Name(), tmpPrefix)) {
			k.remove(p)
		}
	}
	return nil
}

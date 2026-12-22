package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the index cache's lifecycle (D23, D62, D66).

// copyCapture copies a testdata capture to dir under name.
func copyCapture(t *testing.T, dir, src, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, mustRead(t, "../../testdata/"+src), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// summary is what a capture answers, to compare a fresh index with a cached one.
type summary struct {
	Stats    Stats
	Start    time.Time
	Span     Window
	Eps      []Endpoint
	Convs    []Conversation
	Flows    []Flow
	Activity []Bucket
	ConvAct  []ConversationActivity
	FlowAct  []FlowActivity
	Pulses   PulseSlices
	Packets  []Packet
}

func summarise(c *Capture) summary {
	s := summary{Stats: c.Stats(), Start: c.Start(), Span: c.Span(), Eps: c.Endpoints(), Convs: c.Conversations(), Flows: c.Flows()}
	s.Activity = c.Activity(s.Span, 97)
	s.ConvAct = c.ConversationActivity(s.Span)
	s.FlowAct = c.FlowActivity(Window{s.Span.Start, s.Span.End / 2})
	s.Pulses = c.Pulses(s.Span.End/13+1, 3, 5)
	c.Packets(s.Span, func(p Packet) bool { s.Packets = append(s.Packets, p); return true })
	return s
}

func entries(t *testing.T, dir string) (done, tmp []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if !e.IsDir() { // the lock
			continue
		}
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			tmp = append(tmp, e.Name())
		} else {
			done = append(done, e.Name())
		}
	}
	return done, tmp
}

func openCached(t *testing.T, k *Cache, path string) *Capture {
	t.Helper()
	c, err := k.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	return c
}

func TestCacheReopensWithoutReading(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	path := copyCapture(t, dir, "flows.pcapng", "a.pcapng")
	c := openCached(t, k, path)
	fresh := summarise(c)
	if p := c.Progress(); !p.Done || p.Err != nil || p.NotKept {
		t.Fatalf("progress %+v", p)
	}
	c.Close()
	done, tmp := entries(t, k.dir)
	if len(done) != 1 || len(tmp) != 0 {
		t.Fatalf("entries %v, temporary %v; want one entry", done, tmp)
	}
	c2, err := k.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if p := c2.Progress(); !p.Done || p.BytesRead != p.TotalBytes {
		t.Fatalf("a cached index must open done at once: %+v", p)
	}
	if got := summarise(c2); !reflect.DeepEqual(got, fresh) {
		t.Fatalf("cached index answers differently:\n got %+v\nwant %+v", got.Stats, fresh.Stats)
	}
	// And the same answers as an uncached open.
	u, _ := Open(path)
	u.Wait()
	defer u.Close()
	if got := summarise(u); !reflect.DeepEqual(got, fresh) {
		t.Fatal("uncached and cached indexes differ")
	}
}

// TestCacheReopensWithoutPackets: a capture with no IP packet has no start, reopened from the cache
// too (#94).
func TestCacheReopensWithoutPackets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.pcap")
	if err := os.WriteFile(path, pcapOf(t, timed{0, eth(0x88cc, make([]byte, 40))}), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := OpenCache(filepath.Join(dir, "index"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		c := openCached(t, k, path)
		if built(c) != (i == 0) || !c.Start().IsZero() || c.Stats().NonIP != 1 {
			t.Errorf("open %d: built %v, start %v, stats %+v; want no start", i+1, built(c), c.Start(), c.Stats())
		}
		c.Close()
	}
}

func TestCacheDiscardsCancelled(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	big, _, _ := shuffledCapture(t, 8*chunkLen, 0) // long enough to cancel before it ends
	path := filepath.Join(dir, "big.pcap")
	os.WriteFile(path, big, 0o600)
	c, err := k.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Cancel()
	if !c.Progress().Cancelled {
		t.Skip("indexing ended before Cancel")
	}
	c.Close()
	if done, tmp := entries(t, k.dir); len(done)+len(tmp) != 0 {
		t.Fatalf("a cancelled index must be discarded: %v %v", done, tmp)
	}
}

func TestCacheRebuildsDamagedEntries(t *testing.T) {
	for _, damage := range []string{"meta byte", "meta cut", "meta older version", "records cut", "records flow", "records time and size"} {
		t.Run(damage, func(t *testing.T) {
			dir := t.TempDir()
			k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
			path := copyCapture(t, dir, "small.pcapng", "a.pcapng")
			c := openCached(t, k, path)
			want := summarise(c)
			c.Close()
			done, _ := entries(t, k.dir)
			meta, recs := filepath.Join(k.dir, done[0], metaFn), filepath.Join(k.dir, done[0], recordsFn)
			mb, rb := mustRead(t, meta), mustRead(t, recs)
			switch damage {
			case "meta byte":
				mb[len(mb)/2] ^= 1
				os.WriteFile(meta, mb, 0o600)
			case "meta cut":
				os.WriteFile(meta, mb[:len(mb)-7], 0o600)
			case "meta older version": // intact, but of the format before: rebuilt once
				binary.LittleEndian.PutUint32(mb[4:], metaVersion-1)
				sum := sha256.Sum256(mb[:len(mb)-32])
				copy(mb[len(mb)-32:], sum[:])
				os.WriteFile(meta, mb, 0o600)
			case "records cut":
				os.WriteFile(recs, rb[:len(rb)-24], 0o600)
			case "records flow": // same length, a flow ID past the table: caught when read
				rb[20], rb[21], rb[22] = 0xff, 0xff, 0x7f
				os.WriteFile(recs, rb, 0o600)
			case "records time and size": // IDs intact: only the block's CRC tells
				rb[16] ^= 0x40
				rb[24+7] ^= 0x10
				os.WriteFile(recs, rb, 0o600)
			}
			c2 := openCached(t, k, path)
			got := summarise(c2)
			if strings.HasPrefix(damage, "meta ") && !built(c2) {
				t.Fatal("the damaged entry was reused")
			}
			if strings.HasPrefix(damage, "records ") && !strings.HasSuffix(damage, "cut") {
				// Found when the block is read: reported, and the entry is rebuilt at the next open.
				if c2.Progress().Err == nil {
					t.Fatal("a damaged block must be reported")
				}
				c2.Close()
				c2 = openCached(t, k, path)
				if !built(c2) {
					t.Fatal("the damaged entry was reused")
				}
				got = summarise(c2)
			}
			defer c2.Close()
			if !reflect.DeepEqual(got, want) || c2.Progress().Err != nil {
				t.Fatalf("rebuilt index differs or failed: %+v", c2.Progress())
			}
		})
	}
}

func TestCacheKeyChangesWithTheFile(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	path := copyCapture(t, dir, "small.pcap", "a.pcap")
	openCached(t, k, path).Close()
	os.WriteFile(path, mustRead(t, "../../testdata/malformed.pcap"), 0o600)
	os.Chtimes(path, time.Now(), time.Now().Add(time.Hour))
	c := openCached(t, k, path)
	defer c.Close()
	if c.Stats().MalformedTotal() == 0 {
		t.Fatal("a changed capture must get a fresh index")
	}
}

func TestCacheTooLargeIsNotKept(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1000)
	c := openCached(t, k, copyCapture(t, dir, "small.pcap", "a.pcap"))
	if !c.Progress().NotKept || c.Stats().IP == 0 {
		t.Fatalf("progress %+v: want NotKept and the index usable", c.Progress())
	}
	c.Close()
	if done, tmp := entries(t, k.dir); len(done)+len(tmp) != 0 {
		t.Fatalf("an index over the cap is deleted at close: %v %v", done, tmp)
	}
}

func TestCacheEvictsLeastRecentlyOpened(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	a := copyCapture(t, dir, "small.pcap", "a.pcap")
	b := copyCapture(t, dir, "small.pcapng", "b.pcapng")
	cc := copyCapture(t, dir, "malformed.pcap", "c.pcap")
	openCached(t, k, a).Close()
	time.Sleep(10 * time.Millisecond)
	openCached(t, k, b).Close()
	time.Sleep(10 * time.Millisecond)
	openCached(t, k, a).Close() // a is now more recent than b
	done, _ := entries(t, k.dir)
	k.capBytes = dirSize(filepath.Join(k.dir, done[0])) + dirSize(filepath.Join(k.dir, done[1])) - 1
	keyB := keyOf(t, b)
	openCached(t, k, cc).Close() // over the cap: b goes
	done, _ = entries(t, k.dir)
	if len(done) != 2 {
		t.Fatalf("entries %v, want 2", done)
	}
	for _, d := range done {
		if d == keyB {
			t.Fatal("the least recently opened entry must go first")
		}
	}
}

func keyOf(t *testing.T, path string) string {
	f, _ := os.Open(path)
	defer f.Close()
	info, _ := f.Stat()
	key, err := captureKey(f, path, info)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key[:16])
}

func TestCacheClear(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	openCached(t, k, copyCapture(t, dir, "small.pcap", "a.pcap")).Close()
	if err := k.Clear(); err != nil {
		t.Fatal(err)
	}
	if done, tmp := entries(t, k.dir); len(done)+len(tmp) != 0 {
		t.Fatalf("left %v %v", done, tmp)
	}
}

// A lock file that can't be opened is reported, never ignored (#12): OpenCache fails, and so do
// Open and Clear on a Cache whose lock file went bad later; the capture still opens uncached.
func TestCacheLockFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	if err := os.MkdirAll(filepath.Join(bad, lockFn), 0o700); err != nil { // a folder can't be locked
		t.Fatal(err)
	}
	if k, err := OpenCache(bad, 1<<30); err == nil || k != nil {
		t.Fatalf("OpenCache with a bad lock file: %v, %v", k, err)
	}

	good := filepath.Join(dir, "index")
	k, err := OpenCache(good, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(good, lockFn)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(good, lockFn), 0o700); err != nil {
		t.Fatal(err)
	}
	path := copyCapture(t, dir, "small.pcap", "a.pcap")
	if c, err := k.Open(path); err == nil || c != nil {
		t.Fatalf("Open with a bad lock file: %v, %v", c, err)
	}
	if err := k.Clear(); err == nil {
		t.Fatal("Clear with a bad lock file: no error")
	}
	c, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// FuzzReadMeta feeds damaged meta files, checksum fixed up so the checks behind it are reached,
// to the index reader; an accepted one must answer queries without panicking (D66).
func FuzzReadMeta(f *testing.F) {
	c, err := Open("../../testdata/flows.pcapng")
	if err != nil {
		f.Fatal(err)
	}
	c.Wait()
	var key [32]byte
	c.x.mu.RLock()
	meta := writeMeta(c.x, key)
	recs := make([]byte, c.x.fileEnd)
	c.x.file.ReadAt(recs, 0)
	c.x.mu.RUnlock()
	c.Close()
	f.Add(meta[:len(meta)-32], recs)
	flt, _ := ParseFilter("tcp or src net 10.0.0.0/8")
	f.Fuzz(func(t *testing.T, body, recs []byte) {
		sum := sha256.Sum256(body)
		x, err := readMeta(append(body[:len(body):len(body)], sum[:]...), key, int64(len(recs)))
		if err != nil {
			return
		}
		// Fix up each block's CRC as for meta's checksum, so mutated records reach the other
		// checks and the queries.
		for ci := range x.chunks {
			c := &x.chunks[ci]
			for bi := range c.blocks {
				from := c.pos + int64(bi)*blockLen*recordSize
				c.blocks[bi].crc = crc32.Checksum(recs[from:from+c.count(bi)*recordSize], castagnoli)
			}
		}
		x.file = &memBacking{b: recs}
		fp := newFilterPass(flt)
		for _, v := range []*View{{x: x}, {x: x, pass: fp}} {
			if v.pass != nil {
				fp.run(x) // the filter's pass, here and now: the index is finished
			}
			span := v.Span()
			v.Activity(span, 50)
			v.ProtocolActivity(Window{span.Start, span.End / 2})
			v.ConversationActivity(Window{span.Start, span.End / 2})
			v.FlowActivity(span)
			width := max(1, (span.End-span.Start)/9)
			v.Pulses(width, int(floorDiv(int64(span.Start), int64(width)))-1, 11)
			v.Packets(span, func(p Packet) bool { return true })
		}
	})
}

// FuzzCacheOps runs a sequence of operations on a cache folder shared by two Caches (two
// windows): opening and closing captures, Clear, eviction, a crash's leftovers and damaged files.
// Whatever happens, a capture that reports no error answers as an uncached one, and the folder
// always recovers: closing everything and opening again gives the right answers.
func FuzzCacheOps(f *testing.F) {
	f.Add([]byte{0, 1, 3, 0, 2, 6, 2, 0, 4, 5, 1, 7, 2, 2, 0})
	f.Add([]byte{0, 2, 6, 0, 2, 0, 8, 3, 1})
	dir := f.TempDir()
	paths := []string{copyCaptureF(f, dir, "small.pcap", "a.pcap"), copyCaptureF(f, dir, "small.pcapng", "b.pcapng")}
	var want []summary
	for _, p := range paths {
		c, err := Open(p)
		if err != nil {
			f.Fatal(err)
		}
		c.Wait()
		want = append(want, summarise(c))
		c.Close()
	}
	run := 0
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 24 {
			ops = ops[:24]
		}
		run++
		folder := filepath.Join(dir, "index"+strconv.Itoa(run))
		k1, _ := OpenCache(folder, 1<<30)
		k2, _ := OpenCache(folder, 1<<30)
		type open struct {
			c *Capture
			i int
		}
		var opened []open
		check := func(o open) {
			if got := summarise(o.c); o.c.Progress().Err == nil && !reflect.DeepEqual(got, want[o.i]) {
				t.Fatalf("ops %v: capture %d answers wrongly without an error", ops, o.i)
			}
		}
		closeAll := func() {
			for _, o := range opened {
				check(o)
				o.c.Close()
			}
			opened = nil
		}
		defer closeAll()
		for j, op := range ops {
			i := j % 2
			switch op % 9 {
			case 0, 1:
				k := []*Cache{k1, k2}[op%2]
				c, err := k.Open(paths[i])
				if err != nil {
					t.Fatalf("ops %v: open: %v", ops, err)
				}
				c.Wait()
				opened = append(opened, open{c, i})
			case 2:
				if len(opened) > 0 {
					check(opened[0])
					opened[0].c.Close()
					opened = opened[1:]
				}
			case 3:
				k2.Clear()
			case 4:
				k1.capBytes = 1
				k1.evict("")
				k1.capBytes = 1 << 30
			case 5: // a crash's leftovers
				for _, name := range []string{tmpPrefix + "00000000000000aa", delPrefix + "00000000000000bb"} {
					p := filepath.Join(folder, name)
					os.Mkdir(p, 0o700)
					os.WriteFile(filepath.Join(p, recordsFn), make([]byte, 100), 0o600)
					os.Chtimes(p, time.Now().Add(-2*tmpMaxAge), time.Now().Add(-2*tmpMaxAge))
				}
			case 6, 7: // damage a file of each entry: refused when open, which is fine
				es, _ := os.ReadDir(folder)
				for _, e := range es {
					fn := filepath.Join(folder, e.Name(), []string{recordsFn, metaFn}[op%9-6])
					if b, err := os.ReadFile(fn); err == nil && len(b) > 0 {
						b[(j*7919)%len(b)] ^= 0x10
						os.WriteFile(fn, b, 0o600)
					}
				}
			case 8:
				closeAll()
			}
		}
		closeAll()
		defer os.RemoveAll(folder)
		for i, p := range paths { // the folder recovers: at worst one open finds the damage
			for try := range 2 {
				c, err := k1.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				c.Wait()
				got, err := summarise(c), c.Progress().Err
				c.Close()
				if err == nil && reflect.DeepEqual(got, want[i]) {
					break
				}
				if try == 1 {
					t.Fatalf("ops %v: capture %d still wrong after reopening: %v", ops, i, err)
				}
			}
		}
	})
}

func copyCaptureF(f *testing.F, dir, src, name string) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, mustReadF(f, "../../testdata/"+src), 0o600); err != nil {
		f.Fatal(err)
	}
	return p
}

// Clear running all the time, from a second Cache on the folder as a second window would, never
// breaks a capture being opened, indexed, committed or reopened (#9).
func TestCacheClearWhileOpening(t *testing.T) {
	dir := t.TempDir()
	k1, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	k2, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	path := copyCapture(t, dir, "flows.pcapng", "a.pcapng")
	ref, _ := Open(path)
	ref.Wait()
	want := summarise(ref)
	ref.Close()
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			k2.Clear()
		}
	}()
	defer func() { stop.Store(true); <-done }()
	for i := range 60 {
		c := openCached(t, k1, path)
		got := summarise(c)
		if err := c.Progress().Err; err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("open %d: error %v, same answers %v", i, err, reflect.DeepEqual(got, want))
		}
		c.Close()
	}
}

// Clear and eviction skip an entry in use whole (D66): the capture keeps answering, and on
// Windows, which refuses to rename a folder holding an open file, the entry survives (#9).
func TestCacheSkipsEntriesInUse(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	path := copyCapture(t, dir, "small.pcapng", "a.pcapng")
	c := openCached(t, k, path)
	want := summarise(c)
	c.Close()
	c = openCached(t, k, path) // from the cache
	if built(c) {
		t.Fatal("expected a cached reopen")
	}
	k.Clear()
	k.capBytes = 0
	k.evict("")
	if got := summarise(c); !reflect.DeepEqual(got, want) || c.Progress().Err != nil {
		t.Fatalf("the open capture broke: %+v", c.Progress())
	}
	c.Close()
	if runtime.GOOS != "windows" {
		return // elsewhere an open file can be deleted; the capture above kept answering
	}
	k.capBytes = 1 << 30
	c = openCached(t, k, path)
	defer c.Close()
	if built(c) {
		t.Fatal("the entry in use was deleted")
	}
}

// Folders left by a crash are deleted once a day old and never count against the cap; a build
// in progress is left alone and not counted either (#9).
func TestCacheLeftovers(t *testing.T) {
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	a := copyCapture(t, dir, "small.pcap", "a.pcap")
	b := copyCapture(t, dir, "small.pcapng", "b.pcapng")
	openCached(t, k, a).Close()
	done, _ := entries(t, k.dir)
	one := dirSize(filepath.Join(k.dir, done[0]))
	k.capBytes = one * 10
	plant := func(name string, age time.Duration) string {
		p := filepath.Join(k.dir, name)
		os.Mkdir(p, 0o700)
		f := filepath.Join(p, recordsFn)
		os.WriteFile(f, make([]byte, one*20), 0o600)
		old := time.Now().Add(-age)
		os.Chtimes(f, old, old)
		os.Chtimes(p, old, old)
		return p
	}
	orphan := plant(tmpPrefix+"00000000000000aa", 2*tmpMaxAge)
	building := plant(tmpPrefix+"00000000000000bb", 0)
	deleting := plant(delPrefix+"00000000000000cc", 0)
	openCached(t, k, b).Close() // commits, then evicts
	for _, p := range []string{orphan, deleting} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("leftover %s not deleted", filepath.Base(p))
		}
	}
	if _, err := os.Stat(building); err != nil {
		t.Error("a build in progress was deleted")
	}
	if done, _ := entries(t, k.dir); len(done) != 2 {
		t.Fatalf("entries %v: a build in progress counted against the cap", done)
	}
	k.Clear()
	if _, err := os.Stat(building); err != nil {
		t.Error("Clear deleted a build in progress")
	}
}

// A meta file larger than its records allow is refused unread, and table counts past the caps
// are refused before anything is allocated for them (#9).
func TestMetaIsBounded(t *testing.T) {
	var key [32]byte
	b := append([]byte(metaMagic), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(b[4:], metaVersion)
	b = append(b, key[:]...)
	b = append(b, make([]byte, 8*4+8*4+8*numMalformed+1)...) // zero header and stats: consistent
	body := 64 << 20
	b = binary.LittleEndian.AppendUint32(b, uint32(body/5))
	b = append(b, make([]byte, body)...)
	sum := sha256.Sum256(b)
	b = append(b, sum[:]...)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := readMeta(b, key, 0)
	runtime.ReadMemStats(&m1)
	if err == nil || m1.TotalAlloc-m0.TotalAlloc > 1<<20 {
		t.Fatalf("readMeta: %v after allocating %d KiB", err, (m1.TotalAlloc-m0.TotalAlloc)>>10)
	}
	if int64(len(b)) <= metaBound(0) {
		t.Fatalf("a %d MiB meta is within the bound for an empty index", len(b)>>20)
	}
	dir := t.TempDir()
	k, _ := OpenCache(filepath.Join(dir, "index"), 1<<30)
	path := copyCapture(t, dir, "small.pcapng", "a.pcapng")
	openCached(t, k, path).Close()
	done, _ := entries(t, k.dir)
	e := filepath.Join(k.dir, done[0])
	mb := mustRead(t, filepath.Join(e, metaFn))
	big := append(mb, make([]byte, metaBound(dirSize(e)))...) // a valid meta, padded past the bound
	os.WriteFile(filepath.Join(e, metaFn), big, 0o600)
	c := openCached(t, k, path)
	defer c.Close()
	if !built(c) {
		t.Fatal("an oversized meta was read")
	}
}

// Totals that wrap around int64 to the right sum are refused (#9).
func TestMetaTotalsDontWrap(t *testing.T) {
	c, err := Open("../../testdata/flows.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	var key [32]byte
	x := c.x
	x.mu.Lock()
	defer x.mu.Unlock()
	recs := make([]byte, x.fileEnd)
	x.file.ReadAt(recs, 0)
	for _, d := range [][2]int{{0, 0}, {0, 1}, {1, 0}, {1, 1}} { // 4 × 2^62 = 2^64: wraps to the same sum
		x.flowTotals[d[0]][d[1]].Packets += 1 << 62
	}
	if _, err := readMeta(writeMeta(x, key), key, int64(len(recs))); err == nil {
		t.Error("wrapped flow totals accepted")
	}
	for _, d := range [][2]int{{0, 0}, {0, 1}, {1, 0}, {1, 1}} {
		x.flowTotals[d[0]][d[1]].Packets -= 1 << 62
	}
	bl := &x.chunks[0].blocks[0]
	bl.totals[0].Packets += 1 << 62
	bl.totals[1].Packets += 1 << 62
	bl.totals[2].Packets += 1 << 62
	bl.totals[3].Packets += 1 << 62
	if _, err := readMeta(writeMeta(x, key), key, int64(len(recs))); err == nil {
		t.Error("wrapped block totals accepted")
	}
	for p := range bl.totals {
		bl.totals[p].Packets -= 1 << 62
	}
	if _, err := readMeta(writeMeta(x, key), key, int64(len(recs))); err != nil {
		t.Errorf("the restored meta is refused: %v", err)
	}
}

// A second PulseMap clearing the cache all the time, in its own process, never breaks a capture
// being opened, indexed, committed or reopened here (#9).
func TestCacheClearFromAnotherProcess(t *testing.T) {
	if d := os.Getenv("PULSEMAP_CLEAR_LOOP"); d != "" { // the other process
		k, _ := OpenCache(d, 1<<30)
		for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); { // the end, if the first process dies
			k.Clear()
			if _, err := os.Stat(filepath.Join(d, "stop")); err == nil {
				return
			}
		}
		return
	}
	dir := t.TempDir()
	folder := filepath.Join(dir, "index")
	k, _ := OpenCache(folder, 1<<30)
	path := copyCapture(t, dir, "flows.pcapng", "a.pcapng")
	ref, _ := Open(path)
	ref.Wait()
	want := summarise(ref)
	ref.Close()
	other := exec.Command(os.Args[0], "-test.run=^TestCacheClearFromAnotherProcess$")
	other.Env = append(os.Environ(), "PULSEMAP_CLEAR_LOOP="+folder)
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		os.WriteFile(filepath.Join(folder, "stop"), nil, 0o600)
		other.Wait()
	}()
	// It can clear an entry only between two opens, and may start late or be slow on a loaded
	// machine (#102): go on until it has cleared one.
	bad, rebuilt, opens := 0, 0, 0
	for end := time.Now().Add(2 * time.Minute); opens < 150 || rebuilt == 0 && time.Now().Before(end); opens++ {
		i := opens
		c, err := k.Open(path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		c.Wait()
		if built(c) && i > 0 {
			rebuilt++ // the other process cleared the entry since the last open
		}
		got := summarise(c)
		if err := c.Progress().Err; err != nil || !reflect.DeepEqual(got, want) {
			bad++
			t.Logf("open %d: error %v, same answers %v", i, err, reflect.DeepEqual(got, want))
		}
		c.Close()
	}
	if bad > 0 || rebuilt == 0 {
		t.Fatalf("%d of %d opens broken by a Clear in another process; %d rebuilt (0: it never cleared)", bad, opens, rebuilt)
	}
	t.Logf("%d of %d opens rebuilt after the other process cleared", rebuilt, opens)
}

// built reports whether c built its index rather than reopening a cached one.
func built(c *Capture) bool { return c.entry != nil && c.entry.tmp != "" }

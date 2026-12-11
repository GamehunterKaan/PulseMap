package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	Pulses   []Pulse
	Packets  []Packet
}

func summarise(c *Capture) summary {
	s := summary{Stats: c.Stats(), Start: c.Start(), Span: c.Span(), Eps: c.Endpoints(), Convs: c.Conversations(), Flows: c.Flows()}
	s.Activity = c.Activity(s.Span, 97)
	s.ConvAct = c.ConversationActivity(s.Span)
	s.FlowAct = c.FlowActivity(Window{s.Span.Start, s.Span.End / 2})
	s.Pulses = c.Pulses(Window{s.Span.End / 4, s.Span.End / 2}, 13)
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
	for _, damage := range []string{"meta byte", "meta cut", "records cut", "records flow"} {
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
			case "records cut":
				os.WriteFile(recs, rb[:len(rb)-24], 0o600)
			case "records flow": // same length, a flow ID past the table: caught when read
				rb[20], rb[21], rb[22] = 0xff, 0xff, 0x7f
				os.WriteFile(recs, rb, 0o600)
			}
			c2 := openCached(t, k, path)
			defer c2.Close()
			got := summarise(c2)
			if damage == "records flow" {
				if c2.Progress().Err == nil {
					t.Fatal("a damaged block must be reported")
				}
				return
			}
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
	f.Add(meta[:len(meta)-32])
	f.Fuzz(func(t *testing.T, body []byte) {
		sum := sha256.Sum256(body)
		x, err := readMeta(append(body[:len(body):len(body)], sum[:]...), key, int64(len(recs)))
		if err != nil {
			return
		}
		x.file = &memBacking{b: recs}
		v := &View{x: x}
		span := v.Span()
		v.Activity(span, 50)
		v.ConversationActivity(Window{span.Start, span.End / 2})
		v.Pulses(span, 9)
		v.Packets(span, func(p Packet) bool { return true })
	})
}

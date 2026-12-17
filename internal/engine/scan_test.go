package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// scanAll collects what ScanPackets passes, checking each batch's size.
func scanAll(t *testing.T, c *Capture, w Window) []Packet {
	t.Helper()
	var got []Packet
	err := c.ScanPackets(context.Background(), w, func(b []Packet) bool {
		if len(b) == 0 || len(b) > scanBatch {
			t.Errorf("a batch of %d", len(b))
		}
		got = append(got, b...)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestScanPackets: the scan gives what Packets gives, in the same order, across chunks that
// overlap in time, whole and windowed; it leaves the block cache alone (D196).
func TestScanPackets(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	if len(c.x.chunks) < 3 {
		t.Fatalf("%d chunks; the test needs several", len(c.x.chunks))
	}
	span := c.Span()
	third := (span.End - span.Start) / 3
	for _, w := range []Window{span, {span.Start + third, span.End - third}, {span.End, span.End + time.Second}} {
		got := scanAll(t, c, w)
		if n := len(c.x.cache.byPos); n != 0 {
			t.Errorf("the scan put %d blocks in the cache", n)
		}
		var want []Packet
		c.Packets(w, func(p Packet) bool { want = append(want, p); return true })
		if !slices.Equal(got, want) {
			t.Errorf("window %v: scanned %d packets, Packets gives %d, or in another order", w, len(got), len(want))
		}
		c.x.cache = blockCache{}
	}
}

// TestScanPacketsStops: fn returning false, a done context, and Close from inside fn, which
// only works because fn runs without the index's lock.
func TestScanPacketsStops(t *testing.T) {
	b, _, _ := shuffledCapture(t, 2*chunkLen, 10*time.Millisecond)
	c := openBytes(t, b)
	calls := 0
	if err := c.ScanPackets(context.Background(), everything, func([]Packet) bool { calls++; return false }); err != nil || calls != 1 {
		t.Errorf("stopped by fn: %v after %d calls", err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.ScanPackets(ctx, everything, func([]Packet) bool { cancel(); return true }); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	var err error
	within(t, 10*time.Second, "Close inside fn", func() {
		err = c.ScanPackets(context.Background(), everything, func([]Packet) bool { c.Close(); return true })
	})
	if !errors.Is(err, ErrClosed) {
		t.Errorf("closed during the scan: %v", err)
	}
	if err := c.ScanPackets(context.Background(), everything, func([]Packet) bool { return true }); !errors.Is(err, ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// TestScanPacketsWhileIndexing: before indexing has ended the scan refuses with ErrIndexing.
func TestScanPacketsWhileIndexing(t *testing.T) {
	b := nPcap(3000, 0)
	pr, pw := io.Pipe()
	go pw.Write(b[:len(b)/2])
	c, err := open(pr, nil, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	t.Cleanup(func() { pw.CloseWithError(io.ErrClosedPipe) })
	if err := c.ScanPackets(context.Background(), everything, func([]Packet) bool { return true }); !errors.Is(err, ErrIndexing) {
		t.Errorf("while indexing: %v", err)
	}
}

// TestScanPacketsDamagedBlock: a block of a cached index that fails its check ends the scan with
// an error rather than leaving its packets out (D196 R7).
func TestScanPacketsDamagedBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.pcap")
	if err := os.WriteFile(path, nPcap(3000, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := OpenCache(filepath.Join(dir, "index"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	c, err := k.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	c.Close()
	recs, _ := filepath.Glob(filepath.Join(dir, "index", "*", recordsFn))
	if len(recs) != 1 {
		t.Fatalf("records files: %v", recs)
	}
	f, err := os.OpenFile(recs[0], os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xee}, blockLen*recordSize+16); err != nil { // the second block
		t.Fatal(err)
	}
	f.Close()
	if c, err = k.Open(path); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	n := 0
	err = c.ScanPackets(context.Background(), everything, func(b []Packet) bool { n += len(b); return true })
	if !errors.Is(err, errBadMeta) || n >= 3000 {
		t.Errorf("scanned %d packets of 3000, err %v", n, err)
	}
}

package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the untrusted-input review's engine findings (#18).

// nPcap is a pcap of n UDP packets, each padded by pad bytes, one millisecond apart.
func nPcap(n, pad int) []byte {
	le := binary.LittleEndian
	b := make([]byte, 24)
	le.PutUint32(b[0:], 0xa1b2c3d4)
	le.PutUint16(b[4:], 2)
	le.PutUint16(b[6:], 4)
	le.PutUint32(b[16:], 262144)
	le.PutUint32(b[20:], 1)
	fr := append(append([]byte{}, udpFrame...), make([]byte, pad)...)
	for i := range n {
		h := make([]byte, 16)
		le.PutUint32(h[0:], uint32(1577836800+i/1000))
		le.PutUint32(h[4:], uint32(i%1000)*1000)
		le.PutUint32(h[8:], uint32(len(fr)))
		le.PutUint32(h[12:], uint32(len(fr)))
		b = append(append(b, h...), fr...)
	}
	return b
}

var everything = Window{0, 1 << 62}

// 1. A cached block that fails its check is left out of queries; an export refuses rather than
// write too few packets.
func TestExportRefusesDamagedIndex(t *testing.T) {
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
	dst := filepath.Join(dir, "out.pcap")
	res, err := c.Export(context.Background(), dst, c.View, everything, ExportOptions{})
	if !errors.Is(err, errIndexDamaged) {
		t.Fatalf("exported %d packets of 3000, err %v", res.Packets, err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a file was written")
	}
}

// 5. A cached index's frame numbers are bounded by the capture's size, not trusted.
func TestExportBoundsFrameNumbers(t *testing.T) {
	c := openFile(t, t.TempDir(), "a.pcap", nPcap(3, 0))
	x := c.x
	if len(x.chunks) == 0 {
		t.Fatal("the records are still in the tail")
	}
	ch := &x.chunks[0]
	n := ch.count(0) * recordSize
	b := make([]byte, n)
	if _, err := x.file.ReadAt(b, ch.pos); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint64(b[8:], 1<<30) // the first record's frame number
	if _, err := x.file.WriteAt(b, ch.pos); err != nil {
		t.Fatal(err)
	}
	ch.blocks[0].crc = crc32.Checksum(b, castagnoli)
	x.cache = blockCache{}
	_, err := c.Export(context.Background(), filepath.Join(t.TempDir(), "out.pcap"), c.View, everything, ExportOptions{})
	if !errors.Is(err, errIndexDamaged) {
		t.Fatalf("err %v", err)
	}
}

// 4. A capture written to during the pass, keeping its size, is refused: on Windows no other
// program can open it for writing meanwhile (D147(4)); elsewhere the size-and-time check sees it.
func TestExportRefusesChangeDuringPass(t *testing.T) {
	dir := t.TempDir()
	b := nPcap(40000, 0)
	c := openFile(t, dir, "a.pcap", b)
	path := filepath.Join(dir, "a.pcap")
	once, refused := false, false
	_, err := c.Export(context.Background(), filepath.Join(dir, "out.pcap"), c.View, everything, ExportOptions{Progress: func(read, total int64) {
		if once {
			return
		}
		once = true
		time.Sleep(20 * time.Millisecond) // past the file system's time resolution
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			refused = true
			return
		}
		rec := int64(16 + len(udpFrame))
		f.WriteAt([]byte("AAAA"), 24+30000*rec+rec-4) // the last payload bytes of frame 30,001
		f.Close()
	}})
	switch {
	case runtime.GOOS == "windows" && !refused:
		t.Fatal("another program could open the capture for writing during the pass")
	case refused && err != nil:
		t.Fatalf("no write got in, yet: %v", err)
	case !refused && (err == nil || !strings.Contains(err.Error(), "changed while")):
		t.Fatalf("err %v", err)
	}
}

// 2a. A cancelled export stops within one read, not after the 4,096 frames to the next check.
func TestExportCancelStopsReading(t *testing.T) {
	data := nPcap(4000, 2000) // 8 MB, all before the second check
	ctx, cancel := context.WithCancel(context.Background())
	var read atomic.Int64
	r := countingReader{ctxReader{ctx, bytes.NewReader(data)}, &read}
	_, _, err := copyFrames(ctx, r, io.Discard, func(uint64) bool { return true }, 4000, cancel, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if n := read.Load(); n > 2*readBuffer {
		t.Fatalf("read %d of %d bytes after cancelling", n, len(data))
	}
}

// smallSHB is a 24-byte section header: no section length, its trailer at bytes 20–24.
func smallSHB() []byte {
	le := binary.LittleEndian
	b := make([]byte, 24)
	le.PutUint32(b[0:], blockSHB)
	le.PutUint32(b[4:], 24)
	le.PutUint32(b[8:], 0x1a2b3c4d)
	le.PutUint16(b[12:], 1)
	le.PutUint32(b[20:], 24)
	return b
}

// 3. Export reads a capture as the indexer does: a 24-byte section header is copied as it is,
// and 65 of them in a row don't make it refuse what the indexer read.
func TestCopySmallSectionHeaders(t *testing.T) {
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.epb(0, y2020, udpFrame)
	for _, k := range []int{1, maxSkipsInARow + 1} {
		data := append(bytes.Repeat(smallSHB(), k), b.Bytes()...)
		in, end := readFrames(data)
		if len(in) != 2 || end != io.EOF {
			t.Fatalf("%d headers: the indexer reads %d frames, ends %v", k, len(in), end)
		}
		var out bytes.Buffer
		n, _, err := copyFrames(context.Background(), bytes.NewReader(data), &out, func(uint64) bool { return true }, 2, nil, false)
		if err != nil || n != 2 {
			t.Fatalf("%d headers: %d packets, err %v", k, n, err)
		}
		if !bytes.HasPrefix(out.Bytes(), bytes.Repeat(smallSHB(), k)) {
			t.Fatalf("%d headers: changed in the copy: % x", k, out.Bytes()[:24])
		}
	}
}

// 6. A capture cut inside a final record larger than readBuffer: the error says so, not that the
// capture changed.
func TestCopyCutLargeRecord(t *testing.T) {
	le := binary.LittleEndian
	b := nPcap(1, 0)
	h := make([]byte, 16)
	le.PutUint32(h[0:], 1577836801)
	le.PutUint32(h[8:], 2<<20)
	le.PutUint32(h[12:], 2<<20)
	b = append(append(b, h...), make([]byte, 100<<10)...)
	in, end := readFrames(b)
	if len(in) != 2 || !errors.Is(end, errDamaged) {
		t.Fatalf("the indexer reads %d frames, ends %v", len(in), end)
	}
	_, _, err := copyFrames(context.Background(), bytes.NewReader(b), io.Discard, func(uint64) bool { return true }, 2, nil, false)
	if err == nil || strings.Contains(err.Error(), "changed") || !strings.Contains(err.Error(), "frame 2") {
		t.Fatalf("err %v", err)
	}
}

// 10a. A path that isn't a regular file is refused before anything reads it.
func TestOpenRefusesNotAFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "not a file") {
		t.Errorf("a folder: %v", err)
	}
	k, err := OpenCache(filepath.Join(dir, "index"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Open(dir); err == nil || !strings.Contains(err.Error(), "not a file") {
		t.Errorf("a folder, through the cache: %v", err)
	}
}

// ngBlockTypes lists a little-endian pcapng's block types in order.
func ngBlockTypes(b []byte) (types []uint32) {
	for len(b) >= 12 {
		n := binary.LittleEndian.Uint32(b[4:])
		types = append(types, binary.LittleEndian.Uint32(b))
		if n < 12 || int(n) > len(b) {
			break
		}
		b = b[n:]
	}
	return types
}

// D147(5). An export can leave out decryption-secrets blocks; the packets are the same.
func TestExportWithoutSecrets(t *testing.T) {
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.block(blockDSB, make([]byte, 8))
	b.epb(0, y2020, udpFrame)
	dir := t.TempDir()
	c := openFile(t, dir, "a.pcapng", b.Bytes())
	for _, without := range []bool{false, true} {
		dst := filepath.Join(dir, "out.pcapng")
		res, err := c.Export(context.Background(), dst, c.View, everything, ExportOptions{WithoutSecrets: without})
		if err != nil || res.Packets != 2 || res.Secrets == without {
			t.Fatalf("without secrets %v: %d packets, secrets %v, err %v", without, res.Packets, res.Secrets, err)
		}
		out, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		types := ngBlockTypes(out)
		if slices.Contains(types, blockDSB) == without || len(slices.DeleteFunc(types, func(t uint32) bool { return t != blockEPB })) != 2 {
			t.Fatalf("without secrets %v: blocks %x", without, ngBlockTypes(out))
		}
	}
}

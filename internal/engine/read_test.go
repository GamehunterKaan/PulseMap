package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

// Tests of the engine's own readers (D30) and of #2 items 3–6.

// pcapFile builds a classic pcap by hand: magic decides resolution, order the byte order.
type pcapFile struct {
	bytes.Buffer
	order byteOrder
}

// byteOrder is what both binary.LittleEndian and binary.BigEndian offer.
type byteOrder interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

func newPcap(order byteOrder, magic, link uint32) *pcapFile {
	p := &pcapFile{order: order}
	h := order.AppendUint32(nil, magic)
	h = order.AppendUint16(h, 2)
	h = order.AppendUint16(h, 4)
	h = order.AppendUint32(h, 0)
	h = order.AppendUint32(h, 0)
	h = order.AppendUint32(h, 65535)
	h = order.AppendUint32(h, link)
	p.Write(h)
	return p
}

func (p *pcapFile) record(sec, frac uint32, capLen uint32, wire uint32, data []byte) {
	h := p.order.AppendUint32(nil, sec)
	h = p.order.AppendUint32(h, frac)
	h = p.order.AppendUint32(h, capLen)
	h = p.order.AppendUint32(h, wire)
	p.Write(h)
	p.Write(data)
}

// readAll reads every frame of b, returning the frames' timestamps and the final error.
func readAll(t *testing.T, b []byte) (ts []int64, sizes []uint32, last error) {
	t.Helper()
	fr, err := newFrameReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	for {
		f, err := fr.next()
		if errors.Is(err, errSkippedBlock) {
			continue
		}
		if err != nil {
			return ts, sizes, err
		}
		if len(f.data) > maxHeader {
			t.Fatalf("frame data %d bytes, more than maxHeader", len(f.data))
		}
		ts = append(ts, f.ts)
		sizes = append(sizes, f.size)
	}
}

func TestPcapByteOrdersAndResolutions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order byteOrder
		magic uint32
		want  int64
	}{
		{"little µs", binary.LittleEndian, 0xa1b2c3d4, 1_700_000_000*1e9 + 5*1e3},
		{"big µs", binary.BigEndian, 0xa1b2c3d4, 1_700_000_000*1e9 + 5*1e3},
		{"little ns", binary.LittleEndian, 0xa1b23c4d, 1_700_000_000*1e9 + 5},
		{"big ns", binary.BigEndian, 0xa1b23c4d, 1_700_000_000*1e9 + 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPcap(tc.order, tc.magic, 1)
			p.record(1_700_000_000, 5, uint32(len(udpFrame)), 1500, udpFrame)
			ts, sizes, err := readAll(t, p.Bytes())
			if err != io.EOF || len(ts) != 1 || ts[0] != tc.want || sizes[0] != 1500 {
				t.Fatalf("ts %v sizes %v err %v; want [%d] [1500] EOF", ts, sizes, err, tc.want)
			}
		})
	}
}

// #2 item 6: a sub-second field of 4,294,968 µs or more wraps in 32-bit arithmetic.
func TestPcapTimestampIn64Bits(t *testing.T) {
	p := newPcap(binary.LittleEndian, 0xa1b2c3d4, 1)
	p.record(100, 4_294_968, uint32(len(udpFrame)), uint32(len(udpFrame)), udpFrame)
	ts, _, _ := readAll(t, p.Bytes())
	if want := int64(100*1e9 + 4_294_968*1e3); len(ts) != 1 || ts[0] != want {
		t.Fatalf("ts = %v, want [%d]", ts, want)
	}
}

// #2 item 5: the link type is the lower 16 bits; FCS bits above it are ignored, not refused.
func TestPcapLinkTypeUpperBits(t *testing.T) {
	p := newPcap(binary.LittleEndian, 0xa1b2c3d4, 0x1000_0001) // FCS flag set, Ethernet
	p.record(1, 0, uint32(len(udpFrame)), uint32(len(udpFrame)), udpFrame)
	if s := openBytes(t, p.Bytes()).Stats(); s.IP != 1 {
		t.Fatalf("stats = %+v, want one IP packet", s)
	}
	p = newPcap(binary.LittleEndian, 0xa1b2c3d4, 0x0001_0001) // a reserved bit with Ethernet
	p.record(1, 0, uint32(len(udpFrame)), uint32(len(udpFrame)), udpFrame)
	if s := openBytes(t, p.Bytes()).Stats(); s.IP != 1 {
		t.Fatalf("stats = %+v, want one IP packet", s)
	}
}

// #2 item 3: a record claiming a huge length is not buffered; only its headers are read.
func TestHugeRecordsAreNotBuffered(t *testing.T) {
	// A short file whose record claims 2 GB: damaged, nothing indexed.
	p := newPcap(binary.LittleEndian, 0xa1b2c3d4, 1)
	p.record(1, 0, 2<<30, 2<<30, udpFrame)
	if s := openBytes(t, p.Bytes()).Stats(); !s.Damaged || s.IP != 0 {
		t.Fatalf("stats = %+v, want damaged and nothing indexed", s)
	}
	// A real 3 MB frame followed by a normal one: both indexed.
	big := append(append([]byte(nil), udpFrame...), make([]byte, 3<<20)...)
	p = newPcap(binary.LittleEndian, 0xa1b2c3d4, 1)
	p.record(1, 0, uint32(len(big)), uint32(len(big)), big)
	p.record(2, 0, uint32(len(udpFrame)), uint32(len(udpFrame)), udpFrame)
	c := openBytes(t, p.Bytes())
	if s := c.Stats(); s.IP != 2 || s.Damaged {
		t.Fatalf("stats = %+v, want 2 IP packets, not damaged", s)
	}
	var sizes []uint32
	c.Packets(c.Span(), func(p Packet) bool { sizes = append(sizes, p.Size); return true })
	if len(sizes) != 2 || sizes[0] != uint32(len(big)) {
		t.Fatalf("sizes = %v, want [%d %d]", sizes, len(big), len(udpFrame))
	}
}

// ngBE is a big-endian pcapng section, to mix with newNg's little-endian ones.
func ngSection(order byteOrder, links ...uint16) []byte {
	var out []byte
	blk := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		out = order.AppendUint32(order.AppendUint32(out, typ), n)
		out = append(out, body...)
		out = order.AppendUint32(out, n)
	}
	shb := order.AppendUint32(nil, 0x1a2b3c4d)
	shb = order.AppendUint16(shb, 1)
	shb = order.AppendUint16(shb, 0)
	shb = order.AppendUint64(shb, ^uint64(0))
	blk(0x0a0d0d0a, shb)
	for _, l := range links {
		idb := order.AppendUint16(nil, l)
		idb = order.AppendUint16(idb, 0)
		idb = order.AppendUint32(idb, 65535)
		blk(1, idb)
	}
	epb := order.AppendUint32(nil, 0)
	epb = order.AppendUint32(epb, uint32(y2020>>32))
	epb = order.AppendUint32(epb, uint32(y2020))
	epb = order.AppendUint32(epb, uint32(len(udpFrame)))
	epb = order.AppendUint32(epb, uint32(len(udpFrame)))
	blk(6, append(epb, udpFrame...))
	return out
}

func TestPcapngSectionsWithBothByteOrders(t *testing.T) {
	b := append(ngSection(binary.BigEndian, 1), ngSection(binary.LittleEndian, 1)...)
	b = append(b, ngSection(binary.BigEndian, 1)...)
	ts, _, err := readAll(t, b)
	want := int64(y2020) * 1000
	if err != io.EOF || len(ts) != 3 || ts[0] != want || ts[1] != want || ts[2] != want {
		t.Fatalf("ts %v err %v; want 3 × %d, EOF", ts, err, want)
	}
}

// idbWithOptions is an Ethernet interface with the given options (code, value), little-endian.
func (b *ng) idbWithOptions(opts ...[]byte) {
	idb := binary.LittleEndian.AppendUint16(nil, 1)
	idb = binary.LittleEndian.AppendUint16(idb, 0)
	idb = binary.LittleEndian.AppendUint32(idb, 65535)
	for _, o := range opts {
		idb = append(idb, o...)
		for len(idb)%4 != 0 {
			idb = append(idb, 0)
		}
	}
	idb = append(idb, 0, 0, 0, 0) // opt_endofopt
	b.block(1, idb)
}

func opt(code uint16, v []byte) []byte {
	o := binary.LittleEndian.AppendUint16(nil, code)
	o = binary.LittleEndian.AppendUint16(o, uint16(len(v)))
	return append(o, v...)
}

func TestPcapngTimestampResolutionAndOffset(t *testing.T) {
	b := newNg()
	b.idbWithOptions(opt(9, []byte{9}))                                                        // nanoseconds
	b.idbWithOptions(opt(9, []byte{0x80 | 10}))                                                // 2^-10 s
	b.idbWithOptions(opt(14, binary.LittleEndian.AppendUint64(nil, 1000)))                     // µs, +1000 s
	b.idbWithOptions(opt(9, []byte{0x80 | 100}))                                               // unrepresentable
	b.idbWithOptions(opt(9, []byte{6}), opt(14, binary.LittleEndian.AppendUint64(nil, 1<<62))) // offset overflows
	b.epb(0, 1_500_000_000_123_456_789, udpFrame)
	b.epb(1, 3<<10, udpFrame)
	b.epb(2, 7, udpFrame)
	b.epb(3, 1, udpFrame)
	b.epb(4, 1, udpFrame)
	fr, err := newFrameReader(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		ts int64
		ok bool
	}{{1_500_000_000_123_456_789, true}, {3e9, true}, {1000e9 + 7000, true}, {0, false}, {0, false}}
	for i, w := range want {
		f, err := fr.next()
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if f.hasTS != w.ok || (w.ok && f.ts != w.ts) {
			t.Errorf("frame %d: ts %d ok %v, want %d %v", i, f.ts, f.hasTS, w.ts, w.ok)
		}
	}
}

// #2 item 4 and D62: opening doesn't wait for an interface block, and a pcapng without one
// ends as damaged instead of hanging.
func TestPcapngWithoutInterfaceEndsDamaged(t *testing.T) {
	b := newNg()
	for i := 0; i < 1000; i++ {
		b.epb(0, y2020, udpFrame)
	}
	c := openBytes(t, b.Bytes())
	s := c.Stats()
	if !s.Damaged || s.IP != 0 || s.Malformed[MalformedBlock] != maxSkipsInARow {
		t.Fatalf("stats = %+v, want damaged after %d skipped blocks", s, maxSkipsInARow)
	}
}

func TestOpenReadsOnlyTheHeader(t *testing.T) {
	// A reader that blocks after the first 64 bytes: open must still return.
	b := newNg()
	b.epb(0, y2020, udpFrame)
	r := io.MultiReader(bytes.NewReader(b.Bytes()[:28]), blockForever{})
	done := make(chan error, 1)
	go func() { _, err := newFrameReader(r); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("newFrameReader blocked past the section header")
	}
}

type blockForever struct{}

func (blockForever) Read([]byte) (int, error) { select {} }

func TestPcapngObsoletePacketBlock(t *testing.T) {
	b := newNg(1)
	h := binary.LittleEndian.AppendUint16(nil, 0) // interface
	h = binary.LittleEndian.AppendUint16(h, 0)    // drops
	h = binary.LittleEndian.AppendUint32(h, uint32(y2020>>32))
	h = binary.LittleEndian.AppendUint32(h, uint32(y2020))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(udpFrame)))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(udpFrame)))
	b.block(2, append(h, udpFrame...))
	if s := openBytes(t, b.Bytes()).Stats(); s.IP != 1 {
		t.Fatalf("stats = %+v, want one IP packet", s)
	}
}

func TestPcapngBadTrailerIsSkipped(t *testing.T) {
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.epb(0, y2020+1, udpFrame)
	raw := b.Bytes()
	raw[len(raw)-1] ^= 0xff // the second block's trailing length
	b2 := &ng{}
	b2.Write(raw)
	b2.epb(0, y2020+2, udpFrame)
	s := openBytes(t, b2.Bytes()).Stats()
	if s.IP != 2 || s.Malformed[MalformedBlock] != 1 {
		t.Fatalf("stats = %+v, want 2 IP and 1 damaged block", s)
	}
}

// fuzzReader drives one reader to the end: no panic, no hang, bounded frames (D25).
func fuzzReader(t *testing.T, data []byte) {
	fr, err := newFrameReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	for i := 0; ; i++ {
		f, err := fr.next()
		if errors.Is(err, errSkippedBlock) {
			continue
		}
		if err != nil {
			if err != io.EOF && err != errDamaged {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if len(f.data) > maxHeader {
			t.Fatalf("frame data %d bytes", len(f.data))
		}
		if i > len(data) {
			t.Fatal("more frames than bytes")
		}
	}
}

func FuzzReadPcap(f *testing.F) {
	f.Add(mustReadF(f, "../../testdata/malformed.pcap")[:4096])
	p := newPcap(binary.BigEndian, 0xa1b23c4d, 0x10000001)
	p.record(1, 4_294_968, uint32(len(udpFrame)), 9000, udpFrame)
	f.Add(p.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) >= 4 && data[0] == 0x0a { // keep this target on classic pcap
			return
		}
		fuzzReader(t, data)
	})
}

func FuzzReadPcapng(f *testing.F) {
	f.Add(mustReadF(f, "../../testdata/small.pcapng")[:4096])
	f.Add(append(ngSection(binary.BigEndian, 1, 101), ngSection(binary.LittleEndian, 113)...))
	b := newNg()
	b.idbWithOptions(opt(9, []byte{0x80 | 20}), opt(14, binary.LittleEndian.AppendUint64(nil, 5)))
	b.epb(0, y2020, udpFrame)
	b.spb(udpFrame)
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 || data[0] != 0x0a { // keep this target on pcapng
			return
		}
		fuzzReader(t, data)
	})
}

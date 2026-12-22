package engine

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Captures shaped to break the engine, from the M0 review of untrusted-input handling (D25).

var udpFrame = eth(0x0800, ipv4(17, ports(1000, 53, 8)))

// openBytes indexes b to the end and fails the test on an open error.
func openBytes(t *testing.T, b []byte) *Capture {
	t.Helper()
	c, err := open(bytes.NewReader(b), nil, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	t.Cleanup(func() { c.Close() })
	return c
}

// pcapAt is a classic pcap with one UDP frame at each time.
func pcapAt(t testing.TB, times ...time.Time) []byte {
	var buf bytes.Buffer
	w := pcapgo.NewWriterNanos(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, ts := range times {
		ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(udpFrame), Length: len(udpFrame)}
		if err := w.WritePacket(ci, udpFrame); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// ng builds a little-endian pcapng from blocks.
type ng struct{ bytes.Buffer }

func (b *ng) block(typ uint32, body []byte) {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	b.Write(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, typ), n))
	b.Write(body)
	b.Write(binary.LittleEndian.AppendUint32(nil, n))
}

func newNg(links ...uint16) *ng {
	b := &ng{}
	shb := binary.LittleEndian.AppendUint32(nil, 0x1a2b3c4d)
	shb = binary.LittleEndian.AppendUint16(shb, 1)
	shb = binary.LittleEndian.AppendUint16(shb, 0)
	shb = binary.LittleEndian.AppendUint64(shb, ^uint64(0))
	b.block(0x0a0d0d0a, shb)
	for _, l := range links {
		idb := binary.LittleEndian.AppendUint16(nil, l)
		idb = binary.LittleEndian.AppendUint16(idb, 0)
		idb = binary.LittleEndian.AppendUint32(idb, 65535)
		b.block(1, idb)
	}
	return b
}

// epb adds an enhanced packet block; ts is in microseconds (the default resolution).
func (b *ng) epb(iface uint32, ts uint64, data []byte) {
	h := binary.LittleEndian.AppendUint32(nil, iface)
	h = binary.LittleEndian.AppendUint32(h, uint32(ts>>32))
	h = binary.LittleEndian.AppendUint32(h, uint32(ts))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(data)))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(data)))
	b.block(6, append(h, data...))
}

// spb adds a simple packet block, which carries no timestamp.
func (b *ng) spb(data []byte) {
	b.block(3, append(binary.LittleEndian.AppendUint32(nil, uint32(len(data))), data...))
}

var y2020 = uint64(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).UnixMicro())

func TestActivityOverLongSpan(t *testing.T) {
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, gap := range []time.Duration{365 * 24 * time.Hour, 30 * 365 * 24 * time.Hour} {
		c := openBytes(t, pcapAt(t, t0, t0.Add(gap)))
		var n int64
		for _, b := range c.Activity(c.Span(), 400) {
			n += b.Packets
		}
		if n != 2 {
			t.Errorf("gap %v: activity counts %d packets, want 2", gap, n)
		}
	}
}

func TestTimestampsOutOfRangeAreMalformed(t *testing.T) {
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.spb(udpFrame)                   // no timestamp at all
	b.epb(0, ^uint64(0)>>1, udpFrame) // about 146,000 years from now
	b.epb(0, y2020+1, udpFrame)
	c := openBytes(t, b.Bytes())
	s := c.Stats()
	if s.IP != 2 || s.Malformed[MalformedTimestamp] != 2 {
		t.Fatalf("IP %d, bad timestamps %d; want 2 and 2 (%+v)", s.IP, s.Malformed[MalformedTimestamp], s)
	}
	if sp := c.Span(); sp.Start != 0 || sp.End != time.Microsecond+1 {
		t.Errorf("span = %+v, want [0, 1µs]", sp)
	}
}

// TestLastTimestampIsMalformed: the last nanosecond an int64 holds can't lie inside a half-open
// window, so a packet there counts as a bad timestamp; the one before it is indexed and found (#94).
func TestLastTimestampIsMalformed(t *testing.T) {
	for _, tt := range []struct {
		last uint64
		ip   int64
	}{{math.MaxInt64, 1}, {math.MaxInt64 - 1, 2}} {
		b := newNg()
		b.idbWithOptions(opt(9, []byte{9})) // nanoseconds
		b.epb(0, 0, udpFrame)
		b.epb(0, tt.last, udpFrame)
		c := openBytes(t, b.Bytes())
		s, span := c.Stats(), c.Span()
		if s.IP != tt.ip || s.Malformed[MalformedTimestamp] != 2-tt.ip || span.End <= span.Start {
			t.Errorf("last at %d: stats %+v, span %+v; want %d packets", tt.last, s, span, tt.ip)
		}
		var n int64
		for _, a := range c.Activity(span, 4) {
			n += a.Packets
		}
		if n != tt.ip {
			t.Errorf("last at %d: Activity counts %d packets, want %d", tt.last, n, tt.ip)
		}
	}
}

// TestInterfacesAreBounded: a section keeps at most maxIfaces interfaces; the blocks past them are
// skipped as damaged, as are packets that name them, so the rest counts as damaged after 64 (#94).
func TestInterfacesAreBounded(t *testing.T) {
	b := newNg(1)
	idb := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	for range maxIfaces - 1 {
		b.block(blockIDB, idb)
	}
	b.epb(maxIfaces-1, y2020, udpFrame)
	b.block(blockIDB, idb) // one too many
	b.epb(maxIfaces, y2020, udpFrame)
	b.epb(0, y2020, udpFrame)
	if s := openBytes(t, b.Bytes()).Stats(); s.IP != 2 || s.Malformed[MalformedBlock] != 2 || s.Damaged {
		t.Errorf("one interface too many: %+v, want 2 packets and 2 damaged blocks", s)
	}
	for range 1000 {
		b.block(blockIDB, idb)
	}
	if s := openBytes(t, b.Bytes()).Stats(); s.IP != 2 || s.Malformed[MalformedBlock] != 2+maxSkipsInARow || !s.Damaged {
		t.Errorf("1,001 interfaces too many: %+v, want the rest damaged", s)
	}
}

func TestMixedLinkTypesAreRead(t *testing.T) {
	b := newNg(1, 101) // Ethernet, then raw IP
	b.epb(0, y2020, udpFrame)
	b.epb(1, y2020+1, ipv4(17, ports(1000, 53, 8)))
	if s := openBytes(t, b.Bytes()).Stats(); s.Frames != 2 || s.IP != 2 {
		t.Errorf("frames %d, IP %d; want 2 and 2", s.Frames, s.IP)
	}
}

func TestDamagedBlockIsSkipped(t *testing.T) {
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.epb(7, y2020+1, udpFrame) // names an interface the section doesn't have
	b.epb(0, y2020+2, udpFrame)
	s := openBytes(t, b.Bytes()).Stats()
	if s.IP != 2 || s.Malformed[MalformedBlock] != 1 || s.Damaged {
		t.Errorf("IP %d, damaged blocks %d, Damaged %v; want 2, 1, false", s.IP, s.Malformed[MalformedBlock], s.Damaged)
	}
}

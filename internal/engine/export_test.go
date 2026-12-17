package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"
)

// Tests of export's copying (D122).

// readFrames reads every frame of a capture as the indexer numbers them, with copies of their
// data, and the error that ended reading.
func readFrames(b []byte) (frames []frame, end error) {
	fr, err := newFrameReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	for {
		f, err := fr.next()
		if errors.Is(err, errSkippedBlock) {
			continue
		}
		if err != nil {
			return frames, err
		}
		f.data = append([]byte(nil), f.data...)
		frames = append(frames, f)
	}
}

func copyAll(t *testing.T, b []byte, want func(uint64) bool, last uint64) ([]byte, int64, bool) {
	t.Helper()
	var out bytes.Buffer
	n, secrets, err := copyFrames(context.Background(), bytes.NewReader(b), &out, want, last, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), n, secrets
}

// Every other frame of each test capture, copied, reads back as those frames exactly; every frame
// of a classic pcap copies to the same bytes.
func TestCopyFramesRoundTrip(t *testing.T) {
	for _, name := range []string{"small.pcap", "small.pcapng", "flows.pcapng", "malformed.pcap"} {
		b := mustRead(t, "../../testdata/"+name)
		in, _ := readFrames(b)
		odd := func(f uint64) bool { return f%2 == 1 }
		out, n, _ := copyAll(t, b, odd, uint64(len(in)))
		got, end := readFrames(out)
		if end != io.EOF || int64(len(got)) != n || n != int64(len(in)+1)/2 {
			t.Fatalf("%s: %d frames back of %d written, %d read in; ended %v", name, len(got), n, len(in), end)
		}
		for i, f := range got {
			w := in[2*i]
			if f.ts != w.ts || f.hasTS != w.hasTS || f.size != w.size || f.link != w.link || !bytes.Equal(f.data, w.data) {
				t.Fatalf("%s: frame %d differs", name, i)
			}
		}
		if name == "small.pcap" {
			if all, _, _ := copyAll(t, b, func(uint64) bool { return true }, uint64(len(in))); !bytes.Equal(all, b) {
				t.Fatalf("%s: every frame copied gives other bytes", name)
			}
		}
	}
}

// beBlock is a big-endian pcapng block.
func beBlock(typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	b := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, typ), n)
	return binary.BigEndian.AppendUint32(append(b, body...), n)
}

// A pcapng's blocks: section headers copied with their length unknown, interface, name and
// secrets blocks copied, statistics, custom and damaged blocks dropped, frames numbered as the
// index numbers them, in sections of both byte orders.
func TestCopyFramesBlocks(t *testing.T) {
	var in, want ng
	add := func(keep bool, typ uint32, body []byte) {
		in.block(typ, body)
		if keep {
			want.block(typ, body)
		}
	}
	shb := func(length uint64) []byte {
		b := binary.LittleEndian.AppendUint32(nil, 0x1a2b3c4d)
		b = binary.LittleEndian.AppendUint32(b, 1)
		return binary.LittleEndian.AppendUint64(b, length)
	}
	in.block(blockSHB, shb(1234))
	want.block(blockSHB, shb(^uint64(0)))
	add(true, blockIDB, []byte{1, 0, 0, 0, 0xff, 0xff, 0, 0})
	add(true, blockNRB, []byte{0, 0, 0, 0})
	add(true, blockDSB, []byte{'T', 'L', 'S', 'K', 4, 0, 0, 0, 'k', 'e', 'y', 's'})
	add(false, 5, make([]byte, 8))        // interface statistics
	add(false, 0xbad, []byte{1, 2, 3, 4}) // custom
	epb := func(data []byte) []byte {
		h := binary.LittleEndian.AppendUint32(nil, 0)
		h = binary.LittleEndian.AppendUint32(h, uint32(y2020>>32))
		h = binary.LittleEndian.AppendUint32(h, uint32(y2020))
		h = binary.LittleEndian.AppendUint32(h, uint32(len(data)))
		h = binary.LittleEndian.AppendUint32(h, uint32(len(data)))
		return append(h, data...)
	}
	add(true, blockEPB, epb(udpFrame))                                              // frame 1, kept
	add(false, blockSPB, append([]byte{byte(len(udpFrame)), 0, 0, 0}, udpFrame...)) // frame 2
	bad := len(in.Bytes())
	add(false, blockEPB, epb(udpFrame)) // damaged below: skipped, not a frame
	binary.LittleEndian.PutUint32(in.Bytes()[len(in.Bytes())-4:], 999)
	add(true, blockEPB, epb(udpFrame))  // frame 3, kept
	add(false, blockEPB, epb(udpFrame)) // frame 4
	if bad == 0 {
		t.Fatal("no damaged block")
	}
	be := binary.BigEndian
	beSHB := func(length uint64) []byte {
		b := be.AppendUint32(nil, 0x1a2b3c4d)
		b = be.AppendUint32(b, 1<<16)
		return be.AppendUint64(b, length)
	}
	beIDB := be.AppendUint32(be.AppendUint16(nil, 1), 0)
	beEPB := be.AppendUint32(nil, 0)
	beEPB = be.AppendUint32(be.AppendUint32(beEPB, uint32(y2020>>32)), uint32(y2020))
	beEPB = append(be.AppendUint32(be.AppendUint32(beEPB, uint32(len(udpFrame))), uint32(len(udpFrame))), udpFrame...)
	in.Write(beBlock(blockSHB, beSHB(5678)))
	in.Write(beBlock(blockIDB, beIDB))
	in.Write(beBlock(blockEPB, beEPB)) // frame 5, kept
	in.Write(beBlock(blockEPB, beEPB)) // frame 6: after the last wanted, never read
	want.Write(beBlock(blockSHB, beSHB(^uint64(0))))
	want.Write(beBlock(blockIDB, beIDB))
	want.Write(beBlock(blockEPB, beEPB))

	c := openBytes(t, in.Bytes())
	var frames []uint64
	c.Packets(c.Span(), func(p Packet) bool { frames = append(frames, p.Frame); return true })
	if slices.Sort(frames); !slices.Equal(frames, []uint64{1, 3, 4, 5, 6}) {
		t.Fatalf("the index numbers the frames %v", frames)
	}
	out, n, secrets := copyAll(t, in.Bytes(), func(f uint64) bool { return f == 1 || f == 3 || f == 5 }, 5)
	if !bytes.Equal(out, want.Bytes()) || n != 3 || !secrets {
		t.Fatalf("copied %d packets, secrets %v, %d bytes; want 3, true, %d bytes equal", n, secrets, len(out), len(want.Bytes()))
	}
}

// A capture shorter than its index says has changed: the copy fails, as it does when cancelled.
func TestCopyFramesRefusesShortCaptureAndStops(t *testing.T) {
	b := mustRead(t, "../../testdata/small.pcap")
	all := func(uint64) bool { return true }
	if _, _, err := copyFrames(context.Background(), bytes.NewReader(b), io.Discard, all, 501, nil, false); err == nil {
		t.Fatal("frame 501 of 500 copied")
	}
	if _, _, err := copyFrames(context.Background(), bytes.NewReader(b[:len(b)-10]), io.Discard, all, 500, nil, false); err == nil {
		t.Fatal("a capture cut inside its last frame copied")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := copyFrames(ctx, bytes.NewReader(b), io.Discard, all, 500, nil, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled copy: %v", err)
	}
}

// Whatever the capture, the copy of its odd frames reads back cleanly as exactly those frames.
func FuzzCopyFrames(f *testing.F) {
	f.Add(mustReadF(f, "../../testdata/small.pcapng")[:4096])
	f.Add(mustReadF(f, "../../testdata/malformed.pcap")[:4096])
	f.Add(append(ngSection(binary.BigEndian, 1, 101), ngSection(binary.LittleEndian, 113)...))
	b := newNg(1)
	b.epb(0, y2020, udpFrame)
	b.spb(udpFrame)
	b.block(blockDSB, make([]byte, 8))
	b.epb(0, y2020, udpFrame)
	f.Add(b.Bytes())
	f.Add(append(bytes.Repeat(smallSHB(), maxSkipsInARow+1), b.Bytes()...)) // #18, finding 3
	f.Fuzz(func(t *testing.T, data []byte) {
		in, ended := readFrames(data)
		if len(in) == 0 {
			return
		}
		var out bytes.Buffer
		n, _, err := copyFrames(context.Background(), bytes.NewReader(data), &out, func(f uint64) bool { return f%2 == 1 }, uint64(len(in)), nil, false)
		if err != nil {
			if ended == io.EOF { // the indexer read the file to its end: so must export
				t.Fatalf("%d frames read in to a clean end; export: %v", len(in), err)
			}
			return // the file ends inside its last frame
		}
		got, end := readFrames(out.Bytes())
		if end != io.EOF || int64(len(got)) != n || n != int64(len(in)+1)/2 {
			t.Fatalf("%d frames back of %d written, %d read in; ended %v", len(got), n, len(in), end)
		}
		for i, f := range got {
			w := in[2*i]
			if f.ts != w.ts || f.hasTS != w.hasTS || f.size != w.size || f.link != w.link || !bytes.Equal(f.data, w.data) {
				t.Fatalf("frame %d differs: %+v, want %+v", i, f, w)
			}
		}
	})
}

package engine

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
)

// ErrNotCapture is returned by Open for a file that is neither pcap nor pcapng.
var ErrNotCapture = errors.New("not a pcap or pcapng file")

// frameReader yields frames with their link type. A zero-copy frame is valid until the next call.
type frameReader interface {
	next() (data []byte, ci gopacket.CaptureInfo, link int, err error)
}

type pcapReader struct{ r *pcapgo.Reader }

func (p pcapReader) next() ([]byte, gopacket.CaptureInfo, int, error) {
	data, ci, err := p.r.ZeroCopyReadPacketData()
	return data, ci, int(p.r.LinkType()), err
}

// errSkippedBlock means the reader skipped one damaged pcapng block and can go on (D25).
var errSkippedBlock = errors.New("damaged pcapng block skipped")

// maxSkipsInARow bounds how long a reader may go on skipping without reading a packet: past it,
// the rest of the file is treated as damaged.
const maxSkipsInARow = 64

type ngReader struct {
	r     *pcapgo.NgReader
	skips *int
}

func (p ngReader) next() ([]byte, gopacket.CaptureInfo, int, error) {
	data, ci, err := p.r.ZeroCopyReadPacketData()
	if err != nil {
		// pcapgo skips past a block that is too short or names a missing interface and
		// returns an error for it; any other error ends the file. Bounded, in case a damaged
		// file yields errors without consuming anything.
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !isIOError(err) && *p.skips < maxSkipsInARow {
			*p.skips++
			return nil, ci, 0, errSkippedBlock
		}
		return nil, ci, 0, err
	}
	*p.skips = 0
	intf, err := p.r.Interface(ci.InterfaceIndex)
	if err != nil {
		return data, ci, -1, nil // unknown interface: decode reports an unsupported link
	}
	return data, ci, int(intf.LinkType), nil
}

// newFrameReader sniffs the format from the first bytes and reads the file header.
func newFrameReader(r io.Reader) (frameReader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, ErrNotCapture
	}
	switch binary.BigEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		pr, err := pcapgo.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotCapture, err)
		}
		return pcapReader{pr}, nil
	case 0x0a0d0d0a:
		// Mixed link types: by default pcapgo drops, uncounted, every packet whose interface's
		// link type differs from the first's. The link type comes from the interface below.
		nr, err := pcapgo.NewNgReader(br, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotCapture, err)
		}
		return ngReader{nr, new(int)}, nil
	}
	return nil, ErrNotCapture
}

// countingReader counts the bytes read from the file, for progress.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

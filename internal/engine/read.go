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

type ngReader struct{ r *pcapgo.NgReader }

func (p ngReader) next() ([]byte, gopacket.CaptureInfo, int, error) {
	data, ci, err := p.r.ZeroCopyReadPacketData()
	if err != nil {
		return nil, ci, 0, err
	}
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
		nr, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotCapture, err)
		}
		return ngReader{nr}, nil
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

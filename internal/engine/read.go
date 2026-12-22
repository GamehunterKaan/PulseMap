package engine

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/bits"
	"sync/atomic"
	"time"
)

// The engine's own pcap and pcapng readers (D30). They read each record's headers and only the
// first maxHeader bytes of its frame, so memory per frame is bounded whatever a file claims
// (D25). Timestamps are computed in 64 bits or wider.

// ErrNotCapture is returned by Open for a file that is neither pcap nor pcapng.
var ErrNotCapture = errors.New("not a pcap or pcapng file")

const (
	readBuffer = 1 << 20 // a record up to this size is read whole, so its end can be checked
	maxHeader  = 64 << 10
	readStep   = 128 << 10 // the most read at once: 13 ms at 10 MB/s, and no slower than 1 MiB on a fast disk
)

// frame is one packet record. data holds at most maxHeader bytes of the captured frame and is
// valid until the next call to next.
type frame struct {
	data  []byte
	ts    int64 // nanoseconds since 1970, valid if hasTS
	hasTS bool
	size  uint32 // length on the wire
	link  int    // -1: the record names no known interface
}

// frameReader yields packet records. Its errors: io.EOF at a clean end; errSkippedBlock for one
// damaged pcapng block skipped (reading goes on); errDamaged when the rest of the file can't be
// read as records; any other error is the operating system's.
type frameReader interface {
	next() (frame, error)
}

var (
	errSkippedBlock = errors.New("damaged pcapng block skipped")
	errDamaged      = errors.New("damaged record")
)

// maxSkipsInARow bounds how long a reader may go on skipping without reading a packet: past it,
// the rest of the file counts as damaged (SPEC §3).
const maxSkipsInARow = 64

// maxIfaces bounds the interfaces kept of one pcapng section (40 bytes each): as many as the
// obsolete Packet Block's 16-bit interface number can name.
const maxIfaces = 1 << 16

// newFrameReader reads only the magic and the fixed file header (D62): pcapng interface blocks
// are read later, by whoever calls next.
func newFrameReader(r io.Reader) (frameReader, error) {
	br := bufio.NewReaderSize(r, readBuffer)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, ErrNotCapture
	}
	switch binary.BigEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return newPcapReader(br)
	case 0x0a0d0d0a:
		b, err := br.Peek(12)
		if err != nil {
			return nil, ErrNotCapture
		}
		if bom := binary.BigEndian.Uint32(b[8:12]); bom != 0x1a2b3c4d && bom != 0x4d3c2b1a {
			return nil, ErrNotCapture
		}
		return &ngReader{r: br}, nil
	}
	return nil, ErrNotCapture
}

// discard skips n bytes; a file ending inside them is damaged.
func discard(r *bufio.Reader, n int64) error {
	for n > 0 {
		k := int(min(n, math.MaxInt32))
		d, err := r.Discard(k)
		n -= int64(d)
		if err != nil {
			return eofIsDamage(err)
		}
	}
	return nil
}

// copier receives the records an export keeps (D122): a reader given one copies the bytes of a
// record marked keep, byte for byte, as it passes them, instead of skipping them.
type copier struct {
	w       *bufio.Writer
	keep    bool // copy the record just read when it is passed
	secrets bool // a decryption-secrets block was copied

	withoutSecrets bool // leave decryption-secrets blocks out (D147(5))
}

// pass moves past the n bytes of the record just read: copied to out if it keeps them, else
// skipped. A file ending inside them is damaged; a failed write is returned as it is.
func pass(r *bufio.Reader, n int64, out *copier) error {
	if out == nil || !out.keep {
		return discard(r, n)
	}
	out.keep = false
	if _, err := io.CopyN(out.w, r, n); err != nil {
		return eofIsDamage(err)
	}
	return nil
}

// eofIsDamage turns an end of file inside a record into errDamaged and leaves I/O errors as they are.
func eofIsDamage(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, bufio.ErrBufferFull) {
		return errDamaged
	}
	return err
}

// pcapReader reads classic pcap (draft-ietf-opsawg-pcap).
type pcapReader struct {
	r       *bufio.Reader
	order   binary.ByteOrder
	fracNs  uint64 // nanoseconds per unit of the sub-second field
	link    int
	pending int64 // bytes of the previous record still to skip
	out     *copier
}

func newPcapReader(br *bufio.Reader) (*pcapReader, error) {
	h, err := br.Peek(24)
	if err != nil {
		return nil, ErrNotCapture
	}
	p := &pcapReader{r: br, order: binary.LittleEndian, fracNs: 1000}
	magic := binary.LittleEndian.Uint32(h)
	if magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1 {
		p.order = binary.BigEndian
		magic = p.order.Uint32(h)
	}
	if magic == 0xa1b23c4d {
		p.fracNs = 1
	}
	// The link type is the lower 16 bits; the upper ones carry FCS flags (D30).
	p.link = int(p.order.Uint32(h[20:24]) & 0xffff)
	p.pending = 24
	return p, nil
}

func (p *pcapReader) next() (frame, error) {
	if err := pass(p.r, p.pending, p.out); err != nil {
		return frame{}, err
	}
	p.pending = 0
	h, err := p.r.Peek(16)
	if err != nil {
		if errors.Is(err, io.EOF) && len(h) == 0 {
			return frame{}, io.EOF
		}
		return frame{}, eofIsDamage(err)
	}
	sec, frac := uint64(p.order.Uint32(h[0:4])), uint64(p.order.Uint32(h[4:8]))
	capLen, wire := int64(p.order.Uint32(h[8:12])), p.order.Uint32(h[12:16])
	total := 16 + capLen
	// Read a normal record whole, so a file cut inside it reads as damaged; of a larger one,
	// only the first maxHeader bytes.
	want := total
	if total > readBuffer {
		want = 16 + maxHeader
	}
	b, err := p.r.Peek(int(want))
	if err != nil {
		return frame{}, eofIsDamage(err)
	}
	p.pending = total
	return frame{
		data:  b[16:min(int64(len(b)), 16+maxHeader)],
		ts:    int64(sec*1e9 + frac*p.fracNs), // at most 2^32·10^9 + 2^32·10^3: fits
		hasTS: true,
		size:  wire,
		link:  p.link,
	}, nil
}

// ngReader reads pcapng (draft-ietf-opsawg-pcapng): any number of sections, each with its own
// byte order and interfaces.
type ngReader struct {
	r       *bufio.Reader
	order   binary.ByteOrder
	ifaces  []ngIface
	pending int64
	skips   int
	started bool // a section header has been read
	out     *copier
}

type ngIface struct {
	link    int
	snapLen uint32
	// A timestamp in units is units·num/den nanoseconds plus offset; den == 0 means the
	// interface's resolution can't be represented, so its timestamps are bad.
	num, den uint64
	offset   int64
}

const (
	blockSHB = 0x0a0d0d0a
	blockIDB = 1
	blockPB  = 2 // obsolete Packet Block
	blockSPB = 3
	blockNRB = 4 // name resolution
	blockEPB = 6
	blockDSB = 0x0a // decryption secrets
)

func (n *ngReader) next() (frame, error) {
	for {
		f, err := n.block()
		if errors.Is(err, errSkippedBlock) {
			if n.skips++; n.skips > maxSkipsInARow {
				return frame{}, errDamaged
			}
			return frame{}, err
		}
		if err != nil || f != nil {
			if f != nil {
				n.skips = 0
				return *f, nil
			}
			return frame{}, err
		}
	}
}

// block reads one block: a packet, nothing (a block that isn't a packet), or an error.
func (n *ngReader) block() (*frame, error) {
	if err := pass(n.r, n.pending, n.out); err != nil {
		return nil, err
	}
	n.pending = 0
	h, err := n.r.Peek(12)
	if err != nil {
		if errors.Is(err, io.EOF) && len(h) == 0 {
			return nil, io.EOF
		}
		return nil, eofIsDamage(err)
	}
	typ := binary.LittleEndian.Uint32(h) // byte-order palindrome for the section header
	if typ == blockSHB {
		switch binary.LittleEndian.Uint32(h[8:12]) {
		case 0x1a2b3c4d:
			n.order = binary.LittleEndian
		case 0x4d3c2b1a:
			n.order = binary.BigEndian
		default:
			return nil, errDamaged
		}
		n.ifaces, n.started = n.ifaces[:0], true
	} else if !n.started {
		return nil, errDamaged
	}
	typ = n.order.Uint32(h[0:4])
	length := int64(n.order.Uint32(h[4:8]))
	if length < 12 || length%4 != 0 {
		return nil, errDamaged // the next block can't be found
	}
	n.pending = length
	// A block up to readBuffer is read whole and its trailing length checked; of a larger one,
	// only its fixed part and the first maxHeader bytes of a frame.
	whole := length <= readBuffer
	want := length
	if !whole {
		want = 28 + 12 + maxHeader
	}
	b, err := n.r.Peek(int(want))
	if err != nil {
		return nil, eofIsDamage(err)
	}
	if typ == blockSHB && n.out != nil {
		// Copied even with a bad trailer, since it starts the section for the reader either way.
		// An export holds fewer bytes than the section said: its length becomes unknown (all
		// ones, the same in either byte order), written into the read buffer so the copy that
		// follows carries it (D122).
		if length >= 28 { // a shorter block has no length field: bytes 20–24 are its trailer
			for i := 16; i < 24; i++ {
				b[i] = 0xff
			}
		}
		n.out.keep = true
	}
	if whole && n.order.Uint32(b[length-4:]) != uint32(length) {
		return nil, errSkippedBlock
	}
	body := b[8:]
	if whole {
		body = b[8 : length-4]
	}
	bodyLen := length - 12 // the body's real length, even when only part of it was read
	switch typ {
	case blockIDB:
		err := n.addInterface(body, whole)
		if n.out != nil && err == nil {
			n.out.keep = true
		}
		return nil, err
	case blockNRB:
		if n.out != nil {
			n.out.keep = true
		}
	case blockDSB:
		if n.out != nil && !n.out.withoutSecrets {
			n.out.keep, n.out.secrets = true, true
		}
	case blockEPB, blockPB:
		if len(body) < 20 {
			return nil, errSkippedBlock
		}
		var id uint32
		if typ == blockEPB {
			id = n.order.Uint32(body[0:4])
		} else {
			id = uint32(n.order.Uint16(body[0:2]))
		}
		units := uint64(n.order.Uint32(body[4:8]))<<32 | uint64(n.order.Uint32(body[8:12]))
		capLen, wire := int64(n.order.Uint32(body[12:16])), n.order.Uint32(body[16:20])
		if int(id) >= len(n.ifaces) || capLen > bodyLen-20 {
			return nil, errSkippedBlock
		}
		ifc := n.ifaces[id]
		f := &frame{data: body[20:min(int64(len(body)), 20+capLen, 20+maxHeader)], size: wire, link: ifc.link}
		f.ts, f.hasTS = ifc.timestamp(units)
		return f, nil
	case blockSPB:
		if len(body) < 4 || len(n.ifaces) == 0 {
			return nil, errSkippedBlock
		}
		wire := n.order.Uint32(body[0:4])
		capLen := min(int64(wire), bodyLen-4)
		if s := n.ifaces[0].snapLen; s > 0 {
			capLen = min(capLen, int64(s))
		}
		return &frame{data: body[4:min(int64(len(body)), 4+capLen, 4+maxHeader)], size: wire, link: n.ifaces[0].link}, nil
	}
	return nil, nil // section headers, names, secrets, statistics, custom blocks: nothing to index
}

func (n *ngReader) addInterface(body []byte, whole bool) error {
	if len(body) < 8 || len(n.ifaces) >= maxIfaces {
		return errSkippedBlock
	}
	ifc := ngIface{link: int(n.order.Uint16(body[0:2])), snapLen: n.order.Uint32(body[4:8]), num: 1000, den: 1}
	if whole { // options: if_tsresol (9) and if_tsoffset (14)
		opts := body[8:]
		for len(opts) >= 4 {
			code, l := n.order.Uint16(opts[0:2]), int(n.order.Uint16(opts[2:4]))
			padded := 4 + (l+3)&^3
			if code == 0 || len(opts) < padded {
				break
			}
			v := opts[4 : 4+l]
			switch {
			case code == 9 && l == 1:
				ifc.num, ifc.den = resolution(v[0])
			case code == 14 && l == 8:
				ifc.offset = int64(n.order.Uint64(v))
			}
			opts = opts[padded:]
		}
	}
	n.ifaces = append(n.ifaces, ifc)
	return nil
}

// resolution gives nanoseconds per unit as num/den for an if_tsresol value; den 0 if it can't be
// represented.
func resolution(v byte) (num, den uint64) {
	e := uint64(v & 0x7f)
	if v&0x80 != 0 {
		if e > 63 {
			return 0, 0
		}
		return 1e9, 1 << e
	}
	if e > 19 {
		return 0, 0
	}
	den = 1
	for i := uint64(0); i < e; i++ {
		den *= 10
	}
	return 1e9, den
}

// timestamp converts units to nanoseconds since 1970 in 128-bit arithmetic; false if the result
// doesn't fit an int64, or is its last value, which no half-open window can hold.
func (i ngIface) timestamp(units uint64) (int64, bool) {
	if i.den == 0 {
		return 0, false
	}
	hi, lo := bits.Mul64(units, i.num)
	if hi >= i.den {
		return 0, false
	}
	q, _ := bits.Div64(hi, lo, i.den)
	if q > math.MaxInt64 {
		return 0, false
	}
	ns := int64(q)
	if i.offset != 0 {
		if i.offset > math.MaxInt64/int64(time.Second) || i.offset < math.MinInt64/int64(time.Second) {
			return 0, false
		}
		off := i.offset * int64(time.Second)
		if (off > 0 && ns > math.MaxInt64-off) || ns+off < 0 {
			return 0, false
		}
		ns += off
	}
	return ns, ns < math.MaxInt64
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

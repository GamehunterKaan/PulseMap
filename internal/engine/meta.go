package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// An index's meta file: everything but the records, written when indexing ends and read when a
// cached index is reopened. The format is internal and versioned (SPEC §4). A cache entry may be
// damaged or edited (D66), so readMeta checks every length, count and ID and refuses anything
// doubtful; the caller then deletes the entry and indexes again.

const (
	metaMagic   = "PMIX"
	metaVersion = 10 // 4: per-flow first and last packet (D124); 5: per-flow facts and the Stats fields of D196; 6: the header byte in the records (D196); 7: the MAC table; 8: a SYN sent again is resent (M3-S2); 9: MACSender.PeakNewTargets; 10: IP length 0 read as the length on the wire (#64), ECE and CWR left out of the Seen bits
	// blockMetaSize is one block's entry: its first and last offsets, per-protocol totals and CRC.
	blockMetaSize = 16 + 16*int(ProtoICMP+1) + 4
	flowMetaSize  = 17 + 32 + 16 + 28 // a flow's fields, its totals per direction, its first and last packet, its facts
	chunkMetaSize = 28
	maxWireSize   = 1<<32 - 1 // a record's size is a uint32
)

var errBadMeta = errors.New("damaged index")

// writeMeta encodes x, which must be finished, for the capture with this key. Under x.mu (read).
func writeMeta(x *index, key [32]byte) []byte {
	b := append([]byte(metaMagic), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(b[4:], metaVersion)
	b = append(b, key[:]...)
	i64 := func(v int64) { b = binary.LittleEndian.AppendUint64(b, uint64(v)) }
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	i64(x.start.UnixNano())
	i64(int64(x.span.Start))
	i64(int64(x.span.End))
	i64(x.total)
	s := x.stats
	for _, v := range append([]int64{s.Frames, s.IP, s.NonIP, s.Untracked}, s.Malformed[:]...) {
		i64(v)
	}
	if s.Damaged {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	i64(s.Backwards)
	i64(s.Repeats)
	i64(int64(s.CappedAt))
	b = append(b, s.Capped)
	u32(uint32(len(x.endpoints)))
	for _, e := range x.endpoints {
		a := e.Addr.AsSlice()
		b = append(append(b, byte(len(a))), a...)
	}
	u32(uint32(len(x.convs)))
	for _, c := range x.convs {
		u32(uint32(c.A))
		u32(uint32(c.B))
	}
	u32(uint32(len(x.flows)))
	for i, f := range x.flows {
		u32(uint32(f.Conv))
		b = append(b, f.IPProto)
		u32(uint32(f.A))
		u32(uint32(f.B))
		b = binary.LittleEndian.AppendUint16(b, f.APort)
		b = binary.LittleEndian.AppendUint16(b, f.BPort)
		for _, t := range x.flowTotals[i] {
			i64(t.Packets)
			i64(t.Bytes)
		}
		i64(int64(x.flowTimes[i].First))
		i64(int64(x.flowTimes[i].Last))
		ff := &x.facts[i]
		for _, d := range ff.Dir {
			b = binary.LittleEndian.AppendUint16(b, d.Seen)
			b = append(b, d.SYNs, d.RSTs, d.TTLMin, d.TTLMax, d.RSTTTLMin, d.RSTTTLMax)
		}
		for _, h := range ff.Health {
			b = binary.LittleEndian.AppendUint16(b, h.Resent)
			b = binary.LittleEndian.AppendUint16(b, h.ZeroWindow)
			b = binary.LittleEndian.AppendUint16(b, h.DupACK)
		}
	}
	b = appendMACs(b, x.macs)
	u32(uint32(len(x.chunks)))
	for _, c := range x.chunks {
		i64(c.pos)
		u32(uint32(c.n))
		i64(c.min)
		i64(c.max)
		for _, bl := range c.blocks {
			i64(bl.first)
			i64(bl.last)
			for _, t := range bl.totals {
				i64(t.Packets)
				i64(t.Bytes)
			}
			u32(bl.crc)
		}
	}
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

// metaReader reads fields, failing once anything runs out.
type metaReader struct {
	b   []byte
	bad bool
}

func (r *metaReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return make([]byte, max(n, 0))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *metaReader) i64() int64  { return int64(binary.LittleEndian.Uint64(r.take(8))) }
func (r *metaReader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }
func (r *metaReader) u16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }

// count reads a table's length, refusing one over capacity or that can't fit in what is left at
// size bytes each.
func (r *metaReader) count(size, capacity int) int {
	n := int(r.u32())
	if n > capacity || n > len(r.b)/size {
		r.bad = true
		return 0
	}
	return n
}

// readMeta decodes a meta file into a finished index whose records file is fileSize bytes long.
func readMeta(b []byte, key [32]byte, fileSize int64) (*index, error) {
	if len(b) < 8+32+32 || string(b[:4]) != metaMagic || binary.LittleEndian.Uint32(b[4:8]) != metaVersion {
		return nil, errBadMeta
	}
	body, sum := b[:len(b)-32], b[len(b)-32:]
	if sha256.Sum256(body) != [32]byte(sum) || [32]byte(body[8:40]) != key {
		return nil, errBadMeta
	}
	r := &metaReader{b: body[40:]}
	x := &index{finished: true}
	if ns := r.i64(); ns >= 0 { // no packet's time is negative: the zero time of a capture without any (#94)
		x.start = time.Unix(0, ns)
	}
	x.span = Window{time.Duration(r.i64()), time.Duration(r.i64())}
	x.total = r.i64()
	s := &x.stats
	s.Frames, s.IP, s.NonIP, s.Untracked = r.i64(), r.i64(), r.i64(), r.i64()
	for i := range s.Malformed {
		s.Malformed[i] = r.i64()
	}
	s.Damaged = r.take(1)[0] == 1
	s.Backwards, s.Repeats, s.CappedAt, s.Capped = r.i64(), r.i64(), time.Duration(r.i64()), r.take(1)[0]
	if s.Backwards < 0 || s.Backwards > s.IP || s.Repeats < 0 || s.Repeats > s.IP || s.Capped > CappedEndpoints|CappedConversations|CappedFlows ||
		(s.Capped != 0 && s.Untracked == 0) || (s.Capped == 0 && s.CappedAt != 0) {
		return nil, errBadMeta
	}
	// Every count is checked against its total before it is added, so a crafted file can't wrap
	// a sum around to the right value (overflow).
	frames := s.Frames
	for _, v := range append([]int64{s.IP, s.NonIP, s.Untracked}, s.Malformed[:]...) {
		if v < 0 || v > frames {
			return nil, errBadMeta
		}
		frames -= v
	}
	if frames != 0 || x.span.End < x.span.Start {
		return nil, errBadMeta
	}
	maxEps, maxConvs, maxFlows, maxChunks := tableLimits(fileSize / recordSize)

	x.endpoints = make([]Endpoint, r.count(5, int(maxEps)))
	for i := range x.endpoints {
		n := int(r.take(1)[0])
		a, ok := netip.AddrFromSlice(r.take(n))
		if !ok || (n != 4 && n != 16) {
			return nil, errBadMeta
		}
		x.endpoints[i] = Endpoint{ID: EndpointID(i), Addr: a}
	}
	x.convs = make([]Conversation, r.count(8, int(maxConvs)))
	for i := range x.convs {
		c := Conversation{ID: ConversationID(i), A: EndpointID(r.u32()), B: EndpointID(r.u32())}
		if c.A > c.B || int(c.B) >= len(x.endpoints) {
			return nil, errBadMeta
		}
		x.convs[i] = c
	}
	nFlows := r.count(flowMetaSize, int(maxFlows))
	x.flows, x.flowTotals, x.flowTimes, x.facts = make([]Flow, nFlows), make([][2]Bucket, nFlows), make([]FlowTime, nFlows), make([]FlowFacts, nFlows)
	left := s.IP // packets the flow totals have yet to account for
	for i := range x.flows {
		f := Flow{ID: FlowID(i), Conv: ConversationID(r.u32()), IPProto: r.take(1)[0], A: EndpointID(r.u32()), B: EndpointID(r.u32()), APort: r.u16(), BPort: r.u16()}
		f.Proto = protoOf(f.IPProto)
		if int(f.Conv) >= len(x.convs) || x.convs[f.Conv] != (Conversation{f.Conv, min(f.A, f.B), max(f.A, f.B)}) {
			return nil, errBadMeta
		}
		x.flows[i] = f
		for d := range x.flowTotals[i] {
			t := Bucket{r.i64(), r.i64()}
			if t.Packets < 0 || t.Packets > left || t.Bytes < 0 || t.Bytes/maxWireSize > t.Packets {
				return nil, errBadMeta
			}
			x.flowTotals[i][d] = t
			left -= t.Packets
		}
		ft := FlowTime{time.Duration(r.i64()), time.Duration(r.i64())}
		if ft.First > ft.Last || ft.First < x.span.Start || ft.Last >= x.span.End {
			return nil, errBadMeta
		}
		x.flowTimes[i] = ft
		ff := &x.facts[i]
		for d := range ff.Dir {
			ff.Dir[d] = DirFacts{Seen: r.u16(), SYNs: r.take(1)[0], RSTs: r.take(1)[0], TTLMin: r.take(1)[0], TTLMax: r.take(1)[0],
				RSTTTLMin: r.take(1)[0], RSTTTLMax: r.take(1)[0]}
		}
		for d := range ff.Health {
			ff.Health[d] = Health{Resent: r.u16(), ZeroWindow: r.u16(), DupACK: r.u16()}
		}
		if !factsValid(ff, f.Proto, &x.flowTotals[i]) {
			return nil, errBadMeta
		}
	}
	if left != 0 || s.IP > fileSize/recordSize {
		return nil, errBadMeta
	}
	if x.macs = readMACs(r, x.endpoints, x.total); x.macs == nil || x.macs.Untracked > s.Frames {
		return nil, errBadMeta
	}
	x.chunks = make([]chunk, r.count(chunkMetaSize, int(maxChunks)))
	var pos int64
	var indexed int64
	for i := range x.chunks {
		c := chunk{pos: r.i64(), n: int(r.u32()), min: r.i64(), max: r.i64()}
		if c.pos != pos || c.n <= 0 || c.min > c.max {
			return nil, errBadMeta
		}
		nb := (c.n + blockLen - 1) / blockLen
		if nb > len(r.b)/blockMetaSize {
			return nil, errBadMeta
		}
		c.blocks = make([]block, nb)
		prev := c.min
		for j := range c.blocks {
			bl := block{first: r.i64(), last: r.i64()}
			var n int64
			for p := range bl.totals {
				t := Bucket{r.i64(), r.i64()}
				if t.Packets < 0 || t.Packets > blockLen || t.Bytes < 0 || t.Bytes > t.Packets*maxWireSize {
					return nil, errBadMeta
				}
				bl.totals[p] = t
				n += t.Packets
			}
			bl.crc = r.u32()
			if bl.first < prev || bl.last < bl.first || bl.last > c.max || n != int64(min(blockLen, c.n-j*blockLen)) {
				return nil, errBadMeta
			}
			prev = bl.last
			c.blocks[j] = bl
		}
		if c.blocks[0].first != c.min || c.blocks[nb-1].last != c.max {
			return nil, errBadMeta
		}
		x.chunks[i] = c
		pos += int64(c.n) * recordSize
		indexed += int64(c.n)
	}
	if r.bad || len(r.b) != 0 || pos != fileSize || indexed != s.IP {
		return nil, errBadMeta
	}
	x.fileEnd = pos
	return x, nil
}

// tableLimits is the most endpoints, conversations, flows and chunks an index of this many
// records can have: every flow and conversation has a packet, a conversation two endpoints, and
// every chunk but the last at least chunkLen records; the tables are capped too (D34).
func tableLimits(records int64) (eps, convs, flows, chunks int64) {
	flows = min(records, int64(tableCaps.flows))
	convs = min(records, int64(tableCaps.conversations))
	eps = min(2*records, int64(tableCaps.endpoints))
	return eps, convs, flows, records/chunkLen + 1
}

func protoOf(ipProto uint8) Proto {
	switch ipProto {
	case 6:
		return ProtoTCP
	case 17:
		return ProtoUDP
	case 1, 58:
		return ProtoICMP
	}
	return ProtoOther
}

// factsValid checks a flow's facts against its protocol and its packets each way: a damaged or
// crafted meta file can't give a fact the flow couldn't have (D66).
func factsValid(ff *FlowFacts, p Proto, totals *[2]Bucket) bool {
	for d, df := range ff.Dir {
		n, h := totals[d].Packets, ff.Health[d]
		if n == 0 {
			if df != (DirFacts{}) || h != (Health{}) {
				return false
			}
			continue
		}
		if df.Seen&^seenMask(p) != 0 || df.TTLMin > df.TTLMax || int64(df.SYNs) > n || int64(df.RSTs) > n ||
			int64(h.Resent) > n || int64(h.ZeroWindow) > n || int64(h.DupACK) > n {
			return false
		}
		if p != ProtoTCP {
			if df.SYNs != 0 || df.RSTs != 0 || df.RSTTTLMin != 0 || df.RSTTTLMax != 0 || h != (Health{}) {
				return false
			}
			continue
		}
		if (df.SYNs > 0) != (df.Seen&SeenSYN != 0) || (df.RSTs > 0) != (df.Seen&SeenRST != 0) ||
			df.RSTTTLMin > df.RSTTTLMax || (df.RSTs == 0 && (df.RSTTTLMin != 0 || df.RSTTTLMax != 0)) {
			return false
		}
	}
	return true
}

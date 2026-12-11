package engine

import (
	"container/heap"
	"context"
	"errors"
	"io"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// record is the index's 24 bytes per packet (D32).
type record struct {
	off   int64  // nanoseconds since Start()
	frame uint64 // D32's frame number
	size  uint32 // wire length
	flow  uint32 // flow ID; the top bit set if the packet was sent by the flow's B
}

const (
	flowMask = 1<<31 - 1
	fromB    = 1 << 31
)

// index is what a capture and its views share. The indexing goroutine (run) alone writes it,
// in batches published under mu.
type index struct {
	total     int64
	read      atomic.Int64 // bytes of the capture read, for progress
	changes   atomic.Uint64
	cancelled atomic.Bool
	notKept   atomic.Bool

	file    backing
	cache   blockCache
	readErr atomic.Pointer[error] // the first failed read of the index by a query

	mu         sync.RWMutex
	start      time.Time
	span       Window
	stats      Stats
	chunks     []chunk  // records on file, each chunk sorted on its own (D33)
	fileEnd    int64    // bytes of the file in chunks
	tail       []record // records not yet in a chunk, in the order read
	endpoints  []Endpoint
	convs      []Conversation
	flows      []Flow
	flowTotals [][2]Bucket // per flow and direction (0: sent by the flow's A)
	finished   bool
	err        error
}

// batchSize is how many frames the indexer handles between publishing to readers.
const batchSize = 4096

type flowKey struct {
	a, b   EndpointID
	ap, bp uint16
	proto  uint8
}

// run reads every frame. Only this goroutine touches the interning maps; readers see new data
// when a batch is published under the write lock.
func (x *index) run(ctx context.Context, fr frameReader) {
	epIDs := map[netip.Addr]EndpointID{}
	convIDs := map[[2]EndpointID]ConversationID{}
	flowIDs := map[flowKey]FlowID{}
	var (
		start    time.Time
		started  bool
		span     Window
		frameNo  uint64
		recs     []record
		newEps   []Endpoint
		newConvs []Conversation
		newFlows []Flow
		delta    = map[uint32]Bucket{} // this batch's traffic per flow and direction
		stats    Stats
	)
	publish := func(final bool, err error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.start, x.span, x.stats = start, span, stats
		x.tail = append(x.tail, recs...)
		x.endpoints = append(x.endpoints, newEps...)
		x.convs = append(x.convs, newConvs...)
		x.flows = append(x.flows, newFlows...)
		for len(x.flowTotals) < len(x.flows) {
			x.flowTotals = append(x.flowTotals, [2]Bucket{})
		}
		for f, b := range delta {
			t := &x.flowTotals[f&flowMask][f>>31]
			t.Packets += b.Packets
			t.Bytes += b.Bytes
		}
		clear(delta)
		recs, newEps, newConvs, newFlows = recs[:0], newEps[:0], newConvs[:0], newFlows[:0]
		if final {
			x.finished, x.err = true, err
		}
		x.changes.Add(1)
	}
	// finish publishes the last batch, moves the tail into a chunk and ends indexing.
	finish := func(err error) {
		publish(false, nil)
		if err == nil {
			err = x.flush()
		}
		publish(true, err)
	}
	intern := func(a netip.Addr) EndpointID {
		id, ok := epIDs[a]
		if !ok {
			id = EndpointID(len(epIDs))
			epIDs[a] = id
			newEps = append(newEps, Endpoint{ID: id, Addr: a})
		}
		return id
	}
	for {
		for i := 0; i < batchSize; i++ {
			f, err := fr.next()
			if errors.Is(err, errSkippedBlock) {
				stats.Frames++
				stats.Malformed[MalformedBlock]++
				continue
			}
			if err != nil {
				switch {
				case errors.Is(err, io.EOF):
					finish(nil)
				case errors.Is(err, errDamaged): // keep what came before it (D25)
					stats.Damaged = true
					finish(nil)
				default: // the operating system's
					finish(err)
				}
				return
			}
			stats.Frames++
			frameNo++
			d := decode(f.link, f.data)
			switch {
			case d.bad != MalformedNone:
				stats.Malformed[d.bad]++
				continue
			case d.nonIP:
				stats.NonIP++
				continue
			}
			if !f.hasTS || f.ts < 0 {
				stats.Malformed[MalformedTimestamp]++
				continue
			}
			ts := time.Unix(0, f.ts)
			stats.IP++
			if !started {
				start, started = ts, true
			}
			off := ts.Sub(start)
			if stats.IP == 1 || off < span.Start {
				span.Start = off
			}
			if stats.IP == 1 || off >= span.End {
				span.End = off + 1
			}
			src, dst := intern(d.src), intern(d.dst)
			ckey := [2]EndpointID{min(src, dst), max(src, dst)}
			conv, ok := convIDs[ckey]
			if !ok {
				conv = ConversationID(len(convIDs))
				convIDs[ckey] = conv
				newConvs = append(newConvs, Conversation{ID: conv, A: ckey[0], B: ckey[1]})
			}
			fkey := flowKey{a: src, ap: d.sport, b: dst, bp: d.dport, proto: d.ipProto}
			if dst < src || (dst == src && d.dport < d.sport) {
				fkey = flowKey{a: dst, ap: d.dport, b: src, bp: d.sport, proto: d.ipProto}
			}
			flow, ok := flowIDs[fkey]
			if !ok {
				flow = FlowID(len(flowIDs))
				flowIDs[fkey] = flow
				newFlows = append(newFlows, Flow{ID: flow, Conv: conv, IPProto: d.ipProto, Proto: d.proto,
					A: src, B: dst, APort: d.sport, BPort: d.dport})
			}
			dir := uint32(0)
			if fl := x.flowAt(flow, newFlows); src != fl.A || d.sport != fl.APort {
				dir = 1
			}
			t := delta[uint32(flow)|dir<<31]
			t.Packets++
			t.Bytes += int64(f.size)
			delta[uint32(flow)|dir<<31] = t
			recs = append(recs, record{off: int64(off), frame: frameNo, size: f.size, flow: uint32(flow) | dir<<31})
		}
		publish(false, nil)
		if len(x.tail) >= chunkLen {
			if err := x.flush(); err != nil { // a full disk stops indexing (D66)
				publish(true, err)
				return
			}
		}
		if ctx.Err() != nil {
			finish(nil)
			return
		}
	}
}

// flush seals the tail into a chunk at the end of the file. Only the indexing goroutine calls it,
// and only it writes the tail and the file's end, so it reads them without the lock; readers see
// the chunk and lose the tail at the same moment.
func (x *index) flush() error {
	if len(x.tail) == 0 {
		return nil
	}
	c, b := sealChunk(append([]record(nil), x.tail...))
	c.pos = x.fileEnd
	if _, err := x.file.WriteAt(b, c.pos); err != nil {
		return err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.chunks = append(x.chunks, c)
	x.fileEnd += int64(len(b))
	x.tail = x.tail[:0]
	x.changes.Add(1)
	return nil
}

// flowAt finds flow id among the published flows or the batch not yet published. Only the
// indexing goroutine calls it, and only it writes x.flows, so no lock is needed to read.
func (x *index) flowAt(id FlowID, batch []Flow) Flow {
	if int(id) < len(x.flows) {
		return x.flows[id]
	}
	return batch[int(id)-len(x.flows)]
}

// release drops the index and closes its file; afterwards every query is empty.
func (x *index) release() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.chunks, x.tail, x.endpoints, x.convs, x.flows, x.flowTotals = nil, nil, nil, nil, nil, nil
	x.span = Window{}
	x.changes.Add(1)
	if x.file == nil {
		return nil
	}
	err := x.file.Close()
	x.file = nil
	return err
}

// whole reports whether w covers everything indexed, so totals answer for it. Under mu.
func (x *index) whole(w Window) bool {
	return w.Start <= x.span.Start && w.End >= x.span.End
}

// overlap returns the range of c's blocks that may hold records in w.
func (c *chunk) overlap(w Window) (lo, hi int) {
	if c.max < int64(w.Start) || c.min >= int64(w.End) {
		return 0, 0
	}
	lo = sort.Search(len(c.blocks), func(i int) bool { return c.blocks[i].last >= int64(w.Start) })
	hi = sort.Search(len(c.blocks), func(i int) bool { return c.blocks[i].first >= int64(w.End) })
	return lo, hi
}

// readBlock returns block bi of chunk ci, from the cache or the file. A failed read is recorded
// for Progress and gives nil. Under mu.
func (x *index) readBlock(ci, bi int) []record {
	c := &x.chunks[ci]
	pos := c.pos + int64(bi)*blockLen*recordSize
	if recs := x.cache.get(pos); recs != nil {
		return recs
	}
	buf := make([]byte, c.count(bi)*recordSize)
	if _, err := x.file.ReadAt(buf, pos); err != nil {
		x.readErr.CompareAndSwap(nil, &err)
		x.changes.Add(1)
		return nil
	}
	recs := decodeRecords(make([]record, 0, c.count(bi)), buf)
	for _, r := range recs {
		if int(r.flow&flowMask) >= len(x.flows) { // a damaged cache entry (D66)
			err := errBadMeta
			x.readErr.CompareAndSwap(nil, &err)
			x.changes.Add(1)
			return nil
		}
	}
	x.cache.put(pos, recs)
	return recs
}

// scan calls fn for each record in w that f matches, chunk by chunk (not in time order), until
// fn returns false. Under mu.
func (x *index) scan(w Window, f *Filter, fn func(record) bool) {
	for ci := range x.chunks {
		lo, hi := x.chunks[ci].overlap(w)
		for bi := lo; bi < hi; bi++ {
			for _, r := range x.readBlock(ci, bi) {
				if r.off >= int64(w.Start) && r.off < int64(w.End) && f.matches(x, r.flow) && !fn(r) {
					return
				}
			}
		}
	}
	for _, r := range x.tail {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && f.matches(x, r.flow) && !fn(r) {
			return
		}
	}
}

// ordered calls fn for each record in w that f matches in time order, merging the chunks that
// overlap w (D33), until fn returns false. Under mu.
func (x *index) ordered(w Window, f *Filter, fn func(record) bool) {
	var h cursors
	for ci := range x.chunks {
		lo, hi := x.chunks[ci].overlap(w)
		if lo < hi {
			cu := &cursor{x: x, ci: ci, bi: lo, hi: hi, w: w, f: f}
			if cu.next() {
				h = append(h, cu)
			}
		}
	}
	var tail []record
	for _, r := range x.tail {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && f.matches(x, r.flow) {
			tail = append(tail, r)
		}
	}
	if len(tail) > 0 {
		sort.SliceStable(tail, func(i, j int) bool { return tail[i].off < tail[j].off })
		cu := &cursor{recs: tail}
		cu.next()
		h = append(h, cu)
	}
	heap.Init(&h)
	for len(h) > 0 {
		cu := h[0]
		if !fn(cu.cur) {
			return
		}
		if cu.next() {
			heap.Fix(&h, 0)
		} else {
			heap.Pop(&h)
		}
	}
}

// cursor walks one chunk's records in w (or a sorted slice, when x is nil).
type cursor struct {
	x          *index
	f          *Filter
	w          Window
	ci, bi, hi int
	recs       []record
	i          int
	cur        record
}

// next moves to the next record in w and reports whether there is one.
func (cu *cursor) next() bool {
	if cu.x == nil { // a sorted slice
		if cu.i >= len(cu.recs) {
			return false
		}
		cu.cur = cu.recs[cu.i]
		cu.i++
		return true
	}
	for {
		for cu.i < len(cu.recs) {
			r := cu.recs[cu.i]
			cu.i++
			if r.off >= int64(cu.w.End) {
				return false
			}
			if r.off >= int64(cu.w.Start) && cu.f.matches(cu.x, r.flow) {
				cu.cur = r
				return true
			}
		}
		if cu.bi >= cu.hi {
			return false
		}
		cu.recs, cu.i = cu.x.readBlock(cu.ci, cu.bi), 0
		cu.bi++
	}
}

type cursors []*cursor

func (h cursors) Len() int { return len(h) }
func (h cursors) Less(i, j int) bool {
	if h[i].cur.off != h[j].cur.off {
		return h[i].cur.off < h[j].cur.off
	}
	return h[i].cur.frame < h[j].cur.frame
}
func (h cursors) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *cursors) Push(v any)   { *h = append(*h, v.(*cursor)) }
func (h *cursors) Pop() any {
	old := *h
	v := old[len(old)-1]
	*h = old[:len(old)-1]
	return v
}

// activity adds the packets and bytes in w, split into len(out) buckets, to out: a block wholly
// inside one bucket counts by its totals (D65), the rest record by record. Under mu.
func (x *index) activity(w Window, f *Filter, out []Bucket) {
	n := len(out)
	add := func(r record) bool {
		b := &out[slice(w, n, r.off)]
		b.Packets++
		b.Bytes += int64(r.size)
		return true
	}
	for ci := range x.chunks {
		c := &x.chunks[ci]
		lo, hi := c.overlap(w)
		for bi := lo; bi < hi; bi++ {
			bl := c.blocks[bi]
			if f == nil && bl.first >= int64(w.Start) && bl.last < int64(w.End) {
				if s := slice(w, n, bl.first); s == slice(w, n, bl.last) {
					out[s].Packets += c.count(bi)
					out[s].Bytes += bl.bytes
					continue
				}
			}
			for _, r := range x.readBlock(ci, bi) {
				if r.off >= int64(w.Start) && r.off < int64(w.End) && f.matches(x, r.flow) {
					add(r)
				}
			}
		}
	}
	for _, r := range x.tail {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && f.matches(x, r.flow) {
			add(r)
		}
	}
}

// perFlow calls fn with each flow's traffic in w that f matches, from the totals when w covers
// everything. Under mu.
func (x *index) perFlow(w Window, f *Filter, fn func(flow uint32, b Bucket)) {
	if x.whole(w) {
		for id, t := range x.flowTotals {
			for dir := range t {
				if t[dir].Packets > 0 && f.matches(x, uint32(id)|uint32(dir)<<31) {
					fn(uint32(id), t[dir])
				}
			}
		}
		return
	}
	x.scan(w, f, func(r record) bool {
		fn(r.flow&flowMask, Bucket{1, int64(r.size)})
		return true
	})
}

// packet expands a record with the flow table. Under mu.
func (x *index) packet(r record) Packet {
	fl := x.flows[r.flow&flowMask]
	sender := fl.A
	if r.flow&fromB != 0 {
		sender = fl.B
	}
	return Packet{Offset: time.Duration(r.off), Frame: r.frame, Size: r.size, Flow: fl.ID,
		Conv: fl.Conv, Proto: fl.Proto, AtoB: sender == x.convs[fl.Conv].A}
}

package engine

import (
	"cmp"
	"container/heap"
	"context"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// record is the index's 24 bytes per packet (D32).
type record struct {
	off  int64  // nanoseconds since Start()
	word uint64 // D32's frame number in bits 0–39; the header byte in 40–47, wordHeader if it was read (D196)
	size uint32 // wire length
	flow uint32 // flow ID; the top bit set if the packet was sent by the flow's B
}

const (
	flowMask = 1<<31 - 1
	fromB    = 1 << 31

	frameMask  = 1<<40 - 1 // past this many frames indexing stops
	wordShift  = 40        // the header byte: TCP flags, or the ICMP or ICMPv6 type
	wordHeader = 1 << 48   // the header byte was read
)

// errTooManyFrames stops indexing at the frame the record can't number; what came before stays.
var errTooManyFrames = errors.New("the capture has more than 2^40 frames; indexing stopped there")

// frameNo is the record's frame number.
func (r *record) frameNo() uint64 { return r.word & frameMask }

// headerWord is d's header byte, placed in a record's word: the TCP flags or the ICMP type when
// they were read, nothing for a later fragment, a cut ICMP header or another protocol.
func headerWord(d *decoded) uint64 {
	switch {
	case d.proto == ProtoTCP && !d.laterFrag:
		return uint64(d.tcpFlags)<<wordShift | wordHeader
	case d.hasICMP:
		return uint64(d.icmpType)<<wordShift | wordHeader
	}
	return 0
}

// index is what a capture and its views share. The indexing goroutine (run) alone writes it,
// in batches published under mu.
type index struct {
	total     int64
	read      atomic.Int64 // bytes of the capture read, for progress
	changes   atomic.Uint64
	cancelled atomic.Bool
	notKept   atomic.Bool
	closed    atomic.Bool

	file     backing
	cache    blockCache
	readErr  atomic.Pointer[error] // the first failed read of the index by a query
	onDamage func()                // called once when a block is found damaged; set before queries run
	damaged  atomic.Bool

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
	flowTimes  []FlowTime  // per flow: its first and last packet so far (D124)
	facts      []FlowFacts // per flow, set when indexing ends (D196)
	macs       *MACTable   // set when indexing ends (D196)
	finished   bool
	err        error

	findings findingsStore // D196: the findings detect set
}

// FlowTime is one flow's first and last packet, both directions (D124).
type FlowTime struct{ First, Last time.Duration }

// tableCaps bound the distinct endpoints, conversations and flows of one capture (D34). Spike
// S17 measured the heap while indexing at about 138 B per endpoint, 87 B per conversation and
// 213 B per flow, so these defaults keep the tables under about 0.9 GiB.
var tableCaps = struct{ endpoints, conversations, flows int }{1 << 20, 3 << 19, 3 << 20}

// pulseCeiling is the most records one Pulses call reads before it samples (D35). Spike S10
// scanned about 9M records per second, so this is about 7 ms: under half a frame at 60 fps.
var pulseCeiling int64 = 1 << 16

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
		d        decoded // reused: decodeTo overwrites it whole
		facts    pages[FlowFacts]
		states   pages[flowState] // freed when indexing ends
		lastTS   int64
		macs     macBuild
	)
	publish := func(final bool, err error) {
		var flat []FlowFacts
		var mt *MACTable
		if final { // the state goes first, so the copy's peak is the facts alone
			states = pages[flowState]{}
			flat = facts.flat()
			facts = pages[FlowFacts]{}
			if !started && macs.any { // no IP packet: times count from the first message (M4)
				start = time.Unix(0, macs.first)
			}
			mt = macs.table(start.UnixNano(), epIDs)
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		x.start, x.span, x.stats = start, span, stats
		x.tail = append(x.tail, recs...)
		x.endpoints = appendCapped(x.endpoints, newEps, tableCaps.endpoints)
		x.convs = appendCapped(x.convs, newConvs, tableCaps.conversations)
		x.flows = appendCapped(x.flows, newFlows, tableCaps.flows)
		x.flowTotals = growCapped(x.flowTotals, len(x.flows), tableCaps.flows)
		for f, b := range delta {
			t := &x.flowTotals[f&flowMask][f>>31]
			t.Packets += b.Packets
			t.Bytes += b.Bytes
		}
		clear(delta)
		for n := len(x.flowTimes); n < len(x.flows); n++ { // a new flow's first packet is in this batch
			x.flowTimes = growCapped(x.flowTimes, n+1, tableCaps.flows)
			x.flowTimes[n] = FlowTime{math.MaxInt64, math.MinInt64}
		}
		for _, r := range recs {
			t := &x.flowTimes[r.flow&flowMask]
			off := time.Duration(r.off)
			t.First, t.Last = min(t.First, off), max(t.Last, off)
		}
		recs, newEps, newConvs, newFlows = recs[:0], newEps[:0], newConvs[:0], newFlows[:0]
		if final {
			x.finished, x.err, x.facts, x.macs = true, err, flat, mt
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
				case errors.Is(err, context.Canceled): // the read noticed it (ctxReader)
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
			if frameNo++; frameNo > frameMask {
				finish(errTooManyFrames)
				return
			}
			if !macs.t.LinkLayer && ethernetLike(f.link) {
				macs.t.LinkLayer = true
			}
			decodeTo(&d, f.link, f.data, int(f.size))
			switch {
			case d.bad != MalformedNone:
				stats.Malformed[d.bad]++
				continue
			case d.nonIP:
				stats.NonIP++
				if d.macMsg != msgNone && f.hasTS && f.ts >= 0 {
					macs.observe(&d, frameNo, f.ts)
				}
				continue
			}
			if !f.hasTS || f.ts < 0 {
				stats.Malformed[MalformedTimestamp]++
				continue
			}
			if d.macMsg != msgNone {
				macs.observe(&d, frameNo, f.ts)
			}
			// Which table entries this packet needs; past a table's cap it is untracked (D34).
			src, srcOK := epIDs[d.src]
			dst, dstOK := epIDs[d.dst]
			var conv ConversationID
			var flow FlowID
			convOK, flowOK := false, false
			fkey := func() flowKey {
				if dst < src || (dst == src && d.dport < d.sport) {
					return flowKey{a: dst, ap: d.dport, b: src, bp: d.sport, proto: d.ipProto}
				}
				return flowKey{a: src, ap: d.sport, b: dst, bp: d.dport, proto: d.ipProto}
			}
			if srcOK && dstOK {
				if conv, convOK = convIDs[[2]EndpointID{min(src, dst), max(src, dst)}]; convOK {
					flow, flowOK = flowIDs[fkey()]
				}
			}
			needEps := 0
			if !srcOK {
				needEps++
			}
			if !dstOK && d.dst != d.src {
				needEps++
			}
			var capped uint8
			if len(epIDs)+needEps > tableCaps.endpoints {
				capped |= CappedEndpoints
			}
			if !convOK && len(convIDs) >= tableCaps.conversations {
				capped |= CappedConversations
			}
			if !flowOK && len(flowIDs) >= tableCaps.flows {
				capped |= CappedFlows
			}
			if capped != 0 {
				if stats.Untracked == 0 {
					stats.Capped, stats.CappedAt = capped, time.Unix(0, f.ts).Sub(start)
				}
				stats.Untracked++
				continue
			}
			ts := time.Unix(0, f.ts)
			if stats.IP > 0 && f.ts < lastTS {
				stats.Backwards++
			}
			lastTS = f.ts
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
			src, dst = intern(d.src), intern(d.dst)
			if !convOK {
				ckey := [2]EndpointID{min(src, dst), max(src, dst)}
				conv = ConversationID(len(convIDs))
				convIDs[ckey] = conv
				newConvs = append(newConvs, Conversation{ID: conv, A: ckey[0], B: ckey[1]})
			}
			if !flowOK {
				flow = FlowID(len(flowIDs))
				flowIDs[fkey()] = flow
				newFlows = append(newFlows, Flow{ID: flow, Conv: conv, IPProto: d.ipProto, Proto: d.proto,
					A: src, B: dst, APort: d.sport, BPort: d.dport})
				facts.add()
				states.add()
			}
			dir := uint32(0)
			if fl := x.flowAt(flow, newFlows); src != fl.A || d.sport != fl.APort {
				dir = 1
			}
			if observe(facts.at(int(flow)), states.at(int(flow)), &d, int(dir), f.ts) {
				stats.Repeats++
			}
			t := delta[uint32(flow)|dir<<31]
			t.Packets++
			t.Bytes += int64(f.size)
			delta[uint32(flow)|dir<<31] = t
			recs = append(recs, record{off: int64(off), word: frameNo | headerWord(&d), size: f.size, flow: uint32(flow) | dir<<31})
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
	// Every flow in the tail was published before flush runs, so x.flows has it.
	c, b := sealChunk(append([]record(nil), x.tail...), func(f uint32) Proto { return x.flows[f&flowMask].Proto })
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
	x.closed.Store(true)
	x.mu.Lock()
	defer x.mu.Unlock()
	x.chunks, x.tail, x.endpoints, x.convs, x.flows, x.flowTotals, x.flowTimes, x.facts, x.macs = nil, nil, nil, nil, nil, nil, nil, nil, nil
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
	recs, _ := x.loadBlock(ci, bi, true)
	return recs
}

// loadBlock is readBlock with the error, putting what it reads from the file into the block cache
// only if keep is set. Under mu.
func (x *index) loadBlock(ci, bi int, keep bool) ([]record, error) {
	c := &x.chunks[ci]
	pos := c.pos + int64(bi)*blockLen*recordSize
	if recs := x.cache.get(pos); recs != nil {
		return recs, nil
	}
	buf := make([]byte, c.count(bi)*recordSize)
	if _, err := x.file.ReadAt(buf, pos); err != nil {
		x.readErr.CompareAndSwap(nil, &err)
		x.changes.Add(1)
		return nil, err
	}
	bl := &c.blocks[bi]
	recs := decodeRecords(make([]record, 0, c.count(bi)), buf)
	ok := crc32.Checksum(buf, castagnoli) == bl.crc && recs[0].off == bl.first && recs[len(recs)-1].off == bl.last
	prev := bl.first
	for _, r := range recs { // a file edited to match its CRC still can't break a query
		ok = ok && int(r.flow&flowMask) < len(x.flows) && r.off >= prev
		prev = r.off
	}
	if !ok { // a damaged cache entry (D66)
		err := errBadMeta
		x.readErr.CompareAndSwap(nil, &err)
		x.changes.Add(1)
		if x.onDamage != nil && x.damaged.CompareAndSwap(false, true) {
			x.onDamage()
		}
		return nil, err
	}
	if keep {
		x.cache.put(pos, recs)
	}
	return recs, nil
}

// ordered calls fn for each record in w that f matches in time order, merging the chunks that
// overlap w (D33), until fn returns false. Under mu.
func (x *index) ordered(w Window, fs flowSet, fn func(record) bool) {
	h, _ := x.merge(w, fs, false)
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

// merge starts the merge of ordered: a heap of cursors, one per chunk overlapping w and one for
// the tail, each on its first record in w that fs matches. A scan's cursors read around the
// block cache and stop at a block they can't read, keeping the error. Under mu.
func (x *index) merge(w Window, fs flowSet, scan bool) (cursors, error) {
	var h cursors
	for ci := range x.chunks {
		lo, hi := x.chunks[ci].overlap(w)
		if lo < hi {
			cu := &cursor{x: x, ci: ci, bi: lo, hi: hi, w: w, fs: fs, scan: scan}
			if cu.next() {
				h = append(h, cu)
			} else if cu.err != nil {
				return nil, cu.err
			}
		}
	}
	var tail []record
	for _, r := range x.tail {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && fs.has(r.flow) {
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
	return h, nil
}

// cursor walks one chunk's records in w (or a sorted slice, when x is nil).
type cursor struct {
	x          *index
	fs         flowSet
	w          Window
	ci, bi, hi int
	recs       []record
	i          int
	cur        record
	scan       bool  // read around the block cache, stopping at a block that can't be read
	err        error // why a scan's cursor stopped early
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
			if r.off >= int64(cu.w.Start) && cu.fs.has(r.flow) {
				cu.cur = r
				return true
			}
		}
		if cu.bi >= cu.hi {
			return false
		}
		if cu.scan {
			if cu.recs, cu.err = cu.x.loadBlock(cu.ci, cu.bi, false); cu.err != nil {
				return false
			}
		} else {
			cu.recs = cu.x.readBlock(cu.ci, cu.bi)
		}
		cu.i = 0
		cu.bi++
	}
}

type cursors []*cursor

func (h cursors) Len() int { return len(h) }
func (h cursors) Less(i, j int) bool {
	if h[i].cur.off != h[j].cur.off {
		return h[i].cur.off < h[j].cur.off
	}
	return h[i].cur.frameNo() < h[j].cur.frameNo()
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
// filtered gives a filter pass's per-block totals of chunk ci, or nil where the pass hasn't been.
func (x *index) activity(w Window, fs flowSet, filtered func(ci int) []protoTotals, out []Bucket) {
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
		var ft []protoTotals
		if fs != nil {
			ft = filtered(ci)
		}
		for bi := lo; bi < hi; bi++ {
			bl := &c.blocks[bi]
			if (fs == nil || ft != nil) && bl.first >= int64(w.Start) && bl.last < int64(w.End) {
				if s := slice(w, n, bl.first); s == slice(w, n, bl.last) {
					t := &bl.totals
					if ft != nil {
						t = &ft[bi]
					}
					b := total(t)
					out[s].Packets += b.Packets
					out[s].Bytes += b.Bytes
					continue
				}
			}
			for _, r := range x.readBlock(ci, bi) {
				if r.off >= int64(w.Start) && r.off < int64(w.End) && fs.has(r.flow) {
					add(r)
				}
			}
		}
	}
	for _, r := range x.tail {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && fs.has(r.flow) {
			add(r)
		}
	}
}

// protocols adds the packets and bytes per protocol in w to out: a block wholly inside w counts by
// its totals (D35), the edge blocks record by record. Under mu.
func (x *index) protocols(w Window, fs flowSet, filtered func(ci int) []protoTotals, out *protoTotals) {
	add := func(r record) {
		if r.off >= int64(w.Start) && r.off < int64(w.End) && fs.has(r.flow) {
			t := &out[x.flows[r.flow&flowMask].Proto]
			t.Packets++
			t.Bytes += int64(r.size)
		}
	}
	for ci := range x.chunks {
		c := &x.chunks[ci]
		lo, hi := c.overlap(w)
		var ft []protoTotals
		if fs != nil {
			ft = filtered(ci)
		}
		for bi := lo; bi < hi; bi++ {
			bl := &c.blocks[bi]
			if (fs == nil || ft != nil) && bl.first >= int64(w.Start) && bl.last < int64(w.End) {
				t := &bl.totals
				if ft != nil {
					t = &ft[bi]
				}
				for p := range out {
					out[p].Packets += t[p].Packets
					out[p].Bytes += t[p].Bytes
				}
				continue
			}
			for _, r := range x.readBlock(ci, bi) {
				add(r)
			}
		}
	}
	for _, r := range x.tail {
		add(r)
	}
}

// perFlow calls fn, under mu (read), with the traffic in w that fs matches of each of the first
// nf flows, by flow and direction (the flow ID, the top bit set for packets sent by the flow's
// B): from the totals under one hold of mu when w covers everything, else by scanChunks, which
// stops within a block once ctx is done: perFlow then returns false. Not under mu.
func (x *index) perFlow(ctx context.Context, w Window, fs flowSet, nf int, fn func(flowDir uint32, b Bucket)) bool {
	x.mu.RLock()
	if x.whole(w) {
		defer x.mu.RUnlock()
		for id, t := range x.flowTotals[:min(nf, len(x.flowTotals))] {
			for dir := range t {
				if t[dir].Packets > 0 && fs.has(uint32(id)|uint32(dir)<<31) {
					fn(uint32(id)|uint32(dir)<<31, t[dir])
				}
			}
		}
		return true
	}
	x.mu.RUnlock()
	return x.scanChunks(ctx, w, fs, nf, func(r record) bool {
		fn(r.flow, Bucket{1, int64(r.size)})
		return true
	})
}

// scanChunks is scan for long scans: it takes mu (read) for one sealed chunk at a time, so
// indexing can publish and other queries run between chunks, and reads the chunks sealed
// meanwhile and the tail under one last hold. Sealed chunks never change and the tail moves into
// a chunk under the write lock, so every record indexed by the end is read once. Records of
// flows from nf on, which appeared during the scan, are left out. It looks at ctx before each
// block, whether or not fs matches anything (#66), and returns false if that ended the scan. fn
// runs under mu. Not under mu.
func (x *index) scanChunks(ctx context.Context, w Window, fs flowSet, nf int, fn func(record) bool) bool {
	cancelled := false
	want := func(r record) bool {
		return r.off >= int64(w.Start) && r.off < int64(w.End) && int(r.flow&flowMask) < nf && fs.has(r.flow)
	}
	chunk := func(ci int) bool {
		lo, hi := x.chunks[ci].overlap(w)
		for bi := lo; bi < hi; bi++ {
			if cancelled = ctx.Err() != nil; cancelled {
				return false
			}
			for _, r := range x.readBlock(ci, bi) {
				if want(r) && !fn(r) {
					return false
				}
			}
		}
		return true
	}
	x.mu.RLock()
	sealed := len(x.chunks)
	x.mu.RUnlock()
	for ci := 0; ci < sealed; ci++ {
		x.mu.RLock()
		more := ci < len(x.chunks) && chunk(ci) // fewer chunks: released
		x.mu.RUnlock()
		if !more {
			return !cancelled
		}
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	for ci := sealed; ci < len(x.chunks); ci++ {
		if !chunk(ci) {
			return !cancelled
		}
	}
	for _, r := range x.tail {
		if want(r) && !fn(r) {
			break
		}
	}
	return true
}

// packet expands a record with the flow table. Under mu.
func (x *index) packet(r record) Packet {
	fl := x.flows[r.flow&flowMask]
	sender := fl.A
	if r.flow&fromB != 0 {
		sender = fl.B
	}
	p := Packet{Offset: time.Duration(r.off), Frame: r.frameNo(), Size: r.size, Flow: fl.ID,
		Conv: fl.Conv, Proto: fl.Proto, AtoB: sender == x.convs[fl.Conv].A, Header: r.word&wordHeader != 0}
	switch b := uint8(r.word >> wordShift); fl.Proto {
	case ProtoTCP:
		p.TCPFlags = b
	case ProtoICMP:
		p.ICMPType = b
	}
	return p
}

// pulseScratch reuses the per-conversation slots Pulses needs, one set per concurrent call.
var pulseScratch sync.Pool

// pulses counts packets per slice, conversation, direction and protocol. Chunks are sorted, so
// their records come slice after slice: each slice's counts go to a compact list of the
// conversations seen in it (slot[conv] is its place + 1), flushed to the output whenever the slice
// changes; overlapping chunks and the tail may repeat a slice, so the output is sorted and merged
// at the end. Under mu.
func (x *index) pulses(w Window, width int64, fs flowSet) PulseSlices {
	// The ceiling: the records of the blocks to read, known before reading any (D35).
	var records int64
	for ci := range x.chunks {
		lo, hi := x.chunks[ci].overlap(w)
		for bi := lo; bi < hi; bi++ {
			records += x.chunks[ci].count(bi)
		}
	}
	every := max(1, (records+pulseCeiling-1)/pulseCeiling)

	var slot []int32
	if p, _ := pulseScratch.Get().(*[]int32); p != nil && cap(*p) >= len(x.convs) {
		slot = (*p)[:len(x.convs)]
	} else {
		slot = make([]int32, len(x.convs))
	}
	type seen struct {
		conv ConversationID
		n    [8]int64 // AtoB<<2 | protocol
	}
	var list []seen
	var order []ConversationID
	var out []Pulse
	type run struct{ slice, from, to int } // out[from:to] is one flush, sorted
	var runs []run
	cur := -1
	flush := func() {
		if len(list) == 0 {
			return
		}
		order = order[:0]
		for _, e := range list {
			order = append(order, e.conv)
		}
		slices.Sort(order)
		from := len(out)
		for _, conv := range order {
			e := &list[slot[conv]-1]
			for k := range e.n { // B to A before A to B, then by protocol
				if n := e.n[k^4]; n > 0 {
					out = append(out, Pulse{Slice: cur, Conv: e.conv, AtoB: k&4 == 0, Proto: Proto(k & 3), Packets: n})
				}
			}
		}
		for _, conv := range order {
			slot[conv] = 0
		}
		runs = append(runs, run{cur, from, len(out)})
		list = list[:0]
	}
	x.sampled(w, width, every, fs, func(r record, weight int64) {
		if s := int(floorDiv(r.off, width)); s != cur {
			flush()
			cur = s
		}
		fl := &x.flows[r.flow&flowMask]
		sender := fl.A
		if r.flow&fromB != 0 {
			sender = fl.B
		}
		k := uint32(fl.Proto)
		if sender == x.convs[fl.Conv].A {
			k |= 4
		}
		i := slot[fl.Conv]
		if i == 0 {
			list = append(list, seen{conv: fl.Conv})
			i = int32(len(list))
			slot[fl.Conv] = i
		}
		list[i-1].n[k] += weight
	})
	flush()
	pulseScratch.Put(&slot)
	// Runs come in slice order unless chunks overlap in time or the tail repeats a slice: then the
	// runs of one slice are put together, sorted and merged.
	ordered := true
	for i := 1; i < len(runs); i++ {
		ordered = ordered && runs[i].slice > runs[i-1].slice
	}
	if ordered {
		return PulseSlices{Pulses: out, Sample: int(every)}
	}
	slices.SortStableFunc(runs, func(a, b run) int { return cmp.Compare(a.slice, b.slice) })
	merged := make([]Pulse, 0, len(out))
	for i := 0; i < len(runs); {
		j := i + 1
		for j < len(runs) && runs[j].slice == runs[i].slice {
			j++
		}
		from := len(merged)
		for _, r := range runs[i:j] {
			merged = append(merged, out[r.from:r.to]...)
		}
		if j-i > 1 {
			group := merged[from:]
			slices.SortFunc(group, func(a, b Pulse) int {
				if c := cmp.Compare(a.Conv, b.Conv); c != 0 {
					return c
				}
				if a.AtoB != b.AtoB {
					if a.AtoB {
						return 1
					}
					return -1
				}
				return cmp.Compare(a.Proto, b.Proto)
			})
			k := from
			for _, p := range group {
				if k > from && merged[k-1].Conv == p.Conv && merged[k-1].AtoB == p.AtoB && merged[k-1].Proto == p.Proto {
					merged[k-1].Packets += p.Packets
					continue
				}
				merged[k] = p
				k++
			}
			merged = merged[:k]
		}
		i = j
	}
	return PulseSlices{Pulses: merged, Sample: int(every)}
}

// sampled calls fn for each record in w that fs matches, with the number of records it stands
// for. With every = 1 it reads every record at weight 1. Otherwise, chunk by chunk, of each run of
// blocks lying wholly in one grid slice it reads one block in every, weighted by the blocks it
// stands for; blocks crossing a slice's edge and the tail are read whole, so no slice with packets
// comes back empty. w's edges are on the grid. Under mu.
func (x *index) sampled(w Window, width, every int64, fs flowSet, fn func(r record, weight int64)) {
	read := func(recs []record, weight int64) {
		for _, r := range recs {
			if r.off >= int64(w.Start) && r.off < int64(w.End) && fs.has(r.flow) {
				fn(r, weight)
			}
		}
	}
	for ci := range x.chunks {
		c := &x.chunks[ci]
		lo, hi := c.overlap(w)
		for bi := lo; bi < hi; {
			s := floorDiv(c.blocks[bi].first, width)
			end := bi
			for end < hi && floorDiv(c.blocks[end].first, width) == s && floorDiv(c.blocks[end].last, width) == s {
				end++
			}
			if end == bi { // crosses a slice's edge
				read(x.readBlock(ci, bi), 1)
				bi++
				continue
			}
			for j := bi; j < end; j += int(every) {
				read(x.readBlock(ci, j), min(every, int64(end-j)))
			}
			bi = end
		}
	}
	read(x.tail, 1)
}

// Lane is one conversation's traffic in n equal buckets of a window, each way (P4).
type Lane struct {
	Conv         ConversationID
	FromA, FromB []Bucket // sent by the conversation's A (the lower endpoint ID), by its B
}

// lanes counts convs' packets and bytes that fs matches in n buckets of w, exact: every record
// in w is read, since block totals don't say which conversation a packet belongs to. Lanes come
// back in the order of convs; repeated or unknown conversations get empty lanes. It returns nil
// once ctx is done. It scans with scanChunks. Not under mu.
func (x *index) lanes(ctx context.Context, w Window, n int, convs []ConversationID, fs flowSet) []Lane {
	x.mu.RLock()
	out := make([]Lane, len(convs))
	slot := make([]int32, len(x.convs)) // lane + 1 per conversation; 0: not asked for
	asked := false
	for i, c := range convs {
		out[i] = Lane{Conv: c, FromA: make([]Bucket, n), FromB: make([]Bucket, n)}
		if int(c) < len(slot) && slot[c] == 0 {
			slot[c], asked = int32(i+1), true
		}
	}
	if n <= 0 || w.End <= w.Start || !asked {
		x.mu.RUnlock()
		return out
	}
	// Per flow, its lane + 1 shifted left once, the low bit set if the flow's A is its
	// conversation's A; 0: not asked for. A record then needs no look at the flow table, whose
	// random reads cost more than the scan itself (spike S22).
	lane := make([]int32, len(x.flows))
	for f, fl := range x.flows {
		if l := slot[fl.Conv]; l != 0 {
			lane[f] = l << 1
			if fl.A == x.convs[fl.Conv].A {
				lane[f] |= 1
			}
		}
	}
	x.mu.RUnlock()
	x.scanChunks(ctx, w, fs, len(lane), func(r record) bool {
		l := lane[r.flow&flowMask]
		if l == 0 {
			return true
		}
		bs := out[l>>1-1].FromB
		if (l&1 == 1) == (r.flow&fromB == 0) { // sent by the conversation's A
			bs = out[l>>1-1].FromA
		}
		b := &bs[slice(w, n, r.off)]
		b.Packets++
		b.Bytes += int64(r.size)
		return true
	})
	if ctx.Err() != nil {
		return nil
	}
	return out
}

// appendCapped appends add to s through growCapped.
func appendCapped[T any](s, add []T, limit int) []T {
	n := len(s) + len(add)
	s = growCapped(s, n, limit)
	copy(s[n-len(add):], add)
	return s
}

// growCapped extends s to n entries, zeroed, doubling its capacity but never past limit, the
// table's cap. append's own growth (about 1.25 times) copies more often, each copy garbage, and
// leaves slack at the cap; at the caps this takes about 117 MiB off indexing's peak and 36 MiB
// off what is kept (#47).
func growCapped[T any](s []T, n, limit int) []T {
	if n <= cap(s) {
		return s[:n]
	}
	c := max(n, min(max(2*cap(s), 256), limit))
	t := make([]T, n, c)
	copy(t, s)
	return t
}

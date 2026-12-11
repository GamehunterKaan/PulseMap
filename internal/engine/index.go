package engine

import (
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

	mu         sync.RWMutex
	start      time.Time
	span       Window
	stats      Stats
	recs       []record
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
		start              time.Time
		started, unordered bool
		last               time.Duration
		span               Window
		frameNo            uint64
		recs               []record
		newEps             []Endpoint
		newConvs           []Conversation
		newFlows           []Flow
		delta              = map[uint32]Bucket{} // this batch's traffic per flow and direction
		stats              Stats
	)
	publish := func(final bool, err error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.start, x.span, x.stats = start, span, stats
		x.recs = append(x.recs, recs...)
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
			if unordered {
				sort.SliceStable(x.recs, func(i, j int) bool { return x.recs[i].off < x.recs[j].off })
			}
			x.finished, x.err = true, err
		}
		x.changes.Add(1)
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
					publish(true, nil)
				case errors.Is(err, errDamaged): // keep what came before it (D25)
					stats.Damaged = true
					publish(true, nil)
				default: // the operating system's
					publish(true, err)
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
			if off < last {
				unordered = true
			}
			last = off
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
		if ctx.Err() != nil {
			publish(true, nil)
			return
		}
	}
}

// flowAt finds flow id among the published flows or the batch not yet published. Only the
// indexing goroutine calls it, and only it writes x.flows, so no lock is needed to read.
func (x *index) flowAt(id FlowID, batch []Flow) Flow {
	if int(id) < len(x.flows) {
		return x.flows[id]
	}
	return batch[int(id)-len(x.flows)]
}

// release drops the index; afterwards every query is empty.
func (x *index) release() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.recs, x.endpoints, x.convs, x.flows, x.flowTotals = nil, nil, nil, nil, nil
	x.changes.Add(1)
}

// whole reports whether w covers everything indexed, so totals answer for it. Under mu.
func (x *index) whole(w Window) bool {
	return w.Start <= x.span.Start && w.End >= x.span.End
}

// scan calls fn for each record in w that f matches, in time order. Under mu.
func (x *index) scan(w Window, f *Filter, fn func(record) bool) {
	i := sort.Search(len(x.recs), func(i int) bool { return x.recs[i].off >= int64(w.Start) })
	for _, r := range x.recs[i:] {
		if r.off >= int64(w.End) {
			return
		}
		if f.matches(x, r.flow) && !fn(r) {
			return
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

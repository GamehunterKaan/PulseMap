// Package engine reads captures, decodes packets, indexes them and answers the panes' queries.
// It is the engine side of the engine–UI contract (SPEC §2.1): the UI uses only the exported API
// in this file, filter.go and cache.go. Every method is safe to call from any goroutine while
// indexing runs; results cover the packets indexed so far (D24).
package engine

import (
	"container/heap"
	"context"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// EndpointID, ConversationID and FlowID are dense indexes into Endpoints(), Conversations() and
// Flows().
type (
	EndpointID     uint32
	ConversationID uint32
	FlowID         uint32
)

// Endpoint is one IP address (D12).
type Endpoint struct {
	ID   EndpointID
	Addr netip.Addr
}

// Conversation is all traffic between two endpoints; A has the lower ID.
type Conversation struct {
	ID   ConversationID
	A, B EndpointID
}

// Flow is one bidirectional transport 5-tuple for the whole capture (D31). A sent the flow's
// first packet seen; it may be its conversation's B.
type Flow struct {
	ID           FlowID
	Conv         ConversationID
	IPProto      uint8 // the IP protocol number
	Proto        Proto // derived from IPProto
	A, B         EndpointID
	APort, BPort uint16 // 0 where the protocol has none (ICMP, later fragments)
}

// Packet is the indexed record of one IP packet. It was sent by its flow's A iff
// AtoB == (flow.A == conversation.A).
type Packet struct {
	Offset time.Duration // since Start(); negative if the capture is out of order
	Frame  uint64        // 1-based count of packet records read, skipped damaged blocks not (D32)
	Size   uint32        // length on the wire
	Flow   FlowID
	Conv   ConversationID
	Proto  Proto
	AtoB   bool // direction: from Conversation.A to Conversation.B
	// The header byte (D196): TCPFlags (CWR…FIN as on the wire) for TCP, ICMPType for ICMP and
	// ICMPv6, the other 0. Header says it was read: false for a later fragment, an ICMP header cut
	// short and other protocols, so a 0 there is no NULL scan or echo reply.
	TCPFlags uint8
	ICMPType uint8
	Header   bool
}

// Window is a time range [Start, End) as offsets from Start().
type Window struct{ Start, End time.Duration }

// Bucket is the activity in one slice of a window.
type Bucket struct{ Packets, Bytes int64 }

// ConversationActivity is one conversation's traffic in a window.
type ConversationActivity struct {
	Conv           ConversationID
	Packets, Bytes int64  // both directions: FromA + FromB
	FromA, FromB   Bucket // sent by the conversation's A (the lower endpoint ID), by its B
}

// FlowActivity is one flow's traffic in a window.
type FlowActivity struct {
	Flow           FlowID
	Packets, Bytes int64  // both directions: FromA + FromB
	FromA, FromB   Bucket // sent by the flow's A (which sent its first packet), by its B
	// First and Last are the flow's first and last packet indexed so far, in the whole capture
	// and both directions: not limited by the window or the filter (D124).
	First, Last time.Duration
}

// Pulse counts the packets of one conversation, direction and protocol in one slice of a window.
type Pulse struct {
	Slice   int // index of the slice in the window
	Conv    ConversationID
	AtoB    bool
	Proto   Proto
	Packets int64
}

// Stats counts every frame read, including those not indexed. It is never filtered.
// Frames == IP + NonIP + Untracked + MalformedTotal().
type Stats struct {
	Frames    int64 // every frame read, skipped damaged blocks included
	IP        int64 // indexed packets
	NonIP     int64 // well-formed frames without IP (D12)
	Untracked int64 // IP packets past a table's cap: counted, not indexed (D34)
	Malformed [numMalformed]int64
	Damaged   bool // the file ended in a damaged record; everything before it is indexed

	// Outside the Frames sum (D196).
	Backwards int64         // indexed packets timestamped earlier than the previous indexed packet (file order)
	Repeats   int64         // TCP packets equal to their direction's previous packet within 10 ms
	CappedAt  time.Duration // the first untracked packet's offset; valid when Capped != 0
	Capped    uint8         // which tables were full then: CappedEndpoints, CappedConversations, CappedFlows
}

// Capped bits.
const (
	CappedEndpoints = 1 << iota
	CappedConversations
	CappedFlows
)

// MalformedTotal is the number of frames skipped as malformed.
func (s Stats) MalformedTotal() (n int64) {
	for _, v := range s.Malformed {
		n += v
	}
	return n
}

// Progress reports indexing. Err is set only for I/O failures, never for bad data (D25).
type Progress struct {
	BytesRead, TotalBytes int64
	Done                  bool
	Cancelled             bool // Done because Cancel was called
	NotKept               bool // the index is larger than the whole cache: deleted at Close (D66)
	Err                   error
}

// Capture is one opened capture and its index. It embeds its own, unfiltered View.
type Capture struct {
	*View
	cancel context.CancelFunc
	done   chan struct{}
	closer io.Closer
	entry  *entry // the cache entry being built, if any
	once   sync.Once
	path   string   // the capture file, for Export; "" if not opened from a file
	key    [32]byte // the file's D23 key when opened, to refuse exporting a changed file
	memErr error    // why an uncached Open keeps its index in memory, if it does
}

// IndexInMemory says why an uncached Open keeps the capture's index in memory, which costs about
// 24 bytes a packet: the temporary records file couldn't be created. Nil when the index is on
// disk, as it is through the cache or in a temporary file.
func (c *Capture) IndexInMemory() error { return c.memErr }

// View is a capture's queries: the capture's own, a filtered one from Capture.Filter, or a
// selection view from View.Select. Queries never return errors: a failed read sets
// Progress().Err and the query returns what it could read.
type View struct {
	x      *index
	pass   *filterPass // nil: unfiltered
	sel    *selection  // nil: no selection
	parent *View       // the view Select was called on
	dead   atomic.Bool // released
	marks  markCache   // its findings marks (Findings)
}

// Release stops a filtered or selection view's background work; its window queries then answer
// empty. Releasing a filtered view releases the selection views made from it too. Release on
// the capture's own view does nothing: Capture.Close releases it.
func (v *View) Release() {
	if v.pass == nil && v.sel == nil {
		return
	}
	v.dead.Store(true)
	if v.sel == nil {
		v.pass.stopped.Store(true)
	}
	v.x.changes.Add(1)
}

func (v *View) released() bool {
	return v.dead.Load() || (v.parent != nil && v.parent.dead.Load())
}

// noTotals is the block totals of a view that has none: every block is scanned.
func noTotals(int) []protoTotals { return nil }

// mask is the flow set the view's queries mask by and the per-block totals they may use. Under
// x.mu (read).
func (v *View) mask() (flowSet, func(ci int) []protoTotals) {
	switch {
	case v.released():
		return flowSet{}, noTotals
	case v.sel != nil:
		return v.sel.mask(v.x, v.pass.flows()), noTotals
	}
	return v.pass.flows(), v.pass.filtered
}

// Open checks that path is a pcap or pcapng file and starts indexing it in the background. Before
// returning it reads only the file's first 64 KiB, for its key (D23, D122(3)), and the magic and
// fixed header (D62); anything wrong later in the file ends as Stats().Damaged, an I/O failure as
// Progress().Err. The index's records go to a temporary file deleted when the capture closes (or
// the process ends), so memory stays bounded (D15, D201); if that file can't be created they stay
// in memory and IndexInMemory says why. A full disk then stops indexing, as through the cache.
func Open(path string) (*Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	key, err := captureKey(f, path, info)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	var records backing
	rf, memErr := tempRecords()
	if memErr == nil {
		records = rf
	} else {
		records = &memBacking{}
	}
	c, err := start(f, f, info.Size(), records, nil)
	if err != nil {
		records.Close()
		f.Close()
		return nil, err
	}
	c.path, c.key, c.memErr = path, key, memErr
	return c, nil
}

// open indexes r into memory: no file is written.
func open(r io.Reader, closer io.Closer, size int64) (*Capture, error) {
	return start(r, closer, size, &memBacking{}, nil)
}

// start indexes r into file in the background; if indexing ends without cancel or error,
// commit runs on the indexing goroutine.
func start(r io.Reader, closer io.Closer, size int64, file backing, commit func(*index)) (*Capture, error) {
	x := &index{total: size, file: file}
	ctx, cancel := context.WithCancel(context.Background())
	fr, err := newFrameReader(countingReader{ctxReader{ctx, r}, &x.read})
	if err != nil {
		cancel()
		return nil, err
	}
	c := &Capture{View: &View{x: x}, cancel: cancel, done: make(chan struct{}), closer: closer}
	hold, stall := indexHold.Load(), indexStall.Load() // set by tests only (testhook.go)
	go func() {
		defer close(c.done)
		if stall != nil {
			<-*stall
		}
		if hold != nil {
			select {
			case <-*hold:
			case <-ctx.Done():
			}
		}
		x.run(ctx, fr)
		if commit != nil && ctx.Err() == nil && x.Progress().Err == nil {
			commit(x)
		}
	}()
	return c, nil
}

// Cancel stops indexing and waits for it to stop. What is indexed stays queryable; Progress
// reports Done and Cancelled.
func (c *Capture) Cancel() {
	c.x.cancelled.Store(true)
	c.cancel()
	<-c.done
}

// Close stops indexing and releases the capture file and the index. Afterwards every query
// returns an empty result.
func (c *Capture) Close() error {
	c.cancel()
	<-c.done
	var err error
	c.once.Do(func() {
		err = c.x.release()
		if c.closer != nil {
			if e := c.closer.Close(); err == nil {
				err = e
			}
		}
		if c.entry != nil {
			c.entry.discard() // cancelled, closed early or too large: not kept (D66)
			// A findings write under way finishes before Close returns, and none starts after:
			// saveFindings checks closed under this lock (#38).
			c.entry.saving.Lock()
			c.entry.saving.Unlock()
		}
	})
	return err
}

// Wait blocks until indexing has finished, been cancelled or the capture is closed.
func (c *Capture) Wait() { <-c.done }

// Stats counts every frame read; it is never filtered.
func (c *Capture) Stats() Stats {
	c.x.mu.RLock()
	defer c.x.mu.RUnlock()
	return c.x.stats
}

// Start is the timestamp of the first packet read; zero before any.
func (c *Capture) Start() time.Time {
	c.x.mu.RLock()
	defer c.x.mu.RUnlock()
	return c.x.start
}

// Filter returns a view whose queries count only the packets f matches. A nil f gives the
// capture's own view. Each call starts the view's background pass (D67), which runs until it
// has caught up with a finished index or the capture closes: call it once per filter, not per
// frame. Filter and the view's queries never wait for the pass (#10): until the view's
// Progress is Done they may undercount, never overcount.
func (c *Capture) Filter(f *Filter) *View {
	if f == nil {
		return c.View
	}
	s := newFilterPass(f)
	go s.run(c.x)
	return &View{x: c.x, pass: s}
}

// Progress reports indexing; for a filtered view, its pass: BytesRead and TotalBytes are then
// index bytes passed of index bytes so far, and Done means the pass has caught up with a
// finished index.
func (v *View) Progress() Progress {
	p := v.x.Progress()
	if s := v.pass; s != nil {
		v.x.mu.RLock()
		p.TotalBytes = v.x.fileEnd + int64(len(v.x.tail))*recordSize
		v.x.mu.RUnlock()
		p.BytesRead, p.Done = s.passed.Load()*recordSize, s.done(v.x)
	}
	return p
}

func (x *index) Progress() Progress {
	x.mu.RLock()
	defer x.mu.RUnlock()
	p := Progress{BytesRead: x.read.Load(), TotalBytes: x.total, Done: x.finished,
		Cancelled: x.finished && x.cancelled.Load(), NotKept: x.notKept.Load(), Err: x.err}
	if e := x.readErr.Load(); p.Err == nil && e != nil {
		p.Err = *e
	}
	return p
}

// Changes moves whenever any query's answer may have changed: panes ask again only then.
func (v *View) Changes() uint64 { return v.x.changes.Load() }

// Span is the window from the earliest to just past the latest packet indexed so far; a filtered
// view has its capture's span.
func (v *View) Span() Window {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	return v.x.span
}

// Endpoints returns the endpoints seen so far, indexed by ID. The slice is shared: callers must
// not modify it. Entries never change; later calls may return a longer slice.
func (v *View) Endpoints() []Endpoint {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	return v.x.endpoints[:len(v.x.endpoints):len(v.x.endpoints)]
}

// ErrIndexing is ScanPackets' answer before indexing has ended.
var ErrIndexing = errors.New("engine: the capture is still being indexed")

// scanBatch is the most packets ScanPackets passes at once.
const scanBatch = 4096

// ScanPackets passes every packet of the capture in w to fn, unfiltered, in time order (equal
// times in frame order), in batches of at most 4,096, until fn returns false (D196). The index's
// lock is taken per batch, never across fn, and the scan reads around the block cache. The batch
// is reused: fn copies what it keeps. Returns ErrIndexing before indexing has ended, ErrClosed
// once the capture is closed, ctx's error once it is done, and an error for a block of the index
// that can't be read or is damaged; nil when fn stopped or the window ended.
func (c *Capture) ScanPackets(ctx context.Context, w Window, fn func([]Packet) bool) error {
	x := c.x
	var h cursors
	batch := make([]Packet, 0, scanBatch)
	for started := false; ; started = true {
		if err := ctx.Err(); err != nil {
			return err
		}
		x.mu.RLock()
		if x.closed.Load() {
			x.mu.RUnlock()
			return ErrClosed
		}
		var err error
		if !started {
			if !x.finished {
				x.mu.RUnlock()
				return ErrIndexing
			}
			h, err = x.merge(w, nil, true)
		}
		batch = batch[:0]
		for err == nil && len(h) > 0 && len(batch) < scanBatch {
			cu := h[0]
			batch = append(batch, x.packet(cu.cur))
			switch {
			case cu.next():
				heap.Fix(&h, 0)
			case cu.err != nil:
				err = cu.err
			default:
				heap.Pop(&h)
			}
		}
		x.mu.RUnlock()
		if err != nil {
			return err
		}
		if len(batch) > 0 && !fn(batch) || len(h) == 0 {
			return nil
		}
	}
}

// FlowFacts returns each flow's facts, indexed by flow ID, once indexing has ended (after a
// cancel, of what was indexed); nil before. Shared and read-only, never filtered, counted in file
// order (D196).
func (v *View) FlowFacts() []FlowFacts {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	if !v.x.finished {
		return nil
	}
	return v.x.facts[:len(v.x.facts):len(v.x.facts)]
}

// FlowTotals returns each flow's packets and bytes per direction (0: sent by the flow's A) and
// its first and last packet, indexed by flow ID, for the whole capture, once indexing has ended;
// nil before. Shared and read-only, never filtered (D196).
func (v *View) FlowTotals() ([][2]Bucket, []FlowTime) {
	x := v.x
	x.mu.RLock()
	defer x.mu.RUnlock()
	if !x.finished {
		return nil, nil
	}
	return x.flowTotals[:len(x.flowTotals):len(x.flowTotals)], x.flowTimes[:len(x.flowTimes):len(x.flowTimes)]
}

// Conversations returns the conversations seen so far, indexed by ID; shared, as Endpoints.
func (v *View) Conversations() []Conversation {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	return v.x.convs[:len(v.x.convs):len(v.x.convs)]
}

// Flows returns the flows seen so far, indexed by ID; shared, as Endpoints.
func (v *View) Flows() []Flow {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	return v.x.flows[:len(v.x.flows):len(v.x.flows)]
}

// Packets calls fn for each packet in w, in time order, until fn returns false.
// fn runs under the capture's read lock: it must be quick and must not call the Capture.
func (v *View) Packets(w Window, fn func(Packet) bool) {
	x := v.x
	x.mu.RLock()
	defer x.mu.RUnlock()
	fs, _ := v.mask()
	x.ordered(w, fs, func(r record) bool { return fn(x.packet(r)) })
}

// Activity splits w into n equal buckets and counts the packets and bytes in each.
func (v *View) Activity(w Window, n int) []Bucket {
	out := make([]Bucket, max(n, 0))
	if n <= 0 || w.End <= w.Start {
		return out
	}
	x := v.x
	x.mu.RLock()
	defer x.mu.RUnlock()
	fs, ft := v.mask()
	x.activity(w, fs, ft, out)
	return out
}

// ProtocolActivity counts the packets and bytes of each protocol in w, indexed by Proto (D72's
// legend). Exact, and cheap at any window size (D35).
func (v *View) ProtocolActivity(w Window) (out [ProtoICMP + 1]Bucket) {
	if w.End <= w.Start {
		return out
	}
	x := v.x
	x.mu.RLock()
	defer x.mu.RUnlock()
	fs, ft := v.mask()
	x.protocols(w, fs, ft, &out)
	return out
}

// ConversationActivity counts each conversation's traffic in w, in ID order; conversations
// without any are left out. Over the whole span it is answered from precomputed totals; a
// smaller window is scanned, taking the index's lock one sealed chunk at a time, so indexing and
// other queries go on meanwhile. Flows that appear during the scan are left out.
func (v *View) ConversationActivity(w Window) []ConversationActivity {
	return v.ConversationActivityCtx(context.Background(), w)
}

// ConversationActivityCtx is ConversationActivity that can be abandoned: once ctx is done a
// windowed scan stops within a block and it returns nil. Over the whole span it ignores ctx.
func (v *View) ConversationActivityCtx(ctx context.Context, w Window) []ConversationActivity {
	x := v.x
	x.mu.RLock()
	fs, _ := v.mask()
	nf, acc := len(x.flows), make([][2]Bucket, len(x.convs)) // 0: sent by the conversation's A
	x.mu.RUnlock()
	if !x.perFlow(ctx, w, fs, nf, func(fd uint32, b Bucket) { // under x.mu: the flows existed at the start
		fl := x.flows[fd&flowMask]
		side := fd >> 31 // 0: sent by the flow's A
		if fl.A != x.convs[fl.Conv].A {
			side ^= 1
		}
		a := &acc[fl.Conv][side]
		a.Packets += b.Packets
		a.Bytes += b.Bytes
	}) {
		return nil
	}
	var out []ConversationActivity
	for id, a := range acc {
		if n := a[0].Packets + a[1].Packets; n > 0 {
			out = append(out, ConversationActivity{Conv: ConversationID(id), Packets: n, Bytes: a[0].Bytes + a[1].Bytes, FromA: a[0], FromB: a[1]})
		}
	}
	return out
}

// FlowActivity counts each flow's traffic in w, in ID order; flows without any are left out. Over
// the whole span it is answered from precomputed totals; a smaller window is scanned as
// ConversationActivity's is.
func (v *View) FlowActivity(w Window) []FlowActivity {
	return v.FlowActivityCtx(context.Background(), w)
}

// FlowActivityCtx is FlowActivity that can be abandoned, as ConversationActivityCtx.
func (v *View) FlowActivityCtx(ctx context.Context, w Window) []FlowActivity {
	x := v.x
	x.mu.RLock()
	fs, _ := v.mask()
	acc := make([][2]Bucket, len(x.flows)) // 0: sent by the flow's A
	x.mu.RUnlock()
	if !x.perFlow(ctx, w, fs, len(acc), func(fd uint32, b Bucket) {
		a := &acc[fd&flowMask][fd>>31]
		a.Packets += b.Packets
		a.Bytes += b.Bytes
	}) {
		return nil
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	var out []FlowActivity
	for id, a := range acc {
		if n := a[0].Packets + a[1].Packets; n > 0 {
			var ft FlowTime
			if id < len(x.flowTimes) { // not released meanwhile
				ft = x.flowTimes[id]
			}
			out = append(out, FlowActivity{Flow: FlowID(id), Packets: n, Bytes: a[0].Bytes + a[1].Bytes, FromA: a[0], FromB: a[1],
				First: ft.First, Last: ft.Last})
		}
	}
	return out
}

// Lanes counts convs' packets and bytes in n equal buckets of w, each way, exact (P4). It scans
// w (spike S22: a whole 100M-packet index in about 2 s, 1 % of it in milliseconds); when ctx is
// done it returns nil. Lanes come back in the order of convs; a conversation without packets in
// w, repeated or unknown has all-zero buckets.
func (v *View) Lanes(ctx context.Context, w Window, n int, convs []ConversationID) []Lane {
	v.x.mu.RLock()
	fs, _ := v.mask()
	v.x.mu.RUnlock()
	return v.x.lanes(ctx, w, max(n, 0), convs, fs)
}

// PulseSlices is what Pulses returns.
type PulseSlices struct {
	Pulses []Pulse
	// Sample is 1 when the counts are exact. When the slices asked for hold more records than
	// one call reads, it is k: about one block in k was read and the counts are scaled up (D35).
	Sample int
}

// Pulses counts the packets of each conversation, direction and protocol in slices first to
// first+n-1 of a fixed grid: slice k is [k×width, (k+1)×width) from Start (Pulse.Slice is k), so
// a slice that has ended never changes and a caller keeps the slices it has (D35). A packet at
// offset o is in slice floor(o / width), rounded down, not toward zero: an out-of-order capture
// has packets before Start (Span().Start < 0), so first and Pulse.Slice may be negative. Zeros
// are left out; sorted by slice, then conversation, direction (B to A first) and protocol. Counts
// may be sampled: numbers shown to the user come from the other queries.
func (v *View) Pulses(width time.Duration, first, n int) PulseSlices {
	none := PulseSlices{Sample: 1}
	if width <= 0 || n <= 0 {
		return none
	}
	x := v.x
	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.span.End <= x.span.Start {
		return none
	}
	wd := int64(width)
	lo := max(int64(first), floorDiv(int64(x.span.Start), wd))
	hi := floorDiv(int64(x.span.End)-1, wd) + 1
	if int64(first) <= math.MaxInt64-int64(n) {
		hi = min(hi, int64(first)+int64(n))
	}
	if lo >= hi {
		return none
	}
	fs, _ := v.mask()
	return x.pulses(Window{time.Duration(satMul(lo, wd)), time.Duration(satMul(hi, wd))}, wd, fs)
}

// floorDiv is a/b rounded down, for b > 0: offsets before Start are negative.
func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}

// satMul is a×b for b > 0, held at the int64 limits instead of overflowing.
func satMul(a, b int64) int64 {
	switch {
	case a > math.MaxInt64/b:
		return math.MaxInt64
	case a < math.MinInt64/b:
		return math.MinInt64
	}
	return a * b
}

// slice is the index of the slice of w, split into n, that holds off. In float64: off×n
// overflows int64 once the span passes 2^63/n ns (267 days for 400 buckets). Clamped, because
// packets indexed out of order may lie outside w mid-indexing.
func slice(w Window, n int, off int64) int {
	return min(max(int(float64(time.Duration(off)-w.Start)/float64(w.End-w.Start)*float64(n)), 0), n-1)
}

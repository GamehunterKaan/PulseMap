// Package engine reads captures, decodes packets, indexes them and answers the panes' queries.
// It is the engine side of the engine–UI contract (SPEC §2): the UI uses only the exported API
// in this file. Every method is safe to call from any goroutine while indexing runs; results
// cover the packets indexed so far (D24).
package engine

import (
	"context"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// EndpointID and ConversationID are dense indexes into Endpoints() and Conversations().
type (
	EndpointID     uint32
	ConversationID uint32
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

// Packet is the indexed record of one IP packet.
type Packet struct {
	Offset time.Duration // since Start(); negative if the capture is out of order
	Size   uint32        // length on the wire
	Conv   ConversationID
	Proto  Proto
	AtoB   bool // direction: from Conversation.A to Conversation.B
}

// Window is a time range [Start, End) as offsets from Start().
type Window struct{ Start, End time.Duration }

// Bucket is the activity in one slice of a window.
type Bucket struct{ Packets, Bytes int64 }

// ConversationActivity is one conversation's traffic in a window.
type ConversationActivity struct {
	Conv           ConversationID
	Packets, Bytes int64
}

// Stats counts every frame read, including those not indexed.
type Stats struct {
	Frames    int64 // every frame read
	IP        int64 // indexed packets
	NonIP     int64 // well-formed frames without IP (D12)
	Malformed [numMalformed]int64
	Damaged   bool // the file ended in a damaged record; everything before it is indexed
}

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
	Err                   error
}

// Capture is one opened capture and its index.
type Capture struct {
	total  int64
	read   atomic.Int64
	cancel context.CancelFunc
	done   chan struct{}
	closer io.Closer

	mu        sync.RWMutex
	start     time.Time
	span      Window
	packets   []Packet
	endpoints []Endpoint
	convs     []Conversation
	stats     Stats
	finished  bool
	err       error
}

// Open checks that path is a pcap or pcapng file and starts indexing it in the background.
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
	c, err := open(f, f, info.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	return c, nil
}

func open(r io.Reader, closer io.Closer, size int64) (*Capture, error) {
	c := &Capture{total: size, done: make(chan struct{}), closer: closer}
	fr, err := newFrameReader(countingReader{r, &c.read})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.index(ctx, fr)
	return c, nil
}

// Close stops indexing and releases the file. The data indexed so far stays queryable.
func (c *Capture) Close() error {
	c.cancel()
	<-c.done
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}

// Wait blocks until indexing has finished or the capture is closed.
func (c *Capture) Wait() { <-c.done }

func (c *Capture) Progress() Progress {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Progress{BytesRead: c.read.Load(), TotalBytes: c.total, Done: c.finished, Err: c.err}
}

func (c *Capture) Stats() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stats
}

// Start is the timestamp of the first packet read; zero before any.
func (c *Capture) Start() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.start
}

// Span is the window from the earliest to just past the latest packet indexed so far.
func (c *Capture) Span() Window {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.span
}

// Endpoints returns a copy of the endpoints seen so far, indexed by ID.
func (c *Capture) Endpoints() []Endpoint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]Endpoint(nil), c.endpoints...)
}

// Conversations returns a copy of the conversations seen so far, indexed by ID.
func (c *Capture) Conversations() []Conversation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]Conversation(nil), c.convs...)
}

// Packets calls fn for each packet in w, in time order, until fn returns false.
// fn runs under the capture's read lock: it must be quick and must not call the Capture.
func (c *Capture) Packets(w Window, fn func(Packet) bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, p := range c.packets[c.searchLocked(w.Start):] {
		if p.Offset >= w.End || !fn(p) {
			return
		}
	}
}

// Activity splits w into n equal buckets and counts the packets and bytes in each.
func (c *Capture) Activity(w Window, n int) []Bucket {
	out := make([]Bucket, max(n, 0))
	width := w.End - w.Start
	if n <= 0 || width <= 0 {
		return out
	}
	c.Packets(w, func(p Packet) bool {
		// In float64: Offset×n overflows int64 once the span passes 2^63/n ns (267 days for 400
		// buckets). Clamped, because packets indexed out of order may lie outside w mid-indexing.
		i := min(max(int(float64(p.Offset-w.Start)/float64(width)*float64(n)), 0), n-1)
		out[i].Packets++
		out[i].Bytes += int64(p.Size)
		return true
	})
	return out
}

// ConversationActivity counts each conversation's traffic in w; conversations without any are left out.
func (c *Capture) ConversationActivity(w Window) []ConversationActivity {
	byConv := map[ConversationID]*ConversationActivity{}
	c.Packets(w, func(p Packet) bool {
		a := byConv[p.Conv]
		if a == nil {
			a = &ConversationActivity{Conv: p.Conv}
			byConv[p.Conv] = a
		}
		a.Packets++
		a.Bytes += int64(p.Size)
		return true
	})
	out := make([]ConversationActivity, 0, len(byConv))
	for _, a := range byConv {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Conv < out[j].Conv })
	return out
}

func (c *Capture) searchLocked(t time.Duration) int {
	return sort.Search(len(c.packets), func(i int) bool { return c.packets[i].Offset >= t })
}

// batchSize is how many frames the indexer handles between publishing to readers.
const batchSize = 4096

// index reads every frame. Only this goroutine touches the interning maps; readers see
// new data when a batch is published under the write lock.
func (c *Capture) index(ctx context.Context, fr frameReader) {
	defer close(c.done)
	epIDs := map[netip.Addr]EndpointID{}
	convIDs := map[[2]EndpointID]ConversationID{}
	var (
		start              time.Time
		started, unordered bool
		last               time.Duration
		span               Window
		pkts               []Packet
		newEps             []Endpoint
		newConvs           []Conversation
		stats              Stats
		nEps               EndpointID
		nConvs             ConversationID
	)
	publish := func(final bool, err error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.start, c.span, c.stats = start, span, stats
		c.packets = append(c.packets, pkts...)
		c.endpoints = append(c.endpoints, newEps...)
		c.convs = append(c.convs, newConvs...)
		pkts, newEps, newConvs = pkts[:0], newEps[:0], newConvs[:0]
		if final {
			if unordered {
				sort.SliceStable(c.packets, func(i, j int) bool { return c.packets[i].Offset < c.packets[j].Offset })
			}
			c.finished, c.err = true, err
		}
	}
	intern := func(a netip.Addr) EndpointID {
		id, ok := epIDs[a]
		if !ok {
			id = nEps
			nEps++
			epIDs[a] = id
			newEps = append(newEps, Endpoint{ID: id, Addr: a})
		}
		return id
	}
	for {
		for i := 0; i < batchSize; i++ {
			data, ci, link, err := fr.next()
			if errors.Is(err, errSkippedBlock) {
				stats.Frames++
				stats.Malformed[MalformedBlock]++
				continue
			}
			if err != nil {
				switch {
				case errors.Is(err, io.EOF):
					publish(true, nil)
				case isIOError(err):
					publish(true, err)
				default: // the file itself is damaged: keep what came before it (D25)
					stats.Damaged = true
					publish(true, nil)
				}
				return
			}
			stats.Frames++
			d := decode(link, data)
			switch {
			case d.bad != MalformedNone:
				stats.Malformed[d.bad]++
				continue
			case d.nonIP:
				stats.NonIP++
				continue
			}
			if ci.Timestamp.Before(minTime) || ci.Timestamp.After(maxTime) {
				stats.Malformed[MalformedTimestamp]++
				continue
			}
			stats.IP++
			if !started {
				start, started = ci.Timestamp, true
			}
			off := ci.Timestamp.Sub(start)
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
			key := [2]EndpointID{min(src, dst), max(src, dst)}
			conv, ok := convIDs[key]
			if !ok {
				conv = nConvs
				nConvs++
				convIDs[key] = conv
				newConvs = append(newConvs, Conversation{ID: conv, A: key[0], B: key[1]})
			}
			pkts = append(pkts, Packet{Offset: off, Size: uint32(ci.Length), Conv: conv, Proto: d.proto, AtoB: src == key[0]})
		}
		publish(false, nil)
		if ctx.Err() != nil {
			publish(true, nil)
			return
		}
	}
}

// isIOError tells an operating-system read failure from a malformed file.
// Timestamps outside [minTime, maxTime] are malformed: offsets between any two inside it fit a
// time.Duration, so spans and their arithmetic can't saturate or wrap.
var minTime, maxTime = time.Unix(0, 0), time.Unix(0, math.MaxInt64)

func isIOError(err error) bool {
	var pe *os.PathError
	return errors.As(err, &pe)
}

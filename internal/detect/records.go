package detect

import (
	"net/netip"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// maxBuckets bounds the time buckets of the record scan: past it a bucket is wider than 1 s.
const maxBuckets = 1 << 20

// perID keeps, for each endpoint or conversation, its packets in the bucket it was last seen in,
// its busiest bucket and how many buckets it was seen in: arrays over the dense IDs, never a map
// keyed by what the capture chooses (D25).
type perID struct {
	cur, cnt, peak, peakAt, active []int32
	total                          []int64
}

func newPerID(n int) *perID {
	p := &perID{cur: make([]int32, n), cnt: make([]int32, n), peak: make([]int32, n), peakAt: make([]int32, n),
		active: make([]int32, n), total: make([]int64, n)}
	for i := range p.cur {
		p.cur[i] = -1
	}
	return p
}

func (p *perID) add(id int, b int32) {
	if p.cur[id] != b {
		p.close(id)
		p.cur[id], p.cnt[id] = b, 0
	}
	p.cnt[id]++
	p.total[id]++
}

func (p *perID) close(id int) {
	if p.cur[id] < 0 {
		return
	}
	p.active[id]++
	if p.cnt[id] > p.peak[id] {
		p.peak[id], p.peakAt[id] = p.cnt[id], p.cur[id]
	}
}

func (p *perID) closeAll() {
	for i := range p.cur {
		p.close(i)
		p.cur[i] = -1
	}
}

// typical is an ID's usual bucket besides its busiest, in thousandths of a packet.
func (p *perID) typical(id int) int64 {
	if p.active[id] < 2 {
		return 0
	}
	return (p.total[id] - int64(p.peak[id])) * 1000 / int64(p.active[id]-1)
}

// records reads every packet once, in time order (D148(3)'s shared scan), and finds rate spikes
// for the whole capture, per protocol, per endpoint, per conversation and to broadcast or
// multicast addresses, and gaps in time.
func (r *run) records() {
	in := r.in
	if in.scan == nil || in.span.End <= in.span.Start {
		return
	}
	width := max(time.Second, (in.span.End-in.span.Start+maxBuckets-1)/maxBuckets)
	n := int((in.span.End-in.span.Start)/width) + 1
	total := make([]int64, n)
	var proto [engine.ProtoICMP + 1][]int64
	for i := range proto {
		proto[i] = make([]int64, n)
	}
	eps, convs, dsts := newPerID(len(in.endpoints)), newPerID(len(in.convs)), newPerID(len(in.endpoints))
	group := make([]bool, len(in.endpoints)) // broadcast or multicast
	for i, e := range in.endpoints {
		group[i] = isGroup(e.Addr)
	}
	gapNeed := secs(r.s.get("context.gap", "seconds"))
	var gaps []engine.Window
	var longest time.Duration
	last, seen, count := time.Duration(0), false, 0
	in.scan(func(p engine.Packet) bool {
		if count++; count&0xffff == 0 && r.ctx.Err() != nil {
			return false
		}
		if int(p.Conv) >= len(in.convs) {
			return true
		}
		if seen && p.Offset-last >= gapNeed {
			gaps = append(gaps, engine.Window{Start: last, End: p.Offset})
			longest = max(longest, p.Offset-last)
		}
		last, seen = max(last, p.Offset), true
		b := int32(min(max((p.Offset-in.span.Start)/width, 0), time.Duration(n-1)))
		total[b]++
		if int(p.Proto) < len(proto) {
			proto[p.Proto][b]++
		}
		cv := in.convs[p.Conv]
		src, dst := cv.A, cv.B
		if !p.AtoB {
			src, dst = dst, src
		}
		eps.add(int(src), b)
		eps.add(int(dst), b)
		convs.add(int(p.Conv), b)
		if group[dst] {
			dsts.add(int(dst), b)
		}
		return true
	})
	if r.ctx.Err() != nil {
		return
	}
	eps.closeAll()
	convs.closeAll()
	dsts.closeAll()

	bucket := func(b int32) engine.Window {
		start := in.span.Start + time.Duration(b)*width
		return engine.Window{Start: start, End: start + width}
	}
	r.spikes("spike.capture", total, engine.ProtoOther, width, bucket)
	for pr := engine.ProtoTCP; pr <= engine.ProtoICMP; pr++ {
		r.spikes("spike.protocol", proto[pr], pr, width, bucket)
	}
	var peaks []finding
	epAt, convAt := make([]int32, len(in.endpoints)), make([]int32, len(in.convs)) // the peak finding per ID, or -1
	for e := range in.endpoints {
		epAt[e] = -1
		kind, p := "spike.endpoint", eps
		if group[e] {
			kind, p = "spike.broadcast", dsts
		}
		if f, ok := r.peakOf(kind, p, e, engine.Selection{Endpoints: []engine.EndpointID{engine.EndpointID(e)}}, width, bucket); ok {
			epAt[e] = int32(len(peaks))
			peaks = append(peaks, f)
		}
	}
	for c := range in.convs {
		convAt[c] = -1
		if f, ok := r.peakOf("spike.conversation", convs, c, engine.Selection{Conversations: []engine.ConversationID{engine.ConversationID(c)}}, width, bucket); ok {
			convAt[c] = int32(len(peaks))
			peaks = append(peaks, f)
		}
	}
	// One pass over the flows gives each peak the flows active in its bucket.
	join := func(at int32, i int) {
		if at < 0 {
			return
		}
		w := peaks[at].spans[0]
		if in.times[i].first < w.End && in.times[i].last >= w.Start {
			peaks[at].members = append(peaks[at].members, engine.FlowID(i))
		}
	}
	for i := range in.flows {
		fl := &in.flows[i]
		join(epAt[fl.A], i)
		if fl.B != fl.A {
			join(epAt[fl.B], i)
		}
		join(convAt[fl.Conv], i)
	}
	for _, f := range peaks {
		r.add(f)
	}
	if len(gaps) > 0 {
		r.add(finding{kind: "context.gap", grade: low, spans: gaps, weight: int64(longest),
			nums: []num{{nDuration, int64(longest)}, {nCount, int64(len(gaps))}}})
	}
}

func isGroup(a netip.Addr) bool {
	return a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// spikes finds buckets far above the median of the non-empty ones (spike.capture, and
// spike.protocol for one protocol): one finding with a span per run of such buckets.
func (r *run) spikes(kind string, counts []int64, proto engine.Proto, width time.Duration, bucket func(int32) engine.Window) {
	var nonzero []int64
	for _, c := range counts {
		if c > 0 {
			nonzero = append(nonzero, c)
		}
	}
	if len(nonzero) < 60 {
		return // no baseline in a capture this short (T2)
	}
	med := median(slices.Clone(nonzero))
	need := max(r.s.get(kind, "factor")*float64(med), r.s.get(kind, "packets"))
	var spans []engine.Window
	var peak int64
	for b, c := range counts {
		if float64(c) >= need {
			spans = append(spans, bucket(int32(b)))
			peak = max(peak, c)
		}
	}
	if len(spans) == 0 {
		return
	}
	ratio := peak * 1000 / max(med, 1)
	r.add(finding{kind: kind, grade: gradeBy(float64(peak), need), proto: proto, spans: spans, weight: peak,
		nums: []num{{nPeak, peak}, {nMedian, med}, {nRatio, ratio}, {nBucket, int64(width)}}})
}

// peakOf finds an endpoint's, a conversation's or a group address's busiest bucket far above
// its usual one. With fewer than minSample buckets seen there is no usual one, and the bucket
// must then reach factor × the packet floor (T2). The caller adds the flows.
func (r *run) peakOf(kind string, p *perID, id int, subject engine.Selection, width time.Duration, bucket func(int32) engine.Window) (finding, bool) {
	peak := int64(p.peak[id])
	floor := r.s.get(kind, "packets")
	if float64(peak) < floor {
		return finding{}, false
	}
	fac := r.s.get(kind, "factor")
	typ, fallback := p.typical(id), int64(0)
	need := max(floor, fac*float64(typ)/1000)
	if p.active[id] < minSample {
		need, fallback = fac*floor, 1
	}
	if float64(peak) < need {
		return finding{}, false
	}
	return finding{kind: kind, grade: gradeBy(float64(peak), need), subject: subject, spans: []engine.Window{bucket(p.peakAt[id])}, weight: peak,
		nums: []num{{nPeak, peak}, {nTypical, typ}, {nBucket, int64(width)}, {nFallback, fallback}}}, true
}

package engine

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// shuffledCapture writes n packets of all four protocols over a few hosts, its timestamps locally shuffled so
// chunks overlap in time (D33). It returns the capture and every packet's offset from the
// earliest, in file order.
func shuffledCapture(t testing.TB, n int, jitter time.Duration) ([]byte, []time.Duration, []int) {
	r := rand.New(rand.NewPCG(1, 2))
	var buf bytes.Buffer
	w := pcapgo.NewWriterNanos(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	offs := make([]time.Duration, n)
	sizes := make([]int, n)
	for i := range offs {
		offs[i] = jitter + time.Duration(i)*time.Microsecond + time.Duration(r.Int64N(int64(2*jitter+1))) - jitter
		l4 := []struct {
			proto byte
			n     int
		}{{17, 8}, {6, 20}, {1, 8}, {47, 4}}[r.IntN(4)]
		f := v4(byte(1+r.IntN(5)), byte(6+r.IntN(5)), l4.proto, ports(uint16(1000+r.IntN(3)), 53, l4.n))
		sizes[i] = len(f) + r.IntN(100)
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(offs[i]), CaptureLength: len(f), Length: sizes[i]}
		if err := w.WritePacket(ci, f); err != nil {
			t.Fatal(err)
		}
	}
	first := offs[0]
	for i := range offs {
		offs[i] -= first // offsets are from the first packet read
	}
	return buf.Bytes(), offs, sizes
}

// Several chunks overlapping in time: Packets merges them in time order, Activity's block totals
// and edge scans agree with a count of every packet, and so do the keyed queries (D33, D65).
func TestChunksOverlapAndQueriesAreExact(t *testing.T) {
	const n = 3*chunkLen + 5000
	b, offs, sizes := shuffledCapture(t, n, 40*time.Millisecond)
	c := openBytes(t, b)
	if got := len(c.x.chunks); got < 3 {
		t.Fatalf("%d chunks, want at least 3", got)
	}
	sorted := append([]time.Duration(nil), offs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	span := c.Span()
	if span.Start != sorted[0] || span.End != sorted[n-1]+1 {
		t.Fatalf("span %+v, want [%v, %v]", span, sorted[0], sorted[n-1]+1)
	}
	var got []time.Duration
	c.Packets(span, func(p Packet) bool { got = append(got, p.Offset); return true })
	if len(got) != n {
		t.Fatalf("%d packets, want %d", len(got), n)
	}
	for i := range got {
		if got[i] != sorted[i] {
			t.Fatalf("packet %d at %v, want %v: not merged in time order", i, got[i], sorted[i])
		}
	}
	for _, w := range []Window{span, {span.Start + 12345, span.End - 777777}, {span.End / 3, span.End/3 + 3*time.Millisecond}} {
		for _, buckets := range []int{1, 7, 400} {
			want := make([]Bucket, buckets)
			for i, o := range offs {
				if o >= w.Start && o < w.End {
					b := &want[slice(w, buckets, int64(o))]
					b.Packets++
					b.Bytes += int64(sizes[i])
				}
			}
			act := c.Activity(w, buckets)
			for i := range want {
				if act[i] != want[i] {
					t.Fatalf("window %+v, %d buckets: bucket %d = %+v, want %+v", w, buckets, i, act[i], want[i])
				}
			}
			var pkts, flowPkts, pulsePkts int64
			for _, a := range c.ConversationActivity(w) {
				pkts += a.Packets
			}
			for _, a := range c.FlowActivity(w) {
				flowPkts += a.Packets
			}
			// Pulses counts on its grid: the slices of width from the one holding w.Start.
			width := (w.End-w.Start)/time.Duration(buckets) + 1
			first := int(floorDiv(int64(w.Start), int64(width)))
			var gridPkts int64
			for _, o := range offs {
				if s := floorDiv(int64(o), int64(width)); s >= int64(first) && s < int64(first+buckets) {
					gridPkts++
				}
			}
			for _, p := range c.Pulses(width, first, buckets).Pulses {
				pulsePkts += p.Packets
			}
			if pulsePkts != gridPkts {
				t.Fatalf("window %+v: pulses %d packets on the grid, want %d", w, pulsePkts, gridPkts)
			}
			var total int64
			for _, b := range want {
				total += b.Packets
			}
			if pkts != total || flowPkts != total {
				t.Fatalf("window %+v: conversations %d, flows %d packets; want %d", w, pkts, flowPkts, total)
			}
		}
	}
}

func TestRecordsRoundTrip(t *testing.T) {
	recs := []record{{off: -5, word: 1, size: 60, flow: 7 | fromB}, {off: 1 << 62, word: 1<<48 | 0x12<<40 | 1<<40 - 1, size: 1 << 31, flow: flowMask}}
	if got := decodeRecords(nil, encodeRecords(nil, recs)); len(got) != 2 || got[0] != recs[0] || got[1] != recs[1] {
		t.Fatalf("round trip: %+v", got)
	}
}

// A filtered view's activity is exact before its pass, while it runs and after (D65, D67).
func TestFilteredActivityAcrossChunks(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	f, err := ParseFilter("src host 192.0.2.3 or (udp and dst port 53 and src 192.0.2.5)")
	if err != nil {
		t.Fatal(err)
	}
	v, p := steppedView(c, f)
	evaluateAll(c, p)
	span := v.Span()
	want := func(w Window, n int) []Bucket {
		out := make([]Bucket, n)
		v.Packets(w, func(p Packet) bool {
			b := &out[slice(w, n, int64(p.Offset))]
			b.Packets++
			b.Bytes += int64(p.Size)
			return true
		})
		return out
	}
	check := func(when string) {
		for _, w := range []Window{span, {span.Start + 999, span.End - 54321}} {
			got, exp := v.Activity(w, 61), want(w, 61)
			for i := range got {
				if got[i] != exp[i] {
					t.Fatalf("%s: window %+v bucket %d = %+v, want %+v", when, w, i, got[i], exp[i])
				}
			}
		}
	}
	check("before the pass")
	p.run(c.x)
	if p := v.Progress(); !p.Done || p.BytesRead != p.TotalBytes {
		t.Fatalf("pass done at %+v", p)
	}
	check("after the pass")
	var n int64
	for _, a := range v.FlowActivity(span) {
		n += a.Packets
	}
	if total := want(span, 1)[0].Packets; n != total || n == 0 || n == c.Stats().IP {
		t.Fatalf("filtered flow totals %d, packets %d of %d", n, total, c.Stats().IP)
	}
}

// ProtocolActivity adds block totals and scans the edges: it equals a count of every packet, with
// and without a filter, before and after the filter's pass (D35, D72).
func TestProtocolActivityIsExact(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	f, err := ParseFilter("src host 192.0.2.3 or udp")
	if err != nil {
		t.Fatal(err)
	}
	v, p := steppedView(c, f)
	evaluateAll(c, p)
	check := func(when string, v *View) {
		span := v.Span()
		for _, w := range []Window{span, {span.Start + 999, span.End - 54321}, {span.End / 2, span.End/2 + 5*time.Millisecond}} {
			var want [ProtoICMP + 1]Bucket
			v.Packets(w, func(p Packet) bool {
				want[p.Proto].Packets++
				want[p.Proto].Bytes += int64(p.Size)
				return true
			})
			if got := v.ProtocolActivity(w); got != want {
				t.Fatalf("%s: window %+v: %+v, want %+v", when, w, got, want)
			}
		}
	}
	check("unfiltered", c.View)
	for p, b := range c.ProtocolActivity(c.Span()) {
		if b.Packets == 0 {
			t.Fatalf("no %v packets: the capture should hold every protocol", Proto(p))
		}
	}
	check("before the pass", v)
	p.run(c.x)
	check("after the pass", v)
}

// pulseKey is one count of Pulses.
type pulseKey struct {
	slice int
	conv  ConversationID
	atoB  bool
	proto Proto
}

func pulseCounts(ps []Pulse) map[pulseKey]int64 {
	m := map[pulseKey]int64{}
	for _, p := range ps {
		m[pulseKey{p.Slice, p.Conv, p.AtoB, p.Proto}] += p.Packets
	}
	return m
}

// Under the ceiling, Pulses is exact on its fixed grid, and adjacent calls add up to one (D35).
func TestPulsesOnTheGrid(t *testing.T) {
	defer func(c int64) { pulseCeiling = c }(pulseCeiling)
	pulseCeiling = 1 << 40
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	span := c.Span()
	const width = 7 * time.Millisecond
	first := int(floorDiv(int64(span.Start), int64(width)))
	n := int(floorDiv(int64(span.End-1), int64(width))) + 1 - first
	all := c.Pulses(width, first, n)
	if all.Sample != 1 {
		t.Fatalf("sample %d under the ceiling", all.Sample)
	}
	// Packets before the first one read have negative offsets: their slices are negative,
	// rounded down, so slice -1 holds [-width, 0).
	if span.Start >= -width || first >= -1 || all.Pulses[0].Slice != first {
		t.Fatalf("span %+v, first slice %d, first pulse %+v: want packets well before Start", span, first, all.Pulses[0])
	}
	var minus1 int64
	c.Packets(Window{-width, 0}, func(Packet) bool { minus1++; return true })
	var got1 int64
	for _, p := range c.Pulses(width, -1, 1).Pulses {
		if p.Slice != -1 {
			t.Fatalf("asked for slice -1, got %+v", p)
		}
		got1 += p.Packets
	}
	if got1 != minus1 || minus1 == 0 {
		t.Fatalf("slice -1 has %d packets, want %d", got1, minus1)
	}
	want := map[pulseKey]int64{}
	c.Packets(span, func(p Packet) bool {
		want[pulseKey{int(floorDiv(int64(p.Offset), int64(width))), p.Conv, p.AtoB, p.Proto}]++
		return true
	})
	got := pulseCounts(all.Pulses)
	if len(got) != len(want) {
		t.Fatalf("%d counts, want %d", len(got), len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%+v: %d packets, want %d", k, got[k], v)
		}
	}
	for i := 1; i < len(all.Pulses); i++ {
		if all.Pulses[i].Slice < all.Pulses[i-1].Slice {
			t.Fatal("not sorted by slice")
		}
	}
	m := n / 3
	a, z := c.Pulses(width, first, m), c.Pulses(width, first+m, n-m)
	joined := append(append([]Pulse(nil), a.Pulses...), z.Pulses...)
	if len(joined) != len(all.Pulses) {
		t.Fatalf("two calls give %d pulses, one gives %d", len(joined), len(all.Pulses))
	}
	for i := range joined {
		if joined[i] != all.Pulses[i] {
			t.Fatalf("pulse %d: %+v, one call gives %+v", i, joined[i], all.Pulses[i])
		}
	}
}

// Over the ceiling, Pulses reads about one block in Sample, deterministically, scales its counts,
// and leaves no slice with packets empty (D35).
func TestPulsesSampled(t *testing.T) {
	defer func(c int64) { pulseCeiling = c }(pulseCeiling)
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	span := c.Span()
	const width = 3 * time.Millisecond
	first := int(floorDiv(int64(span.Start), int64(width)))
	n := int(floorDiv(int64(span.End-1), int64(width))) + 1 - first
	pulseCeiling = 1 << 40
	exact := c.Pulses(width, first, n)
	pulseCeiling = 4 * blockLen
	sampled := c.Pulses(width, first, n)
	if sampled.Sample < 10 {
		t.Fatalf("sample %d, want about %d", sampled.Sample, c.Stats().IP/pulseCeiling)
	}
	if again := c.Pulses(width, first, n); len(again.Pulses) != len(sampled.Pulses) || again.Sample != sampled.Sample {
		t.Fatal("sampling is not deterministic")
	} else {
		for i := range again.Pulses {
			if again.Pulses[i] != sampled.Pulses[i] {
				t.Fatal("sampling is not deterministic")
			}
		}
	}
	perSlice := func(ps []Pulse) map[int]int64 {
		m := map[int]int64{}
		for _, p := range ps {
			m[p.Slice] += p.Packets
		}
		return m
	}
	es, ss := perSlice(exact.Pulses), perSlice(sampled.Pulses)
	var et, st int64
	for s, v := range es {
		if ss[s] == 0 {
			t.Fatalf("slice %d has %d packets but none sampled", s, v)
		}
		et += v
	}
	for _, v := range ss {
		st += v
	}
	if st < et*95/100 || st > et*105/100 {
		t.Fatalf("sampled %d packets, exact %d", st, et)
	}
}

// Each flow's first and last packet (D124) equal a walk of every packet, in a capture whose
// chunks overlap in time, and survive the meta file.
func TestFlowTimes(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	want := map[FlowID]FlowTime{}
	c.Packets(c.Span(), func(p Packet) bool {
		ft, ok := want[p.Flow]
		if !ok {
			ft = FlowTime{p.Offset, p.Offset}
		}
		want[p.Flow] = FlowTime{min(ft.First, p.Offset), max(ft.Last, p.Offset)}
		return true
	})
	var key [32]byte
	c.x.mu.RLock()
	meta := writeMeta(c.x, key)
	got := c.x.flowTimes
	c.x.mu.RUnlock()
	x, err := readMeta(meta, key, c.x.fileEnd)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(c.Flows()) || len(want) != len(got) || len(x.flowTimes) != len(got) {
		t.Fatalf("%d flow times, %d flows, %d walked, %d reread", len(got), len(c.Flows()), len(want), len(x.flowTimes))
	}
	for id, ft := range got {
		if ft != want[FlowID(id)] || x.flowTimes[id] != ft {
			t.Fatalf("flow %d: %+v, walked %+v, reread %+v", id, ft, want[FlowID(id)], x.flowTimes[id])
		}
	}
	x.flowTimes[0].First = x.span.Start - 1 // outside the span: a damaged entry
	if _, err := readMeta(writeMeta(x, key), key, c.x.fileEnd); err == nil {
		t.Fatal("a flow time outside the span was accepted")
	}
}

// Lanes equal a walk of every packet, by conversation, direction and bucket, over windows of
// several sizes, unfiltered and filtered, in a capture whose chunks overlap in time (P4).
func TestLanesAreExact(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	f, err := ParseFilter("udp or src host 192.0.2.3")
	if err != nil {
		t.Fatal(err)
	}
	fv := c.Filter(f)
	waitDone(t, fv)
	convs := []ConversationID{}
	for i := len(c.Conversations()) - 1; i >= 0; i -= 2 {
		convs = append(convs, ConversationID(i))
	}
	convs = append(convs, convs[0], ConversationID(len(c.Conversations())+5)) // repeated, unknown
	span := c.Span()
	for _, v := range []*View{c.View, fv} {
		for _, w := range []Window{span, {span.Start + 999, span.End - 54321}, {span.End / 2, span.End/2 + 5*time.Millisecond}} {
			const n = 37
			want := map[ConversationID]*Lane{}
			for _, cv := range convs[:len(convs)-2] {
				want[cv] = &Lane{Conv: cv, FromA: make([]Bucket, n), FromB: make([]Bucket, n)}
			}
			v.Packets(w, func(p Packet) bool {
				if l := want[p.Conv]; l != nil {
					bs := l.FromB
					if p.AtoB {
						bs = l.FromA
					}
					bs[slice(w, n, int64(p.Offset))].Packets++
					bs[slice(w, n, int64(p.Offset))].Bytes += int64(p.Size)
				}
				return true
			})
			got := v.Lanes(context.Background(), w, n, convs)
			var total int64
			for i, l := range got {
				if l.Conv != convs[i] {
					t.Fatalf("lane %d is conversation %d, want %d", i, l.Conv, convs[i])
				}
				exp := want[l.Conv]
				if i >= len(convs)-2 { // the repeat and the unknown: empty
					exp = &Lane{FromA: make([]Bucket, n), FromB: make([]Bucket, n)}
				}
				for k := range n {
					if l.FromA[k] != exp.FromA[k] || l.FromB[k] != exp.FromB[k] {
						t.Fatalf("window %+v lane %d bucket %d: %+v %+v, want %+v %+v", w, l.Conv, k, l.FromA[k], l.FromB[k], exp.FromA[k], exp.FromB[k])
					}
					total += l.FromA[k].Packets + l.FromB[k].Packets
				}
			}
			if w == span && total == 0 {
				t.Fatal("no packets in any lane")
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := c.Lanes(ctx, span, 10, convs); got != nil {
		t.Fatal("a cancelled lanes query answered")
	}
}

// readHook calls hook at each read of the index's records.
type readHook struct {
	backing
	hook func()
}

func (h readHook) ReadAt(p []byte, off int64) (int, error) {
	h.hook()
	return h.backing.ReadAt(p, off)
}

// TestCancelledScansReadNothing: a scan notices ctx whether or not its filter matches anything: a
// cancelled one reads no block (#66).
func TestCancelledScansReadNothing(t *testing.T) {
	c := openBytes(t, nPcap(3*chunkLen, 0)) // UDP
	f, err := ParseFilter("tcp")
	if err != nil {
		t.Fatal(err)
	}
	none := c.Filter(f)
	waitDone(t, none)
	c.x.cache = blockCache{} // the pass filled it
	reads := 0
	c.x.file = readHook{c.x.file, func() { reads++ }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	win := Window{0, c.Span().End - 1}
	for name, v := range map[string]*View{"all": c.View, "none": none} {
		if v.FlowActivityCtx(ctx, win) != nil || v.ConversationActivityCtx(ctx, win) != nil || v.Lanes(ctx, win, 4, []ConversationID{0}) != nil {
			t.Errorf("%s: a cancelled scan answered", name)
		}
		if _, _, err := v.frames(ctx, win, 1<<20); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: a cancelled export's marking: %v", name, err)
		}
		if reads != 0 {
			t.Errorf("%s: the cancelled scans read %d blocks", name, reads)
		}
		reads = 0
	}
}

// A cancelled windowed activity query answers nil; the whole span, from totals, ignores ctx; an
// uncancelled one answers as the plain query (E2 item 2).
func TestActivityCtx(t *testing.T) {
	b, _, _ := shuffledCapture(t, 2*chunkLen+999, 40*time.Millisecond)
	c := openBytes(t, b)
	span := c.Span()
	win := Window{span.Start + 999, span.End - 54321}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	bg := context.Background()
	if c.FlowActivityCtx(cancelled, win) != nil || c.ConversationActivityCtx(cancelled, win) != nil {
		t.Error("a cancelled windowed query answered")
	}
	for _, w := range []Window{span, win} {
		if !slices.Equal(c.FlowActivityCtx(bg, w), c.FlowActivity(w)) || !slices.Equal(c.ConversationActivityCtx(bg, w), c.ConversationActivity(w)) {
			t.Errorf("window %v: the ctx queries differ from the plain ones", w)
		}
	}
	if len(c.FlowActivityCtx(cancelled, span)) == 0 || !slices.Equal(c.ConversationActivityCtx(cancelled, span), c.ConversationActivity(span)) {
		t.Error("the whole span from totals didn't ignore ctx")
	}
}

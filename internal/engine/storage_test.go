package engine

import (
	"bytes"
	"math/rand/v2"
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
			for _, p := range c.Pulses(w, buckets) {
				pulsePkts += p.Packets
			}
			var total int64
			for _, b := range want {
				total += b.Packets
			}
			if pkts != total || flowPkts != total || pulsePkts != total {
				t.Fatalf("window %+v: conversations %d, flows %d, pulses %d packets; want %d", w, pkts, flowPkts, pulsePkts, total)
			}
		}
	}
}

func TestRecordsRoundTrip(t *testing.T) {
	recs := []record{{off: -5, frame: 1, size: 60, flow: 7 | fromB}, {off: 1 << 62, frame: 1 << 40, size: 1 << 31, flow: flowMask}}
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
	v := c.Filter(f)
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
	for !v.Progress().Done {
		time.Sleep(time.Millisecond)
	}
	if p := v.Progress(); p.BytesRead != p.TotalBytes {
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
	v := c.Filter(f)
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
	for !v.Progress().Done {
		time.Sleep(time.Millisecond)
	}
	check("after the pass", v)
}

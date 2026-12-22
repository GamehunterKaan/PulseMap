package detect

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func mac(last byte) engine.MAC { return engine.MAC{2, 0, 0, 0, 0, last} }

// bind is a binding of m from first to last second with n replies, g of them gratuitous.
func bind(m engine.MAC, first, last float64, n, g uint32) engine.MACBinding {
	sec := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	return engine.MACBinding{MAC: m, First: sec(first), Last: sec(last), Replies: n, Gratuitous: g,
		Frames: []engine.MACFrame{{Frame: uint64(m[5])*100 + 1, At: sec(first)}}}
}

// entry adds a MAC table entry for addr (an endpoint of b unless none), returning its row.
func (b *builder) entry(t *engine.MACTable, vlan uint16, addr string, none bool, bs ...engine.MACBinding) uint32 {
	ep := engine.NoEndpoint
	if !none {
		ep = b.ep(addr)
	}
	a := netip.MustParseAddr(addr)
	for i := range bs {
		bs[i].ND = a.Is6()
	}
	t.Entries = append(t.Entries, engine.MACEntry{VLAN: vlan, Addr: a, Endpoint: ep, Bindings: bs})
	return uint32(len(t.Entries) - 1)
}

func macFindings(t *testing.T, in *input, kind string) []finding {
	t.Helper()
	var out []finding
	for _, f := range detectAll(t, in) {
		if f.kind == kind {
			out = append(out, f)
		}
	}
	return out
}

func rowsOf(fs []finding) (rows []uint32) {
	for _, f := range fs {
		rows = append(rows, f.macEntries...)
	}
	return rows
}

func TestMACEntries(t *testing.T) {
	b := newBuilder()
	background(b, 300*time.Second)
	tab := &engine.MACTable{LinkLayer: true}
	change := b.entry(tab, 0, "10.0.1.20", false, bind(mac(1), 0, 100, 11, 0), bind(mac(2), 101, 200, 10, 0))
	// The same address in two VLANs with different MACs is two addresses (M5).
	vlans := []uint32{b.entry(tab, 10, "10.0.1.21", false, bind(mac(3), 0, 200, 20, 0)),
		b.entry(tab, 20, "10.0.1.21", false, bind(mac(4), 0, 200, 20, 0))}
	two := b.entry(tab, 0, "10.0.0.1", false, bind(mac(5), 0, 60, 30, 0), bind(mac(0x66), 1, 59, 30, 0))
	// A handover overlapping by 1 s is a change, not two MACs.
	handover := b.entry(tab, 0, "10.0.1.22", false, bind(mac(7), 0, 50, 10, 0), bind(mac(8), 49, 100, 10, 0))
	// Addresses with no IP endpoint: both kept, told apart by their rows.
	bare := []uint32{b.entry(tab, 0, "10.0.9.1", true, bind(mac(9), 0, 10, 2, 0), bind(mac(10), 20, 30, 2, 0)),
		b.entry(tab, 0, "10.0.9.2", true, bind(mac(11), 0, 10, 2, 0), bind(mac(12), 20, 30, 2, 0))}
	// Many MACs: past the four kept.
	many := b.entry(tab, 0, "10.0.1.23", false, bind(mac(13), 0, 10, 2, 0), bind(mac(14), 20, 30, 2, 0))
	tab.Entries[many].MoreMACs = 7
	in := b.done()
	in.macs = tab

	changes, twos := macFindings(t, in, "mac.change"), macFindings(t, in, "mac.two-macs")
	if got := rowsOf(changes); !sameSet(got, []uint32{change, handover, bare[0], bare[1], many}) {
		t.Errorf("mac.change rows %v", got)
	}
	if got := rowsOf(twos); !slices.Equal(got, []uint32{two}) {
		t.Errorf("mac.two-macs rows %v, want [%d]", got, two)
	}
	for _, f := range append(changes, twos...) {
		if slices.Contains(f.macEntries, vlans[0]) || slices.Contains(f.macEntries, vlans[1]) {
			t.Error("one address in two VLANs found")
		}
		if len(f.frames) == 0 {
			t.Errorf("%s %v without frames", f.kind, f.macEntries)
		}
	}
	for _, f := range changes {
		switch f.macEntries[0] {
		case change:
			if f.grade != low || len(f.subject.Endpoints) != 1 || in.endpoints[f.subject.Endpoints[0]].Addr.String() != "10.0.1.20" {
				t.Errorf("change: grade %d, subject %v", f.grade, f.subject)
			}
			if w := f.spans[0]; w.Start != 100*time.Second || w.End != 101*time.Second+1 {
				t.Errorf("change span %v, want the handover 100–101 s", w)
			}
		case bare[0], bare[1]:
			if len(f.subject.Endpoints) != 0 {
				t.Errorf("a bare address with subject %v", f.subject)
			}
		case many:
			if v, _ := numOf(f, nMoreMACs); f.grade != high || v != 7 {
				t.Errorf("many MACs: grade %d, more %d", f.grade, v)
			}
		}
	}
	if w := twos[0].spans[0]; w.Start != time.Second || w.End != 59*time.Second {
		t.Errorf("two-macs span %v, want 1–59 s", w)
	}
}

func sameSet(a, b []uint32) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func TestMACSenders(t *testing.T) {
	b := newBuilder()
	background(b, 4000*time.Second)
	tab := &engine.MACTable{LinkLayer: true}
	flood := b.entry(tab, 0, "10.0.3.1", false, bind(mac(0x21), 0, 10, 500, 500))
	b.entry(tab, 0, "10.0.3.2", false, bind(mac(0x22), 0, 1, 3, 3))       // 3 announcements at start-up
	b.entry(tab, 0, "10.0.3.3", false, bind(mac(0x23), 0, 9, 20, 15))     // 15 in a burst of 15 a second
	b.entry(tab, 0, "10.0.3.4", false, bind(mac(0x24), 0, 3600, 900, 12)) // busy, 12 of 900 gratuitous
	b.entry(tab, 0, "10.0.2.5", false, bind(mac(0x25), 0, 10, 0, 0))
	b.entry(tab, 0, "10.0.2.6", false, bind(mac(0x26), 0, 10, 0, 0))
	b.entry(tab, 0, "10.0.0.254", false, bind(mac(0x27), 0, 3600, 0, 0))
	sender := func(m engine.MAC, last float64, targets, peak uint32, newIn60 ...uint32) {
		pn := min(targets, 60*peak) // within 60 s unless given
		if len(newIn60) > 0 {
			pn = newIn60[0]
		}
		tab.Senders = append(tab.Senders, engine.MACSender{MAC: m, Last: time.Duration(last * float64(time.Second)), Targets: targets, Requests: targets, PeakPerSecond: peak, PeakNewTargets: pn,
			Frames: []engine.MACFrame{{Frame: uint64(m[5]), At: 0}}})
	}
	sender(mac(0x21), 10, 0, 50)
	sender(mac(0x22), 1, 0, 3)
	sender(mac(0x23), 9, 0, 15)
	sender(mac(0x24), 3600, 0, 20)
	sender(mac(0x25), 10, 254, 26)      // a /24 in 10 s
	sender(mac(0x26), 10, 10, 2)        // asks for 10
	sender(mac(0x27), 3600, 254, 20, 6) // a gateway asking for every host over an hour, 6 new in a minute at most
	b.entry(tab, 0, "10.0.2.7", false, bind(mac(0x28), 0, 600, 0, 0))
	sender(mac(0x28), 600, 300, 10, 200) // 300 over 10 minutes, 200 of them in one: D183's gap
	in := b.done()
	in.macs = tab

	grat := macFindings(t, in, "mac.gratuitous")
	check(t, in, grat, "mac.gratuitous", map[string]bool{"10.0.3.1": true, "10.0.3.2": false, "10.0.3.3": true, "10.0.3.4": false, "10.0.2.5": false})
	sweeps := macFindings(t, in, "mac.sweep")
	check(t, in, sweeps, "mac.sweep", map[string]bool{"10.0.2.5": true, "10.0.2.6": false, "10.0.0.254": false, "10.0.3.1": false, "10.0.2.7": true})
	for _, f := range append(grat, sweeps...) {
		if len(f.macSenders) != 1 || len(f.frames) == 0 {
			t.Errorf("%s: senders %v, frames %v", f.kind, f.macSenders, f.frames)
		}
		if f.kind == "mac.gratuitous" && in.endpoints[f.subject.Endpoints[0]].Addr.String() == "10.0.3.1" {
			if !slices.Equal(f.macEntries, []uint32{flood}) || f.grade != high {
				t.Errorf("flood: entries %v, grade %d", f.macEntries, f.grade)
			}
		}
	}
}

// Neighbour discovery's findings carry the ICMPv6 flows their endpoint sent it in (D191(7)).
func TestNDFindingsHaveFlows(t *testing.T) {
	b := newBuilder()
	background(b, 300*time.Second)
	f := b.flow(engine.ProtoICMP, "fd00::20", 0, "ff02::1", 0, 0, 20, 0)
	b.seen(f, engine.SeenNeighborAdvert, 0)
	other := b.flow(engine.ProtoICMP, "fd00::20", 0, "fd00::1", 0, 0, 20, 20)
	b.seen(other, engine.SeenEchoRequest, engine.SeenEchoReply)
	tab := &engine.MACTable{LinkLayer: true}
	b.entry(tab, 0, "fd00::20", false, bind(mac(1), 0, 100, 10, 0), bind(mac(2), 101, 200, 10, 0))
	in := b.done()
	in.macs = tab
	got := macFindings(t, in, "mac.change")
	if len(got) != 1 || !slices.Equal(got[0].members, []engine.FlowID{f}) {
		t.Fatalf("findings %+v, want one with flow %d only", got, f)
	}
}

// pcapWriter writes a classic Ethernet pcap.
type pcapWriter struct{ b []byte }

func newPcap() *pcapWriter {
	w := &pcapWriter{}
	w.b = binary.LittleEndian.AppendUint32(w.b, 0xa1b2c3d4)
	w.b = binary.LittleEndian.AppendUint16(w.b, 2)
	w.b = binary.LittleEndian.AppendUint16(w.b, 4)
	w.b = append(w.b, make([]byte, 8)...)
	w.b = binary.LittleEndian.AppendUint32(w.b, 65535)
	w.b = binary.LittleEndian.AppendUint32(w.b, 1)
	return w
}

func (w *pcapWriter) frame(at time.Duration, data []byte) {
	w.b = binary.LittleEndian.AppendUint32(w.b, uint32(1_700_000_000+at/time.Second))
	w.b = binary.LittleEndian.AppendUint32(w.b, uint32(at%time.Second/time.Microsecond))
	w.b = binary.LittleEndian.AppendUint32(w.b, uint32(len(data)))
	w.b = binary.LittleEndian.AppendUint32(w.b, uint32(len(data)))
	w.b = append(w.b, data...)
}

// arp is an ARP message (op 1 request, 2 reply) from m claiming spa, about tpa.
func (w *pcapWriter) arp(at time.Duration, op byte, m engine.MAC, spa, tpa string) {
	d := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, m[:]...)
	d = append(d, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, op)
	s, t := netip.MustParseAddr(spa).As4(), netip.MustParseAddr(tpa).As4()
	d = append(append(append(d, m[:]...), s[:]...), make([]byte, 6)...)
	w.frame(at, append(d, t[:]...))
}

func (w *pcapWriter) arpReply(at time.Duration, m engine.MAC, spa, tpa string) {
	w.arp(at, 2, m, spa, tpa)
}

// udp is a UDP packet between two IPv4 addresses.
func (w *pcapWriter) udp(at time.Duration, src, dst string) {
	d := append(append([]byte{2, 0, 0, 0, 0, 0xee}, 2, 0, 0, 0, 0, 0xef), 0x08, 0)
	s, t := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	ip := []byte{0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0}
	ip = append(append(ip, s[:]...), t[:]...)
	udp := []byte{0x13, 0x88, 0x13, 0x89, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	w.frame(at, append(append(d, ip...), udp...))
}

// arpCapture writes a capture with real ARP bodies: 10.0.1.20 changing MAC at 100 s, two MACs
// answering for 10.0.1.1 throughout, 10.0.2.5 (no IP traffic) asking for a /24 in 10 s, and one
// MAC flooding gratuitous announcements for 10.0.3.1 and 10.0.3.2. Without IP, only the ARP.
func arpCapture(t *testing.T, withIP bool) string {
	w := newPcap()
	for s := time.Duration(0); s <= 200*time.Second; s += 2 * time.Second {
		if withIP {
			w.udp(s, "10.0.1.20", "10.0.1.1")
			w.udp(s, "10.0.3.1", "10.0.1.1")
			w.udp(s, "10.0.3.2", "10.0.1.1")
		}
		m := mac(1)
		if s > 100*time.Second {
			m = mac(2)
		}
		if s%(10*time.Second) == 0 {
			w.arpReply(s, m, "10.0.1.20", "10.0.1.1")
		}
		gw := mac(5)
		if s/(2*time.Second)%2 == 1 {
			gw = mac(0x66)
		}
		w.arpReply(s+time.Millisecond, gw, "10.0.1.1", "10.0.1.20")
	}
	for i := range 254 {
		w.arp(20*time.Second+time.Duration(i)*39*time.Millisecond, 1, mac(0x25), "10.0.2.5", netip.AddrFrom4([4]byte{10, 0, 2, byte(i + 1)}).String())
	}
	for i := range 150 {
		a := "10.0.3.1"
		if i%2 == 1 {
			a = "10.0.3.2"
		}
		w.arpReply(30*time.Second+time.Duration(i)*20*time.Millisecond, mac(0x21), a, a)
	}
	path := filepath.Join(t.TempDir(), "arp.pcap")
	if err := os.WriteFile(path, w.b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// detectOn runs detection on c to the end and returns its list.
func detectOn(t *testing.T, c *engine.Capture) []engine.Finding { return detectWith(t, c, Config{}) }

func detectWith(t *testing.T, c *engine.Capture, cfg Config) []engine.Finding {
	t.Helper()
	ch := make(chan struct{}, 1)
	Start(c, cfg, signal(ch))
	if st := waitFinal(t, c, ch); st.Phase != engine.FindingsDone || st.Err != nil {
		t.Fatalf("phase %d, err %v", st.Phase, st.Err)
	}
	list, _, _ := c.Findings()
	return list
}

// A capture with real ARP bodies goes through the engine: the set is accepted, the MAC findings
// name their address, rows and frames, and they come back the same through the index cache.
func TestMACFindingsOnACapture(t *testing.T) {
	cache, err := engine.OpenCache(t.TempDir(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	path := arpCapture(t, true)
	c, err := cache.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	list := detectOn(t, c)
	want := map[string]string{
		"mac.change":     "10.0.1.20|bound to 2 MACs one after another: 02:00:00:00:00:01, then 02:00:00:00:00:02",
		"mac.two-macs":   "10.0.1.1|claimed by 02:00:00:00:00:05 and 02:00:00:00:00:66 at once",
		"mac.sweep":      "10.0.2.5|02:00:00:00:00:25 asked for 253 addresses", // its own address is a gratuitous request, no target
		"mac.gratuitous": "10.0.3.1 and 1 more|150 unsolicited announcements from 02:00:00:00:00:21 for 2 addresses",
	}
	var macs []engine.Finding
	for _, f := range list {
		if f.Kind.Family() != "mac" {
			continue
		}
		macs = append(macs, f)
		w, ok := want[f.Kind.String()]
		if !ok {
			t.Errorf("unexpected %s", f.Kind)
			continue
		}
		delete(want, f.Kind.String())
		d := Describe(f, c)
		subject, summary, _ := strings.Cut(w, "|")
		if d.Subject != subject || !strings.HasPrefix(d.Summary, summary) {
			t.Errorf("%s: %q, %q; want %q, %q…", f.Kind, d.Subject, d.Summary, subject, summary)
		}
		if len(f.Frames) == 0 || len(f.MACEntries)+len(f.MACSenders) == 0 {
			t.Errorf("%s: frames %v, entries %v, senders %v", f.Kind, f.Frames, f.MACEntries, f.MACSenders)
		}
	}
	for k := range want {
		t.Errorf("no %s", k)
	}
	deadline := time.Now().Add(10 * time.Second)
	for _, _, st := c.Findings(); st.NotKept; _, _, st = c.Findings() {
		if time.Now().After(deadline) {
			t.Fatal("the findings were never kept")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.Close()

	c, err = cache.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var again []engine.Finding
	for _, f := range detectOn(t, c) {
		if f.Kind.Family() == "mac" {
			again = append(again, f)
		}
	}
	if !reflect.DeepEqual(again, macs) {
		t.Errorf("through the cache:\n%+v\nwant\n%+v", again, macs)
	}
}

// A capture of ARP frames only (an "arp" capture filter): no IP endpoint, findings still accepted.
func TestMACFindingsWithoutIP(t *testing.T) {
	c, err := engine.Open(arpCapture(t, false))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := 0
	for _, f := range detectOn(t, c) {
		if f.Kind.Family() == "mac" {
			n++
			if len(f.Subject.Endpoints) != 0 {
				t.Errorf("%s with subject %v", f.Kind, f.Subject)
			}
			if d := Describe(f, c); d.Subject == "the capture" {
				t.Errorf("%s described as %q", f.Kind, d.Subject)
			}
		}
	}
	if n != 4 {
		t.Errorf("%d MAC findings, want 4", n)
	}
}

// One address in every VLAN, each MAC changed, with 300,000 flows of neighbour discovery: the
// findings share one flow list, which is gone through once, not once a finding (#95; it took
// seconds at the table caps).
func TestOneAddressInManyVLANs(t *testing.T) {
	const flows, vlans = 300_000, 4096
	in := &input{endpoints: make([]engine.Endpoint, 2), convs: make([]engine.Conversation, 1), flows: make([]engine.Flow, flows),
		totals: make([][2]engine.Bucket, flows), times: make([]engine.FlowTime, flows), facts: make([]engine.FlowFacts, flows), macs: &engine.MACTable{}}
	for i := range in.flows {
		in.flows[i] = engine.Flow{ID: engine.FlowID(i), Proto: engine.ProtoICMP, A: 0, B: 1}
		in.facts[i].Dir[0].Seen = engine.SeenNeighborAdvert
	}
	for v := range vlans { // each heavier than the last, so none is dropped early
		in.macs.Entries = append(in.macs.Entries, engine.MACEntry{VLAN: uint16(v), Addr: netip.MustParseAddr("fe80::1"), Endpoint: 0, Bindings: []engine.MACBinding{
			{MAC: engine.MAC{1}, ND: true, Last: time.Second, Requests: uint32(v + 1)}, {MAC: engine.MAC{2}, ND: true, First: time.Minute, Last: time.Hour}}})
	}
	r := &run{in: in, s: resolve(Config{})}
	r.macs()
	fs, om := finish(r.out)
	set := toSet(fs, om, [32]byte{}, flows)
	if len(set.Findings) != maxPerKind {
		t.Fatalf("%d findings, want %d", len(set.Findings), maxPerKind)
	}
	k, _ := engine.KindByName("mac.change")
	for i := range flows {
		if !set.KindFlows[k].Has(engine.FlowID(i)) {
			t.Fatalf("flow %d missing from the kind's set", i)
		}
	}
	for _, f := range fs {
		if !f.ordered || &f.members[0] != &fs[0].members[0] {
			t.Fatal("a finding's flow list was copied, or would be checked again")
		}
	}
	many := make([]finding, 0, 5000) // the same list in many findings: marked once
	for range cap(many) {
		many = append(many, fs[0])
	}
	t0 := time.Now()
	toSet(many, nil, [32]byte{}, flows)
	if d := time.Since(t0); d > time.Second {
		t.Errorf("%d findings sharing %d flows took %v to mark", len(many), flows, d)
	}
}

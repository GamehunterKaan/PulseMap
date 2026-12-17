package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// arpBody is an Ethernet/IPv4 ARP body: op 1 request, 2 reply; sender MAC ending in mac, sender
// address 192.0.2.spa, target 192.0.2.tpa (0 for 0.0.0.0).
func arpBody(op uint16, mac, spa, tpa byte) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:8], op)
	b[8], b[13] = 2, mac
	if spa != 0 {
		copy(b[14:18], []byte{192, 0, 2, spa})
	}
	if tpa != 0 {
		copy(b[24:28], []byte{192, 0, 2, tpa})
	}
	return b
}

// tagged puts an Ethernet frame's payload behind VLAN tags with these IDs.
func tagged(frame []byte, vids ...uint16) []byte {
	out := bytes.Clone(frame[:12])
	for _, v := range vids {
		out = binary.BigEndian.AppendUint16(out, 0x8100)
		out = binary.BigEndian.AppendUint16(out, v)
	}
	return append(out, frame[12:]...)
}

// ndMsg is an IPv6 neighbour solicitation (135) or advertisement (136) from fd00::src with hop
// limit 255, for target fd00::target, with flags (the advertisement's R, S, O byte) and one
// link-layer option of type opt (0: none) naming a MAC ending in mac.
func ndMsg(typ, flags byte, src, target byte, opt, mac byte) []byte {
	body := make([]byte, 24)
	body[0], body[4] = typ, flags
	body[8], body[9], body[23] = 0xfd, 0, target
	if opt != 0 {
		body = append(body, opt, 1, 2, 0, 0, 0, 0, mac)
	}
	p := ipv6(58, body)
	p[7] = 255
	p[8], p[23] = 0xfd, src
	if src == 0 {
		p[8] = 0
	}
	return p
}

func TestDecodeMACMessages(t *testing.T) {
	type got struct {
		msg        uint8
		mac        byte
		addr, tgt  string
		gratuitous bool
		vlan       uint16
	}
	get := func(d decoded) got {
		g := got{msg: d.macMsg, mac: d.mac[5], gratuitous: d.gratuitous, vlan: d.vlan}
		if d.macAddr.IsValid() {
			g.addr = d.macAddr.String()
		}
		if d.macTarget.IsValid() {
			g.tgt = d.macTarget.String()
		}
		return g
	}
	badType := arpBody(1, 5, 1, 2)
	badType[1] = 6 // hardware type 6
	hop64 := ndMsg(135, 0, 1, 2, 1, 7)
	hop64[7] = 64
	code1 := ndMsg(136, 0x40, 2, 2, 2, 7)
	code1[41] = 1
	cutOpt := ndMsg(135, 0, 1, 2, 1, 7)
	binary.BigEndian.PutUint16(cutOpt[4:6], 30) // the option runs past the payload length
	zeroLen := ndMsg(135, 0, 1, 2, 1, 7)
	zeroLen[40+25] = 0
	frag := ipv6(44, append([]byte{58, 0, 0, 0, 0, 0, 0, 1}, ndMsg(136, 0x40, 2, 2, 2, 7)[40:]...))
	frag[7] = 255
	tests := []struct {
		name string
		data []byte
		want got
	}{
		{"ARP request", eth(0x0806, arpBody(1, 5, 1, 2)), got{msgARPRequest, 5, "192.0.2.1", "192.0.2.2", false, 0}},
		{"ARP reply", eth(0x0806, arpBody(2, 6, 2, 1)), got{msgARPReply, 6, "192.0.2.2", "192.0.2.1", false, 0}},
		{"gratuitous ARP", eth(0x0806, arpBody(1, 5, 1, 1)), got{msgARPRequest, 5, "192.0.2.1", "192.0.2.1", true, 0}},
		{"ARP probe: no address bound", eth(0x0806, arpBody(1, 5, 0, 1)), got{msgARPRequest, 5, "", "192.0.2.1", false, 0}},
		{"ARP, not Ethernet/IPv4", eth(0x0806, badType), got{}},
		{"ARP cut short", eth(0x0806, arpBody(1, 5, 1, 2)[:27]), got{}},
		{"ARP op 3", eth(0x0806, func() []byte { b := arpBody(1, 5, 1, 2); b[7] = 3; return b }()), got{}},
		{"ARP in VLAN 10 inside 20", tagged(eth(0x0806, arpBody(2, 6, 2, 1)), 10, 20), got{msgARPReply, 6, "192.0.2.2", "192.0.2.1", false, 10}},
		{"IPv4 in VLAN 7", tagged(eth(0x0800, ipv4(17, ports(1, 2, 8))), 7), got{vlan: 7}},
		{"solicitation", eth(0x86dd, ndMsg(135, 0, 1, 2, 1, 7)), got{msgSolicit, 7, "fd00::1", "fd00::2", false, 0}},
		{"solicitation from ::", eth(0x86dd, ndMsg(135, 0, 0, 2, 1, 7)), got{msgSolicit, 7, "", "fd00::2", false, 0}},
		{"solicitation without its option", eth(0x86dd, ndMsg(135, 0, 1, 2, 0, 7)), got{}},
		{"solicitation with the target's option", eth(0x86dd, ndMsg(135, 0, 1, 2, 2, 7)), got{}},
		{"solicitation, hop limit 64", eth(0x86dd, hop64), got{}},
		{"solicitation, option cut", eth(0x86dd, cutOpt), got{}},
		{"solicitation, option length 0", eth(0x86dd, zeroLen), got{}},
		{"advertisement, solicited", eth(0x86dd, ndMsg(136, 0x40, 2, 2, 2, 8)), got{msgAdvert, 8, "fd00::2", "fd00::2", false, 0}},
		{"advertisement, unsolicited", eth(0x86dd, ndMsg(136, 0x20, 2, 2, 2, 8)), got{msgAdvert, 8, "fd00::2", "fd00::2", true, 0}},
		{"advertisement, code 1", eth(0x86dd, code1), got{}},
		{"advertisement, fragmented", eth(0x86dd, frag), got{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decode(linkEthernet, tt.data)
			if d.bad != MalformedNone {
				t.Fatalf("malformed: %v", d.bad)
			}
			if g := get(d); g != tt.want {
				t.Errorf("got %+v, want %+v", g, tt.want)
			}
		})
	}
}

// macCapture: ARP and neighbour discovery before and around IP traffic (D196 §2.4).
//
//	frame 1, -1 s: .1 (MAC :01) asks for .2
//	frame 2, -0.9 s: .2 (MAC :02) replies
//	frame 3, 0: an IP packet .1 → .2 (the start)
//	frame 4, 1 s: .2 replies again, now from MAC :03
//	frame 5, 1.2 s: .2 from MAC :04, in VLAN 5
//	frame 6, 1.3 s: .1 announces itself (gratuitous)
//	frame 7, 1.4 s: .1 asks for .9
//	frame 8, 2 s: fd00::1 (MAC :0a) solicits fd00::2
//	frame 9, 2.1 s: fd00::2 (MAC :0b) advertises, solicited
//	frame 10, 3 s: fd00::2 advertises unsolicited
func macCapture(t *testing.T) []byte {
	s := time.Second
	ms := time.Millisecond
	return pcapOf(t,
		timed{0, eth(0x0806, arpBody(1, 1, 1, 2))},
		timed{100 * ms, eth(0x0806, arpBody(2, 2, 2, 1))},
		timed{s, v4(1, 2, 17, ports(1000, 53, 8))},
		timed{2 * s, eth(0x0806, arpBody(2, 3, 2, 1))},
		timed{2*s + 200*ms, tagged(eth(0x0806, arpBody(2, 4, 2, 1)), 5)},
		timed{2*s + 300*ms, eth(0x0806, arpBody(1, 1, 1, 1))},
		timed{2*s + 400*ms, eth(0x0806, arpBody(1, 1, 1, 9))},
		timed{3 * s, eth(0x86dd, ndMsg(135, 0, 1, 2, 1, 0x0a))},
		timed{3*s + 100*ms, eth(0x86dd, ndMsg(136, 0x60, 2, 2, 2, 0x0b))},
		timed{4 * s, eth(0x86dd, ndMsg(136, 0x20, 2, 2, 2, 0x0b))},
	)
}

func mac(last byte) MAC { return MAC{2, 0, 0, 0, 0, last} }

func TestMACTable(t *testing.T) {
	c := openBytes(t, macCapture(t))
	if s := c.Stats(); s.NonIP != 6 || s.IP != 4 {
		t.Fatalf("stats %+v: ARP counts as non-IP, ND as IP (M7)", s)
	}
	mt := c.MACs()
	if mt == nil || !mt.LinkLayer || mt.Untracked != 0 || mt.FramesCapped || mt.TargetsCapped {
		t.Fatalf("table %+v", mt)
	}
	s, ms := time.Second, time.Millisecond
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	f := func(n uint64, at time.Duration) MACFrame { return MACFrame{n, at} }
	ep := func(s string) EndpointID {
		for _, e := range c.Endpoints() {
			if e.Addr == a(s) {
				return e.ID
			}
		}
		return NoEndpoint
	}
	want := []MACEntry{
		{Addr: a("192.0.2.1"), Endpoint: ep("192.0.2.1"), Bindings: []MACBinding{
			{MAC: mac(1), First: -s, Last: 1400 * ms, Requests: 3, Gratuitous: 1, Frames: []MACFrame{f(1, -s), f(6, 1300*ms), f(7, 1400*ms)}}}},
		{Addr: a("192.0.2.2"), Endpoint: ep("192.0.2.2"), Bindings: []MACBinding{
			{MAC: mac(2), First: -900 * ms, Last: -900 * ms, Replies: 1, Frames: []MACFrame{f(2, -900*ms)}},
			{MAC: mac(3), First: s, Last: s, Replies: 1, Frames: []MACFrame{f(4, s)}}}},
		{Addr: a("fd00::1"), Endpoint: ep("fd00::1"), Bindings: []MACBinding{
			{MAC: mac(0x0a), ND: true, First: 2 * s, Last: 2 * s, Requests: 1, Frames: []MACFrame{f(8, 2*s)}}}},
		{Addr: a("fd00::2"), Endpoint: ep("fd00::2"), Bindings: []MACBinding{
			{MAC: mac(0x0b), ND: true, First: 2100 * ms, Last: 3 * s, Replies: 2, Gratuitous: 1, Frames: []MACFrame{f(9, 2100*ms), f(10, 3*s)}}}},
		{VLAN: 5, Addr: a("192.0.2.2"), Endpoint: ep("192.0.2.2"), Bindings: []MACBinding{
			{MAC: mac(4), First: 1200 * ms, Last: 1200 * ms, Replies: 1, Frames: []MACFrame{f(5, 1200*ms)}}}},
	}
	if !reflect.DeepEqual(mt.Entries, want) {
		t.Errorf("entries\n%+v\nwant\n%+v", mt.Entries, want)
	}
	wantS := []MACSender{
		{MAC: mac(1), First: -s, Last: 1400 * ms, Requests: 3, Targets: 2, PeakPerSecond: 2, PeakNewTargets: 2, Frames: []MACFrame{f(1, -s), f(6, 1300*ms), f(7, 1400*ms)}},
		{MAC: mac(2), First: -900 * ms, Last: -900 * ms, PeakPerSecond: 1, Frames: []MACFrame{f(2, -900*ms)}},
		{MAC: mac(3), First: s, Last: s, PeakPerSecond: 1, Frames: []MACFrame{f(4, s)}},
		{MAC: mac(0x0a), First: 2 * s, Last: 2 * s, Requests: 1, Targets: 1, PeakPerSecond: 1, PeakNewTargets: 1, Frames: []MACFrame{f(8, 2*s)}},
		{MAC: mac(0x0b), First: 2100 * ms, Last: 3 * s, PeakPerSecond: 1, Frames: []MACFrame{f(9, 2100*ms), f(10, 3*s)}},
		{VLAN: 5, MAC: mac(4), First: 1200 * ms, Last: 1200 * ms, PeakPerSecond: 1, Frames: []MACFrame{f(5, 1200*ms)}},
	}
	if !reflect.DeepEqual(mt.Senders, wantS) {
		t.Errorf("senders\n%+v\nwant\n%+v", mt.Senders, wantS)
	}

	// Meta keeps it whole.
	var key [32]byte
	c.x.mu.RLock()
	meta := writeMeta(c.x, key)
	c.x.mu.RUnlock()
	x, err := readMeta(meta, key, c.x.fileEnd)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x.macs, mt) {
		t.Errorf("reread %+v", x.macs)
	}

	// Findings may name its rows (MAC kinds only).
	mc := kind(t, "mac.change")
	fs := FindingSet{Findings: []Finding{{Kind: mc, Grade: GradeMedium, Subject: Selection{Endpoints: []EndpointID{ep("192.0.2.2")}},
		Spans: []Window{{-s, 2 * s}}, MACEntries: []uint32{1, 4}, MACSenders: []uint32{1, 2, 5}, Frames: []uint64{2, 4}}}}
	if err := c.SetFindings(fs); err != nil {
		t.Errorf("MAC rows refused: %v", err)
	}
	fs.Findings[0].MACEntries = []uint32{5}
	if c.SetFindings(fs) == nil {
		t.Error("a row past the table accepted")
	}
}

// TestMACTableEdges: a raw IP capture has an empty table with LinkLayer false; in a capture of
// ARP alone, times count from the first message and no address is an endpoint.
func TestMACTableEdges(t *testing.T) {
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeRaw); err != nil {
		t.Fatal(err)
	}
	p := ipv4(17, ports(1, 2, 8))
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: len(p), Length: len(p)}, p); err != nil {
		t.Fatal(err)
	}
	c := openBytes(t, buf.Bytes())
	if mt := c.MACs(); mt == nil || mt.LinkLayer || len(mt.Entries)+len(mt.Senders) != 0 {
		t.Fatalf("raw IP capture: %+v", mt)
	}
	only := pcapOf(t, timed{time.Second, eth(0x0806, arpBody(1, 1, 1, 2))}, timed{2 * time.Second, eth(0x0806, arpBody(2, 2, 2, 1))})
	c = openBytes(t, only)
	mt := c.MACs()
	if mt == nil || len(mt.Entries) != 2 || mt.Entries[0].Bindings[0].First != 0 || mt.Entries[1].Bindings[0].First != time.Second ||
		mt.Entries[0].Endpoint != NoEndpoint {
		t.Fatalf("ARP only: %+v", mt)
	}
	if c.Start().IsZero() {
		t.Error("Start() is zero for a capture of ARP alone")
	}
}

// TestMACBuildCaps: the bounds while indexing (D25, D196 §11 A2, C1).
func TestMACBuildCaps(t *testing.T) {
	var m macBuild
	d := decoded{macMsg: msgARPReply}
	for i := range maxMACEntries + 1 {
		d.macAddr = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		if i == maxMACEntries {
			d.macAddr = netip.AddrFrom4([4]byte{10, 1, 0, 0})
		}
		m.observe(&d, uint64(i+1), int64(i))
	}
	if len(m.t.Entries) != maxMACEntries || m.t.Untracked != 1 {
		t.Errorf("%d entries, %d untracked", len(m.t.Entries), m.t.Untracked)
	}
	if s := m.t.Senders[0]; len(s.Frames) != maxMACFrames || s.Frames[0].Frame != maxMACEntries+1-maxMACFrames+1 {
		t.Errorf("sender keeps %v, want the last 8", s.Frames)
	}

	m = macBuild{}
	d.macAddr = netip.MustParseAddr("10.0.0.1")
	for i := range 6 {
		d.mac = MAC{byte(i)}
		m.observe(&d, uint64(i+1), 0)
	}
	if e := m.t.Entries[0]; len(e.Bindings) != maxBindings || e.MoreMACs != 2 {
		t.Errorf("%d bindings, %d more", len(e.Bindings), e.MoreMACs)
	}

	m = macBuild{}
	m.frames = maxTableFrms - 1
	d.mac = MAC{1}
	m.observe(&d, 1, 0) // the binding's frame fits; the sender's doesn't
	if !m.t.FramesCapped || len(m.t.Entries[0].Bindings[0].Frames) != 1 || len(m.t.Senders[0].Frames) != 0 {
		t.Errorf("capped %v, binding %v, sender %v", m.t.FramesCapped, m.t.Entries[0].Bindings[0].Frames, m.t.Senders[0].Frames)
	}

	m = macBuild{}
	d = decoded{macMsg: msgARPRequest, mac: MAC{9}}
	for i := range maxPairs + 1 {
		d.macTarget = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		m.observe(&d, 1, 0)
	}
	if s := m.t.Senders[0]; s.Targets != maxTargets || !m.t.TargetsCapped || s.Requests != maxPairs+1 || s.PeakNewTargets != maxTargets {
		t.Errorf("targets %d, capped %v, requests %d, peak new %d", s.Targets, m.t.TargetsCapped, s.Requests, s.PeakNewTargets)
	}
}

// TestMACNewTargets: PeakNewTargets is the most addresses first asked for within any 60 s, a
// window sliding over first asks; asking again doesn't count.
func TestMACNewTargets(t *testing.T) {
	s := int64(time.Second)
	for _, tc := range []struct {
		name string
		at   []int64 // a first ask of a new address each, but -1 asks for the first again
		want uint32
	}{
		{"one burst", []int64{0, s, 2 * s, 3 * s}, 4},
		{"spread past 60 s", []int64{0, 30 * s, 60 * s, 90 * s, 120 * s}, 2},
		{"a burst across a minute's edge", []int64{50 * s, 55 * s, 59 * s, 61 * s, 65 * s, 200 * s}, 5},
		{"exactly 60 s apart fall out", []int64{0, 60 * s}, 1},
		{"asked again", []int64{0, -1, -1, s}, 2},
		{"a backwards stamp inside the window counts", []int64{100 * s, 90 * s, 120 * s}, 3},
		{"a far-future stamp doesn't hold the window open", []int64{500 * s, 0, s, 2 * s, 3 * s}, 1},
	} {
		var m macBuild
		d := decoded{macMsg: msgARPRequest, mac: MAC{9}}
		at := int64(0)
		for i, ts := range tc.at {
			d.macTarget = netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
			if ts < 0 {
				d.macTarget = netip.AddrFrom4([4]byte{10, 0, 0, 0})
			} else {
				at = ts
			}
			m.observe(&d, uint64(i+1), at)
		}
		if got := m.t.Senders[0].PeakNewTargets; got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestMetaRefusesBadMACs: a MAC table meta couldn't have written is refused (D66).
func TestMetaRefusesBadMACs(t *testing.T) {
	c := openBytes(t, macCapture(t))
	good := c.MACs()
	eps := c.Endpoints()
	size := c.x.total
	read := func(t *MACTable) *MACTable {
		r := &metaReader{b: appendMACs(nil, t)}
		out := readMACs(r, eps, size)
		if len(r.b) != 0 {
			return nil
		}
		return out
	}
	if !reflect.DeepEqual(read(good), good) {
		t.Fatal("the good table is refused")
	}
	clone := func() *MACTable {
		r := &metaReader{b: appendMACs(nil, good)}
		return readMACs(r, eps, size)
	}
	for name, change := range map[string]func(m *MACTable){
		"entries unsorted":        func(m *MACTable) { m.Entries[0], m.Entries[1] = m.Entries[1], m.Entries[0] },
		"endpoint of another":     func(m *MACTable) { m.Entries[0].Endpoint = m.Entries[1].Endpoint },
		"endpoint past the table": func(m *MACTable) { m.Entries[0].Endpoint = EndpointID(len(eps)) },
		"no bindings":             func(m *MACTable) { m.Entries[0].Bindings = nil },
		"five bindings": func(m *MACTable) {
			for i := range 4 {
				m.Entries[0].Bindings = append(m.Entries[0].Bindings, MACBinding{MAC: MAC{byte(i)}, Replies: 1})
			}
		},
		"more MACs, room left":   func(m *MACTable) { m.Entries[0].MoreMACs = 1 },
		"ND on IPv4":             func(m *MACTable) { m.Entries[0].Bindings[0].ND = true },
		"first after last":       func(m *MACTable) { m.Entries[0].Bindings[0].First = time.Hour },
		"two bindings, one MAC":  func(m *MACTable) { m.Entries[1].Bindings[1].MAC = m.Entries[1].Bindings[0].MAC },
		"frame past the capture": func(m *MACTable) { m.Entries[0].Bindings[0].Frames[0].Frame = uint64(size) },
		"frames out of order":    func(m *MACTable) { b := &m.Entries[0].Bindings[0]; b.Frames[0], b.Frames[1] = b.Frames[1], b.Frames[0] },
		"VLAN past 4095":         func(m *MACTable) { m.Entries[4].VLAN = 4096 },
		"senders unsorted":       func(m *MACTable) { m.Senders[0], m.Senders[1] = m.Senders[1], m.Senders[0] },
		"targets over requests":  func(m *MACTable) { m.Senders[1].Targets = 1 },
		"no peak":                func(m *MACTable) { m.Senders[0].PeakPerSecond = 0 },
		"new targets over all":   func(m *MACTable) { m.Senders[0].PeakNewTargets = m.Senders[0].Targets + 1 },
		"targets, no new peak":   func(m *MACTable) { m.Senders[0].PeakNewTargets = 0 },
		"capped, not full":       func(m *MACTable) { m.FramesCapped = true },
		"entries, no senders":    func(m *MACTable) { m.Senders = nil },
		"negative untracked":     func(m *MACTable) { m.Untracked = -1 },
	} {
		m := clone()
		change(m)
		if read(m) != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzReadMACs: any bytes read without panicking, and a table read back encodes to the bytes read.
func FuzzReadMACs(f *testing.F) {
	eps := []Endpoint{{ID: 0, Addr: netip.MustParseAddr("192.0.2.1")}}
	f.Add(appendMACs(nil, &MACTable{LinkLayer: true, Entries: []MACEntry{{Addr: netip.MustParseAddr("192.0.2.1"),
		Bindings: []MACBinding{{MAC: mac(1), Replies: 1, Frames: []MACFrame{{1, 0}}}}}},
		Senders: []MACSender{{MAC: mac(1), PeakPerSecond: 1, Frames: []MACFrame{{1, 0}}}}}))
	f.Add(appendMACs(nil, nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &metaReader{b: b}
		m := readMACs(r, eps, 1<<20)
		if m == nil || r.bad {
			return
		}
		if used := b[:len(b)-len(r.b)]; !bytes.Equal(appendMACs(nil, m), used) {
			t.Fatal("read, but encodes to other bytes")
		}
	})
}

// TestExportMACFrames: a MAC finding's frames are exported with the view's packets, those the
// table times inside the window only, a time before the span counting at its start (D191(1),
// D197(2)); a view with no packets exports them alone.
func TestExportMACFrames(t *testing.T) {
	dir := t.TempDir()
	in := macCapture(t)
	c := openFile(t, dir, "mac.pcap", in)
	inFrames, _ := readFrames(in)
	none, err := ParseFilter("tcp")
	if err != nil {
		t.Fatal(err)
	}
	tcp := c.Filter(none)
	span := c.Span()
	for i, tc := range []struct {
		name   string
		v      *View
		w      Window
		frames []uint64
		want   []int // frame numbers written
	}{
		{"whole span", c.View, span, []uint64{1, 2, 4, 3, 99}, []int{1, 2, 3, 4, 8, 9, 10}},
		{"a later window", c.View, Window{2 * time.Second, span.End}, []uint64{1, 4, 9}, []int{8, 9, 10}},
		{"frames alone", tcp, span, []uint64{5}, []int{5}},
		{"nothing", tcp, span, nil, nil},
	} {
		dst := filepath.Join(dir, fmt.Sprintf("out%d.pcap", i))
		res, err := c.Export(context.Background(), dst, tc.v, tc.w, ExportOptions{Frames: tc.frames})
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s: exported %d packets", tc.name, res.Packets)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		b, _ := os.ReadFile(dst)
		got, _ := readFrames(b)
		if res.Packets != int64(len(tc.want)) || len(got) != len(tc.want) {
			t.Fatalf("%s: %d packets, %d read back, want %v", tc.name, res.Packets, len(got), tc.want)
		}
		for j, n := range tc.want {
			if !bytes.Equal(got[j].data, inFrames[n-1].data) {
				t.Errorf("%s: written frame %d isn't frame %d", tc.name, j+1, n)
			}
		}
	}
}

// TestExportARPOnly: a capture of ARP alone has no span, yet a MAC finding's frames export from
// it, whatever the window (an ARP spoofing lab's capture).
func TestExportARPOnly(t *testing.T) {
	dir := t.TempDir()
	in := pcapOf(t,
		timed{0, eth(0x0806, arpBody(1, 1, 1, 2))},
		timed{100 * time.Millisecond, eth(0x0806, arpBody(2, 2, 2, 1))},
		timed{time.Second, eth(0x0806, arpBody(2, 3, 2, 1))},
	)
	c := openFile(t, dir, "arp.pcap", in)
	if span := c.Span(); span.End > span.Start {
		t.Fatalf("span %v", span)
	}
	if mt := c.MACs(); mt == nil || len(mt.Entries) == 0 {
		t.Fatal("no MAC table")
	}
	inFrames, _ := readFrames(in)
	for i, w := range []Window{c.Span(), {}, {0, time.Hour}} {
		dst := filepath.Join(dir, fmt.Sprintf("out%d.pcap", i))
		res, err := c.Export(context.Background(), dst, c.View, w, ExportOptions{Frames: []uint64{1, 3, 99}})
		if err != nil {
			t.Fatalf("window %v: %v", w, err)
		}
		b, _ := os.ReadFile(dst)
		got, _ := readFrames(b)
		if res.Packets != 2 || len(got) != 2 || !bytes.Equal(got[0].data, inFrames[0].data) || !bytes.Equal(got[1].data, inFrames[2].data) {
			t.Fatalf("window %v: %d packets, %d read back, want frames 1 and 3", w, res.Packets, len(got))
		}
	}
}

// TestMACTableBound: the table at every cap, every row full, encodes within macTableBound, which
// the meta bound counts on (a larger meta is refused unread, D66).
func TestMACTableBound(t *testing.T) {
	t.Parallel()
	frames := make([]MACFrame, maxMACFrames)
	var mt MACTable
	mt.Entries = make([]MACEntry, maxMACEntries)
	for i := range mt.Entries {
		bs := make([]MACBinding, maxBindings)
		for j := range bs {
			bs[j].Frames = frames
		}
		mt.Entries[i].Bindings = bs
	}
	mt.Senders = make([]MACSender, maxMACSenders)
	for i := range mt.Senders {
		mt.Senders[i].Frames = frames
	}
	// Frames past the table's cap can't exist; the bound counts them once in maxTableFrms, so
	// compare the rows' bytes without frames against the bound's rows.
	n := len(appendMACs(nil, &mt))
	rows := maxMACEntries*maxBindings*maxMACFrames + maxMACSenders*maxMACFrames
	if got, bound := n-rows*macFrameMeta, macTableBound-maxTableFrms*macFrameMeta; got > bound {
		t.Errorf("rows encode to %d bytes, bound %d", got, bound)
	}
}

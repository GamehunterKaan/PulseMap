// Package cases builds the captures that detection is tested on (D190(3), M3-contract.md §6):
// one per family of finding kinds, each a clean background of ordinary traffic with injected
// actors, and a manifest of the findings the capture must produce and the near misses it must
// not. The manifest is true by construction: it lists what the generator wrote, never what a
// detector found. A family and a seed always give the same bytes.
//
// Subjects are given by address: the endpoints a finding is about (a conversation's two, a
// flow's two with its ports), plus a VLAN for MAC findings. Times are offsets from the first
// packet, which is always an IP packet, so they match the engine's.
package cases

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/gopacket/gopacket"
)

// Epoch is the time of a case capture's first packet.
var Epoch = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// Packet is one frame of a capture, At after its first.
type Packet struct {
	At   time.Duration
	Data []byte // captured bytes
	Wire int    // length on the wire
}

// Subject names what a finding is about.
type Subject struct {
	Endpoints []string `json:"endpoints,omitempty"`
	Ports     []uint16 `json:"ports,omitempty"` // a flow's, with its two endpoints in the same order
	Addresses []string `json:"addresses,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
}

// Expect is a finding the capture must produce, or (in NotFindings, with Why) must not.
type Expect struct {
	Kind    string  `json:"kind"`
	Subject Subject `json:"subject"`
	From    string  `json:"from,omitempty"`
	To      string  `json:"to,omitempty"`
	Proto   string  `json:"proto,omitempty"` // spike.protocol's protocol
	Rule    string  `json:"rule,omitempty"`  // watch's rule name
	Why     string  `json:"why,omitempty"`
	Cross   bool    `json:"cross,omitempty"` // a cross-trigger of another case's positive
}

// Rule is a watch rule the test passes to detection.
type Rule struct {
	Name   string `json:"name"`
	Filter string `json:"filter"`
	Grade  string `json:"grade"`
}

// Capture is a generated case capture.
type Capture struct {
	Family      string   `json:"family"`
	Findings    []Expect `json:"findings"`
	NotFindings []Expect `json:"notFindings"`
	Rules       []Rule   `json:"rules,omitempty"`
	// TableCap, if not 0, is the cap on endpoints, conversations and flows to open the capture
	// with (the engine's test hook), so that a few thousand flows fill the table.
	TableCap int      `json:"tableCap,omitempty"`
	Packets  []Packet `json:"-"`
}

// families maps a family to its builder.
var families = map[string]func(b *builder){
	"scan":               scanFamily,
	"conn":               connFamily,
	"outlier":            outlierFamily,
	"pattern":            patternFamily,
	"pattern.long-lived": longLivedFamily,
	"header":             headerFamily,
	"watch":              watchFamily,
	"icmp-msg":           icmpFamily,
	"health":             healthFamily,
	"spike":              spikeFamily,
	"mac":                macFamily,
	"mac.arp-only":       arpOnlyFamily,

	"context.gap":               gapFamily,
	"context.one-way":           oneWayFamily,
	"context.one-way.near":      oneWayNearFamily,
	"context.out-of-order":      outOfOrderFamily(50, true),
	"context.out-of-order.near": outOfOrderFamily(1, false),
	"context.repeats":           repeatsFamily,
	"context.repeats.near":      repeatsNearFamily,
	"context.table-full":        tableFullFamily(2000),
	"context.table-full.near":   tableFullFamily(1000),
}

// Families lists the families in name order.
func Families() []string {
	var out []string
	for f := range families {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Generate builds a family's capture.
func Generate(family string, seed uint64) (*Capture, error) {
	fn, ok := families[family]
	if !ok {
		return nil, fmt.Errorf("pmgen: no case family %q", family)
	}
	b := newBuilder(seed)
	b.c.Family = family
	fn(b)
	return b.finish(), nil
}

// PacketWriter is what Write writes to: pcapgo's writers.
type PacketWriter interface {
	WritePacket(ci gopacket.CaptureInfo, data []byte) error
}

// Write writes the capture's packets, Epoch first.
func (c *Capture) Write(w PacketWriter) error {
	for _, p := range c.Packets {
		ci := gopacket.CaptureInfo{Timestamp: Epoch.Add(p.At), CaptureLength: len(p.Data), Length: p.Wire}
		if err := w.WritePacket(ci, p.Data); err != nil {
			return err
		}
	}
	return nil
}

// builder is a capture being built: packets in any order, sorted (stably) at the end.
type builder struct {
	c    *Capture
	seed uint64
	ids  map[netip.Addr]uint16   // each IPv4 source's next identification
	post func([]Packet) []Packet // a transform of the sorted packets (the context kinds)
}

func newBuilder(seed uint64) *builder {
	return &builder{c: &Capture{}, seed: seed, ids: map[netip.Addr]uint16{}}
}

// rand returns a random source of its own for one actor, so changing one case moves no other.
func (b *builder) rand(actor string) *rand.Rand {
	var h uint64 = 14695981039346656037
	for i := range len(actor) {
		h = (h ^ uint64(actor[i])) * 1099511628211
	}
	return rand.New(rand.NewPCG(b.seed, h))
}

func (b *builder) finish() *Capture {
	p := b.c.Packets
	slices.SortStableFunc(p, func(x, y Packet) int { return int(min(max(x.At-y.At, -1), 1)) })
	if len(p) > 0 {
		t0 := p[0].At
		for i := range p {
			p[i].At -= t0
		}
	}
	if b.post != nil {
		p = b.post(p)
	}
	b.c.Packets = p
	return b.c
}

func (b *builder) want(e Expect)    { b.c.Findings = append(b.c.Findings, e) }
func (b *builder) wantNot(e Expect) { b.c.NotFindings = append(b.c.NotFindings, e) }

// eps is a subject of endpoints.
func eps(addrs ...netip.Addr) Subject {
	s := Subject{}
	for _, a := range addrs {
		s.Endpoints = append(s.Endpoints, a.String())
	}
	return s
}

// dur formats an offset for the manifest.
func dur(d time.Duration) string { return d.String() }

// snap is the case captures' snap length: every header fits, payloads are zeros anyway, and the
// captures stay small (the wire length is kept).
const snap = 160

// add appends a frame.
func (b *builder) add(at time.Duration, frame []byte) {
	b.c.Packets = append(b.c.Packets, Packet{At: at, Data: frame[:min(len(frame), snap)], Wire: len(frame)})
}

// mac is a host's MAC, made from its address.
func mac(a netip.Addr) [6]byte {
	s := a.As16()
	return [6]byte{0x02, s[11] ^ s[12], s[13], s[14], s[15], s[10]}
}

// ethernet starts a frame from src to dst MACs.
func ethernet(src, dst [6]byte, ethType uint16, vlan uint16) []byte {
	f := make([]byte, 0, 1600)
	f = append(append(f, dst[:]...), src[:]...)
	if vlan != 0 {
		f = binary.BigEndian.AppendUint16(f, 0x8100)
		f = binary.BigEndian.AppendUint16(f, vlan)
	}
	return binary.BigEndian.AppendUint16(f, ethType)
}

// ipOpts are the IP header's choices beyond the addresses.
type ipOpts struct {
	ttl     byte   // 0: 64
	fragOff uint16 // in 8-byte units
	more    bool   // more fragments
}

// ip appends an IP packet carrying body as protocol proto.
func (b *builder) ip(at time.Duration, src, dst netip.Addr, proto byte, body []byte, o ipOpts) {
	ttl := o.ttl
	if ttl == 0 {
		ttl = 64
	}
	if src.Is4() {
		f := ethernet(mac(src), mac(dst), 0x0800, 0)
		h := make([]byte, 20)
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(body)))
		id := b.ids[src] + 1
		b.ids[src] = id
		binary.BigEndian.PutUint16(h[4:6], id)
		fo := o.fragOff
		if o.more {
			fo |= 0x2000
		}
		binary.BigEndian.PutUint16(h[6:8], fo)
		h[8], h[9] = ttl, proto
		s, d := src.As4(), dst.As4()
		copy(h[12:16], s[:])
		copy(h[16:20], d[:])
		binary.BigEndian.PutUint16(h[10:12], checksum(h))
		b.add(at, append(append(f, h...), body...))
		return
	}
	f := ethernet(mac(src), mac(dst), 0x86dd, 0)
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body)))
	h[6], h[7] = proto, ttl
	s, d := src.As16(), dst.As16()
	copy(h[8:24], s[:])
	copy(h[24:40], d[:])
	b.add(at, append(append(f, h...), body...))
}

func checksum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		s += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// raw sends an IP packet of protocol proto with n zero bytes.
func (b *builder) raw(at time.Duration, src, dst netip.Addr, proto byte, n int) {
	b.ip(at, src, dst, proto, make([]byte, n), ipOpts{})
}

// arp sends an Ethernet/IPv4 ARP message (op 1 request, 2 reply) from MAC m for spa about tpa,
// in a VLAN if vlan > 0.
func (b *builder) arp(at time.Duration, vlan uint16, op uint16, m [6]byte, spa, tpa netip.Addr) {
	dst := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	f := ethernet(m, dst, 0x0806, vlan)
	body := make([]byte, 28)
	binary.BigEndian.PutUint16(body[0:2], 1)
	binary.BigEndian.PutUint16(body[2:4], 0x0800)
	body[4], body[5] = 6, 4
	binary.BigEndian.PutUint16(body[6:8], op)
	copy(body[8:14], m[:])
	s, t := spa.As4(), tpa.As4()
	copy(body[14:18], s[:])
	copy(body[24:28], t[:])
	b.add(at, append(f, body...))
}

// nd sends a neighbour solicitation (135, with a source link-layer option) or advertisement
// (136, with a target one, flags the R, S, O byte) carrying MAC m, hop limit 255.
func (b *builder) nd(at time.Duration, typ byte, src, dst, target netip.Addr, flags byte, m [6]byte) {
	body := make([]byte, 24, 32)
	body[0], body[4] = typ, flags
	t := target.As16()
	copy(body[8:24], t[:])
	opt := byte(1)
	if typ == 136 {
		opt = 2
	}
	body = append(append(body, opt, 1), m[:]...)
	b.ip(at, src, dst, 58, body, ipOpts{ttl: 255})
}

// routerAdv sends an ICMPv6 router advertisement from src to all nodes.
func (b *builder) routerAdv(at time.Duration, src netip.Addr) {
	body := make([]byte, 16)
	body[0], body[4] = 134, 64
	binary.BigEndian.PutUint16(body[6:8], 1800)
	b.ip(at, src, netip.MustParseAddr("ff02::1"), 58, body, ipOpts{ttl: 255})
}

// fragment sends one IPv4 fragment of a UDP datagram: at offset off bytes (a multiple of 8),
// n bytes of it, more if more follow. The first carries the UDP header.
func (b *builder) fragment(at time.Duration, src, dst netip.Addr, off, n int, more bool) {
	body := make([]byte, n)
	if off == 0 && n >= 8 {
		binary.BigEndian.PutUint16(body[0:2], 5000)
		binary.BigEndian.PutUint16(body[2:4], 5001)
	}
	b.ip(at, src, dst, 17, body, ipOpts{fragOff: uint16(off / 8), more: more})
}

// TCP flags.
const (
	fin = 0x01
	syn = 0x02
	rst = 0x04
	psh = 0x08
	ack = 0x10
	urg = 0x20
)

// seg is one TCP segment.
type seg struct {
	src, dst netip.Addr
	sp, dp   uint16
	flags    byte
	seq, ack uint32
	win      uint16
	payload  int
	ttl      byte
}

func (b *builder) tcp(at time.Duration, s seg) {
	h := make([]byte, 20, 20+s.payload)
	binary.BigEndian.PutUint16(h[0:2], s.sp)
	binary.BigEndian.PutUint16(h[2:4], s.dp)
	binary.BigEndian.PutUint32(h[4:8], s.seq)
	binary.BigEndian.PutUint32(h[8:12], s.ack)
	h[12], h[13] = 5<<4, s.flags
	binary.BigEndian.PutUint16(h[14:16], s.win)
	b.ip(at, s.src, s.dst, 6, append(h, make([]byte, s.payload)...), ipOpts{ttl: s.ttl})
}

func (b *builder) udp(at time.Duration, src, dst netip.Addr, sp, dp uint16, payload int) {
	h := make([]byte, 8, 8+payload)
	binary.BigEndian.PutUint16(h[0:2], sp)
	binary.BigEndian.PutUint16(h[2:4], dp)
	binary.BigEndian.PutUint16(h[4:6], uint16(8+payload))
	b.ip(at, src, dst, 17, append(h, make([]byte, payload)...), ipOpts{})
}

// icmp sends an ICMP (IPv4) or ICMPv6 message with a body of n bytes.
func (b *builder) icmp(at time.Duration, src, dst netip.Addr, typ, code byte, n int) {
	body := make([]byte, 8+n)
	body[0], body[1] = typ, code
	proto := byte(1)
	if src.Is6() {
		proto = 58
	}
	b.ip(at, src, dst, proto, body, ipOpts{})
}

// Echo request and reply types.
func echo(v6, reply bool) byte {
	switch {
	case v6 && reply:
		return 129
	case v6:
		return 128
	case reply:
		return 0
	}
	return 8
}

// window is the receive window every ordinary segment advertises.
const window = 64240

// conn is a TCP connection between a client and a server, keeping sequence numbers.
type conn struct {
	b          *builder
	c, s       netip.Addr
	cp, sp     uint16
	cseq, sseq uint32
	ttlC, ttlS byte
	rtt        time.Duration
	gap        time.Duration // between data segments; 0: 100 µs
	ackEvery   int           // data segments a receiver's ACK covers; 0: 2
}

func (b *builder) conn(r *rand.Rand, c, s netip.Addr, cp, sp uint16) *conn {
	return &conn{b: b, c: c, s: s, cp: cp, sp: sp, cseq: r.Uint32(), sseq: r.Uint32(), rtt: time.Duration(1+r.IntN(20)) * time.Millisecond}
}

func (k *conn) seg(at time.Duration, fromClient bool, flags byte, payload int) {
	s := seg{src: k.c, dst: k.s, sp: k.cp, dp: k.sp, flags: flags, seq: k.cseq, ack: k.sseq, win: window, payload: payload, ttl: k.ttlC}
	if !fromClient {
		s = seg{src: k.s, dst: k.c, sp: k.sp, dp: k.cp, flags: flags, seq: k.sseq, ack: k.cseq, win: window, payload: payload, ttl: k.ttlS}
	}
	if flags&ack == 0 {
		s.ack = 0
	}
	k.b.tcp(at, s)
	n := uint32(payload)
	if flags&(syn|fin) != 0 {
		n++
	}
	if fromClient {
		k.cseq += n
	} else {
		k.sseq += n
	}
}

// open is the handshake; it returns the time after it.
func (k *conn) open(at time.Duration) time.Duration {
	k.seg(at, true, syn, 0)
	k.seg(at+k.rtt/2, false, syn|ack, 0)
	k.seg(at+k.rtt, true, ack, 0)
	return at + k.rtt
}

// exchange sends a request of req bytes and a reply of rep bytes (in segments of at most 1,448),
// each acknowledged; it returns the time after it.
func (k *conn) exchange(at time.Duration, req, rep int) time.Duration {
	at = k.data(at, true, req)
	return k.data(at, false, rep)
}

func (k *conn) data(at time.Duration, fromClient bool, n int) time.Duration {
	for i := 1; n > 0; i++ {
		m := min(n, 1448)
		at += max(k.gap, 100*time.Microsecond)
		k.seg(at, fromClient, psh|ack, m)
		n -= m
		if n == 0 || i%max(k.ackEvery, 2) == 0 { // an ACK every second segment (or ackEvery), and after the last
			k.seg(at+k.rtt/2, !fromClient, ack, 0)
		}
	}
	return at + k.rtt
}

// close is FIN from the client, FIN from the server, the last ACK; it returns the time after it.
func (k *conn) close(at time.Duration) time.Duration {
	k.seg(at, true, fin|ack, 0)
	k.seg(at+k.rtt/2, false, fin|ack, 0)
	k.seg(at+k.rtt, true, ack, 0)
	return at + k.rtt
}

// Hosts of the background.
var (
	dnsServer  = netip.MustParseAddr("10.0.0.2")
	webServers = []netip.Addr{netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")}
	fileServer = netip.MustParseAddr("10.0.0.5")
)

// client is the background's client i (from 0): 10.0.1.(i+2).
func client(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 2)}) }

// background writes dur of ordinary traffic among clients and the servers: DNS lookups, web
// and file sessions with handshakes and closes, at about rate sessions a second. Every
// connection completes, every query is answered, nobody scans, floods or repeats itself, and
// each client keeps to the servers it uses. The first packet is at 0.
func (b *builder) background(dur time.Duration, clients int, rate float64) {
	r := b.rand("background")
	at := time.Duration(0)
	ports := make([]int, clients) // each client's next source port: no 5-tuple used twice
	for at < dur {
		ci := r.IntN(clients)
		c := client(ci)
		sport := uint16(49152 + (ci*251+ports[ci])%16000)
		ports[ci]++
		switch roll := r.Float64(); {
		case roll < 0.4:
			b.udp(at, c, dnsServer, sport, 53, 30+r.IntN(30))
			b.udp(at+time.Duration(1+r.IntN(5))*time.Millisecond, dnsServer, c, 53, sport, 60+r.IntN(150))
		case roll < 0.85:
			k := b.conn(r, c, webServers[ci%2], sport, 443)
			t := k.open(at)
			for range 1 + r.IntN(4) {
				t = k.exchange(t+time.Duration(r.IntN(50))*time.Millisecond, 200+r.IntN(600), 500+r.IntN(6000))
			}
			k.close(t + time.Duration(r.IntN(100))*time.Millisecond)
		default:
			k := b.conn(r, c, fileServer, sport, 445)
			t := k.open(at)
			for range 2 + r.IntN(4) {
				t = k.exchange(t+time.Duration(r.IntN(20))*time.Millisecond, 100+r.IntN(300), 1000+r.IntN(8000))
			}
			k.close(t + time.Duration(r.IntN(200))*time.Millisecond)
		}
		at += time.Duration(r.ExpFloat64() / rate * float64(time.Second))
	}
}

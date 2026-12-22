package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func ipv4(proto byte, l4 []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+len(l4)))
	h[9] = proto
	copy(h[12:16], []byte{192, 0, 2, 1})
	copy(h[16:20], []byte{192, 0, 2, 2})
	return append(h, l4...)
}

func ipv6(next byte, rest []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(rest)))
	h[6] = next
	h[23], h[39] = 1, 2
	return append(h, rest...)
}

func ports(sport, dport uint16, n int) []byte {
	b := make([]byte, n)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	if n >= 20 {
		b[12] = 5 << 4
	}
	return b
}

func eth(ethType uint16, payload []byte) []byte {
	b := make([]byte, 12, 14+len(payload))
	b = binary.BigEndian.AppendUint16(b, ethType)
	return append(b, payload...)
}

func TestDecode(t *testing.T) {
	v4a, v4b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	v6a, v6b := netip.MustParseAddr("::1"), netip.MustParseAddr("::2")
	tcp4 := ipv4(6, ports(1234, 443, 20))
	vlan := append([]byte{0, 1, 0x08, 0x00}, tcp4...)
	frag := ipv4(6, []byte{1, 2})
	binary.BigEndian.PutUint16(frag[6:8], 100) // later fragment: no transport header
	hop := append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, ports(53, 5353, 8)...)
	tests := []struct {
		name string
		link int
		data []byte
		want decoded
	}{
		{"ethernet ipv4 tcp", linkEthernet, eth(0x0800, tcp4), decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6, sport: 1234, dport: 443}},
		{"vlan tagged", linkEthernet, eth(0x8100, vlan), decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6, sport: 1234, dport: 443}},
		{"ethernet ipv6 udp via hop-by-hop", linkEthernet, eth(0x86dd, ipv6(0, hop)), decoded{src: v6a, dst: v6b, proto: ProtoUDP, ipProto: 17, sport: 53, dport: 5353}},
		{"icmpv6", linkEthernet, eth(0x86dd, ipv6(58, []byte{128, 0, 0, 0})), decoded{src: v6a, dst: v6b, proto: ProtoICMP, ipProto: 58}},
		{"later fragment", linkEthernet, eth(0x0800, frag), decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6}},
		{"arp is non-IP", linkEthernet, eth(0x0806, make([]byte, 28)), decoded{nonIP: true}},
		{"null little-endian", linkNull, append([]byte{2, 0, 0, 0}, tcp4...), decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6, sport: 1234, dport: 443}},
		{"loop big-endian ipv6", linkLoop, append([]byte{0, 0, 0, 30}, ipv6(17, ports(1, 2, 8))...), decoded{src: v6a, dst: v6b, proto: ProtoUDP, ipProto: 17, sport: 1, dport: 2}},
		{"raw ip", linkRaw, tcp4, decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6, sport: 1234, dport: 443}},
		{"linux sll", linkLinuxSLL, append(append(make([]byte, 14), 0x08, 0x00), tcp4...), decoded{src: v4a, dst: v4b, proto: ProtoTCP, ipProto: 6, sport: 1234, dport: 443}},
		{"short ethernet", linkEthernet, make([]byte, 10), decoded{bad: MalformedTruncatedLink}},
		{"short ipv4", linkEthernet, eth(0x0800, tcp4[:12]), decoded{bad: MalformedTruncatedIP}},
		{"ihl too small", linkEthernet, eth(0x0800, append([]byte{0x44}, tcp4[1:]...)), decoded{bad: MalformedBadIPHeader}},
		{"short tcp", linkEthernet, eth(0x0800, ipv4(6, ports(1, 2, 8))), decoded{bad: MalformedTruncatedTransport}},
		{"short udp", linkEthernet, eth(0x0800, ipv4(17, ports(1, 2, 4))), decoded{bad: MalformedTruncatedTransport}},
		{"unknown link", 147, tcp4, decoded{bad: MalformedUnsupportedLink}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := core(decode(tt.link, tt.data)); got != tt.want {
				t.Errorf("decode = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// core is d without the header fields TestDecodeHeaderFields checks.
func core(d decoded) decoded {
	return decoded{src: d.src, dst: d.dst, sport: d.sport, dport: d.dport, proto: d.proto, ipProto: d.ipProto, nonIP: d.nonIP, bad: d.bad}
}

// tcpSeg is a TCP header with these fields and n bytes of payload.
func tcpSeg(seq, ack uint32, flags byte, win uint16, n int) []byte {
	b := ports(1234, 443, 20+n)
	binary.BigEndian.PutUint32(b[4:8], seq)
	binary.BigEndian.PutUint32(b[8:12], ack)
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:16], win)
	return b
}

func TestDecodeHeaderFields(t *testing.T) {
	type fields struct {
		ttl                uint8
		ipID               uint16
		ipLen              int
		frag, laterFrag    bool
		tcpFlags           uint8
		tcpHdr             int
		seq, ack           uint32
		win                uint16
		icmpType, icmpCode uint8
		hasICMP            bool
	}
	get := func(d decoded) fields {
		return fields{d.ttl, d.ipID, d.ipLen, d.frag, d.laterFrag, d.tcpFlags, d.tcpHdr, d.seq, d.ack, d.win, d.icmpType, d.icmpCode, d.hasICMP}
	}
	ttl := func(b []byte, v byte) []byte { b[8] = v; return b }
	tcp := ttl(ipv4(6, tcpSeg(1000, 2000, 0x18, 512, 10)), 57)
	binary.BigEndian.PutUint16(tcp[4:6], 0xbeef)
	snapped := tcp[:20+20+4] // a snap length cut the payload: the IP header still says 30
	first := ipv4(17, ports(1, 2, 8))
	binary.BigEndian.PutUint16(first[6:8], 0x2000) // more fragments, offset 0
	later := ipv4(6, []byte{1, 2})
	binary.BigEndian.PutUint16(later[6:8], 100)
	padded := append(ipv4(6, tcpSeg(1, 0, 0x02, 0, 0)), 0, 0, 0, 0, 0, 0) // Ethernet padding
	v6tcp := ipv6(6, tcpSeg(7, 8, 0x10, 0, 0))
	v6tcp[7] = 64
	v6hop := ipv6(0, append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, tcpSeg(7, 8, 0x10, 0, 3)...))
	jumbo := ipv6(6, tcpSeg(7, 8, 0x10, 0, 5))
	binary.BigEndian.PutUint16(jumbo[4:6], 0)
	v6later := ipv6(44, append([]byte{6, 0, 0, 8, 0, 0, 0, 0}, 1, 2, 3))
	tests := []struct {
		name string
		data []byte
		want fields
	}{
		{"tcp", tcp, fields{ttl: 57, ipID: 0xbeef, ipLen: 30, tcpFlags: 0x18, tcpHdr: 20, seq: 1000, ack: 2000, win: 512}},
		{"tcp, payload cut by the snap length", snapped, fields{ttl: 57, ipID: 0xbeef, ipLen: 30, tcpFlags: 0x18, tcpHdr: 20, seq: 1000, ack: 2000, win: 512}},
		{"padded frame: length from the IP header", padded, fields{ipLen: 20, tcpFlags: 0x02, tcpHdr: 20, seq: 1}},
		{"first fragment", first, fields{ipLen: 8, frag: true}},
		{"later fragment", later, fields{ipLen: 2, frag: true, laterFrag: true}},
		{"icmp echo", ipv4(1, []byte{8, 0, 0, 0}), fields{ipLen: 4, icmpType: 8, hasICMP: true}},
		{"icmp port unreachable", ipv4(1, []byte{3, 3}), fields{ipLen: 2, icmpType: 3, icmpCode: 3, hasICMP: true}},
		{"icmp, 1 byte: indexed, no type", ipv4(1, []byte{8}), fields{ipLen: 1}},
		{"icmpv6", ipv6(58, []byte{135, 0, 0, 0}), fields{ipLen: 4, icmpType: 135, hasICMP: true}},
		{"ipv6 tcp", v6tcp, fields{ttl: 64, ipLen: 20, tcpFlags: 0x10, tcpHdr: 20, seq: 7, ack: 8}},
		{"ipv6 after hop-by-hop", v6hop, fields{ipLen: 23, tcpFlags: 0x10, tcpHdr: 20, seq: 7, ack: 8}},
		{"ipv6 jumbogram: what was captured", jumbo, fields{ipLen: 25, tcpFlags: 0x10, tcpHdr: 20, seq: 7, ack: 8}},
		{"ipv6 later fragment", v6later, fields{ipLen: 3, frag: true, laterFrag: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decode(linkRaw, tt.data)
			if d.bad != MalformedNone || !d.src.IsValid() {
				t.Fatalf("not decoded: %+v", d)
			}
			if got := get(d); got != tt.want {
				t.Errorf("fields %+v, want %+v", got, tt.want)
			}
		})
	}
	// A length of 0 in the IP header (segmentation offload, a jumbogram) means the length on the
	// wire, not what a snap length left of it (#64).
	zero := func(b []byte, at int) []byte { b[at], b[at+1] = 0, 0; return b }
	for _, tt := range []struct {
		name string
		link int
		data []byte
	}{
		{"ipv4", linkRaw, zero(ipv4(6, tcpSeg(7, 8, 0x18, 9, 30)), 2)},
		{"ipv4 over ethernet", linkEthernet, eth(0x0800, zero(ipv4(6, tcpSeg(7, 8, 0x18, 9, 30)), 2))},
		{"ipv6", linkRaw, zero(ipv6(6, tcpSeg(7, 8, 0x18, 9, 30)), 4)},
	} {
		var d decoded
		decodeTo(&d, tt.link, tt.data, len(tt.data)+2970)
		if d.bad != MalformedNone || d.ipLen != 20+3000 || d.tcpHdr != 20 || d.seq != 7 {
			t.Errorf("%s with length 0: %+v, want 3,020 transport bytes", tt.name, d)
		}
	}
	if d := decode(linkRaw, append([]byte{0x45, 0, 0, 19}, make([]byte, 40)...)); d.bad != MalformedBadIPHeader {
		t.Errorf("ipv4 with a total length of 19: %+v, want a bad IP header", d)
	}
	// decodeTo overwrites everything: a TCP frame's fields don't leak into the next frame.
	var d decoded
	decodeTo(&d, linkRaw, tcp, len(tcp))
	decodeTo(&d, linkRaw, ipv4(17, ports(1, 2, 8)), 28)
	if d.tcpFlags != 0 || d.seq != 0 || d.ttl != 0 || d.tcpHdr != 0 || d.ipID != 0 {
		t.Errorf("reused decoded kept TCP fields: %+v", d)
	}
}

func TestDecodeAllocatesNothing(t *testing.T) {
	frame := eth(0x86dd, ipv6(6, ports(1, 2, 20)))
	if n := testing.AllocsPerRun(100, func() { decode(linkEthernet, frame) }); n != 0 {
		t.Fatalf("allocs = %v, want 0", n)
	}
}

// FuzzDecode: any bytes on any supported link type decode without panic, and a frame is
// exactly one of IP, non-IP or malformed (D25).
func FuzzDecode(f *testing.F) {
	f.Add(linkEthernet, eth(0x0800, ipv4(6, ports(1, 2, 20))))
	f.Add(linkEthernet, eth(0x86dd, ipv6(44, append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, ports(1, 2, 20)...))))
	f.Add(linkNull, []byte{2, 0, 0, 0, 0x45})
	f.Add(linkLinuxSLL2, make([]byte, 24))
	f.Add(linkEthernet, tagged(eth(0x0806, arpBody(1, 5, 1, 1)), 3))
	f.Add(linkEthernet, eth(0x86dd, ndMsg(136, 0x20, 2, 2, 2, 8)))
	f.Add(linkRaw, ndMsg(135, 0, 1, 2, 1, 7))
	f.Fuzz(func(t *testing.T, link int, data []byte) {
		d := decode(link, data)
		ip := d.src.IsValid()
		if (ip && (d.nonIP || d.bad != MalformedNone)) || (!ip && !d.nonIP && d.bad == MalformedNone) {
			t.Fatalf("decode = %+v: not exactly one of IP, non-IP, malformed", d)
		}
		// The header fields agree with the protocol (D196).
		if d.ipLen < 0 || (d.laterFrag && !d.frag) ||
			(d.laterFrag && (d.sport != 0 || d.dport != 0 || d.tcpFlags != 0 || d.hasICMP)) ||
			(d.hasICMP && d.proto != ProtoICMP) || (d.ipID != 0 && !d.src.Is4()) ||
			(d.proto != ProtoTCP && (d.tcpFlags != 0 || d.tcpHdr != 0 || d.seq != 0)) ||
			(d.proto == ProtoTCP && !d.laterFrag && ip && d.tcpHdr < 20) {
			t.Fatalf("decode = %+v: header fields disagree", d)
		}
		// A MAC message is ARP in a non-IP frame or neighbour discovery in an ICMPv6 packet.
		arpMsg := d.macMsg == msgARPRequest || d.macMsg == msgARPReply
		ndMsg := d.macMsg == msgSolicit || d.macMsg == msgAdvert
		if d.vlan > 0x0fff || d.macMsg > msgAdvert || (arpMsg && !d.nonIP) ||
			(ndMsg && (d.proto != ProtoICMP || !d.src.Is6() || d.ttl != 255 || d.frag)) ||
			(d.macMsg == msgNone && (d.macAddr.IsValid() || d.macTarget.IsValid() || d.mac != [6]byte{} || d.gratuitous)) ||
			(d.gratuitous && !d.macAddr.IsValid()) || (d.macMsg != msgNone && !d.macTarget.IsValid()) {
			t.Fatalf("decode = %+v: MAC fields disagree", d)
		}
	})
}

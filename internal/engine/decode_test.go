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
			if got := decode(tt.link, tt.data); got != tt.want {
				t.Errorf("decode = %+v, want %+v", got, tt.want)
			}
		})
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
	f.Fuzz(func(t *testing.T, link int, data []byte) {
		d := decode(link, data)
		ip := d.src.IsValid()
		if (ip && (d.nonIP || d.bad != MalformedNone)) || (!ip && !d.nonIP && d.bad == MalformedNone) {
			t.Fatalf("decode = %+v: not exactly one of IP, non-IP, malformed", d)
		}
	})
}

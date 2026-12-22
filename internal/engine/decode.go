package engine

import (
	"encoding/binary"
	"net/netip"
)

// Link types this decoder understands (values from the tcpdump LINKTYPE registry).
const (
	linkNull      = 0
	linkEthernet  = 1
	linkRaw       = 101
	linkLoop      = 108
	linkLinuxSLL  = 113
	linkIPv4      = 228
	linkIPv6      = 229
	linkLinuxSLL2 = 276
)

// Proto is a packet's transport protocol, as far as PulseMap tells them apart.
type Proto uint8

const (
	ProtoOther Proto = iota
	ProtoTCP
	ProtoUDP
	ProtoICMP // ICMP and ICMPv6
)

func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoICMP:
		return "icmp"
	}
	return "other"
}

// Malformed says why a packet was skipped. Malformed packets are counted, never indexed (D25).
type Malformed uint8

const (
	MalformedNone Malformed = iota
	MalformedTruncatedLink
	MalformedTruncatedIP
	MalformedBadIPHeader
	MalformedTruncatedTransport
	MalformedUnsupportedLink
	MalformedTimestamp // missing, or outside what time.Duration offsets can hold (1970–2262)
	MalformedBlock     // a pcapng block the reader skipped
	numMalformed
)

var malformedNames = [numMalformed]string{"", "truncated-link", "truncated-ip", "bad-ip-header", "truncated-transport", "unsupported-link", "bad-timestamp", "damaged-block"}

func (m Malformed) String() string { return malformedNames[m] }

// decoded is what the engine keeps from one frame.
type decoded struct {
	src, dst     netip.Addr
	sport, dport uint16
	proto        Proto
	ipProto      uint8 // the IP protocol number (D31)
	nonIP        bool  // a well-formed frame that carries no IP (ARP, LLDP, ...): counted, not drawn (D12)
	bad          Malformed
	// For the per-flow fields and TCP health (D148(3), D196).
	ttl       uint8  // IPv4 TTL or IPv6 hop limit
	ipID      uint16 // IPv4 identification; 0 for IPv6
	ipLen     int    // transport bytes per the IP header, not the captured bytes (a snap length cuts those)
	frag      bool   // a fragment, first or later
	laterFrag bool   // a later fragment: no transport header
	tcpFlags  uint8
	tcpHdr    int // the TCP header's length in bytes
	seq, ack  uint32
	win       uint16
	icmpType  uint8
	icmpCode  uint8
	hasICMP   bool // icmpType and icmpCode were read (not a later fragment, at least 2 bytes)
	// For the MAC table (D148(7), D191(7)): an ARP message, or a neighbour solicitation or
	// advertisement, read from its body only, never from the link layer's addresses (M1).
	vlan       uint16     // the outer VLAN ID, 0 for none (M5)
	macMsg     uint8      // msgNone, msgARPRequest, msgARPReply, msgSolicit, msgAdvert
	mac        [6]byte    // the sender's MAC: ARP's sender, NS's source or NA's target link-layer option
	macAddr    netip.Addr // the address bound to mac; invalid for none (an ARP probe, an NS from ::)
	macTarget  netip.Addr // the address asked for (ARP's target, NS's target) or announced (NA's)
	gratuitous bool       // ARP with sender address = target address; an NA without the solicited flag
}

// MAC messages.
const (
	msgNone = iota
	msgARPRequest
	msgARPReply
	msgSolicit // an IPv6 neighbour solicitation
	msgAdvert  // an IPv6 neighbour advertisement
)

// decode reads addresses, protocol and ports from one frame of the given link type.
// It never panics and never allocates; every length comes from data and is checked.
func decode(link int, data []byte) (d decoded) {
	decodeTo(&d, link, data, len(data))
	return d
}

// decodeTo is decode into o, which it overwrites whole: the indexer reuses one decoded. wire is
// the frame's length on the wire, of which data may be only the start.
func decodeTo(o *decoded, link int, data []byte, wire int) {
	cut := max(wire-len(data), 0)
	var ethType, vlan uint16
	switch link {
	case linkEthernet:
		if len(data) < 14 {
			*o = decoded{bad: MalformedTruncatedLink}
			return
		}
		ethType = binary.BigEndian.Uint16(data[12:14])
		data = data[14:]
		for i := 0; i < 2 && (ethType == 0x8100 || ethType == 0x88a8); i++ { // up to two VLAN tags
			if len(data) < 4 {
				*o = decoded{bad: MalformedTruncatedLink}
				return
			}
			if i == 0 {
				vlan = binary.BigEndian.Uint16(data[0:2]) & 0x0fff
			}
			ethType = binary.BigEndian.Uint16(data[2:4])
			data = data[4:]
		}
	case linkNull, linkLoop:
		if len(data) < 4 {
			*o = decoded{bad: MalformedTruncatedLink}
			return
		}
		// The family is in host byte order for Null and big-endian for Loop; accept both.
		fam := binary.BigEndian.Uint32(data[:4])
		if fam > 0xffff {
			fam = binary.LittleEndian.Uint32(data[:4])
		}
		data = data[4:]
		switch fam {
		case 2:
			ethType = 0x0800
		case 10, 23, 24, 28, 30:
			ethType = 0x86dd
		}
	case linkRaw, linkIPv4, linkIPv6:
		if len(data) < 1 {
			*o = decoded{bad: MalformedTruncatedIP}
			return
		}
		switch data[0] >> 4 {
		case 4:
			ethType = 0x0800
		case 6:
			ethType = 0x86dd
		default:
			*o = decoded{bad: MalformedBadIPHeader}
			return
		}
	case linkLinuxSLL:
		if len(data) < 16 {
			*o = decoded{bad: MalformedTruncatedLink}
			return
		}
		ethType = binary.BigEndian.Uint16(data[14:16])
		data = data[16:]
	case linkLinuxSLL2:
		if len(data) < 20 {
			*o = decoded{bad: MalformedTruncatedLink}
			return
		}
		ethType = binary.BigEndian.Uint16(data[0:2])
		data = data[20:]
	default:
		*o = decoded{bad: MalformedUnsupportedLink}
		return
	}
	switch ethType {
	case 0x0800:
		decodeIPv4(o, data, cut)
	case 0x86dd:
		decodeIPv6(o, data, cut)
	case 0x0806:
		*o = decoded{nonIP: true}
		arp(o, data)
	default:
		*o = decoded{nonIP: true}
	}
	if o.bad == MalformedNone {
		o.vlan = vlan
	}
}

// arp reads an Ethernet/IPv4 ARP request or reply. Anything else, or a body cut short, gives no
// message; the frame stays non-IP (M7).
func arp(d *decoded, b []byte) {
	if len(b) < 28 || binary.BigEndian.Uint16(b[0:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != 0x0800 || b[4] != 6 || b[5] != 4 {
		return
	}
	switch binary.BigEndian.Uint16(b[6:8]) {
	case 1:
		d.macMsg = msgARPRequest
	case 2:
		d.macMsg = msgARPReply
	default:
		return
	}
	d.mac = [6]byte(b[8:14])
	spa, tpa := netip.AddrFrom4([4]byte(b[14:18])), netip.AddrFrom4([4]byte(b[24:28]))
	if !spa.IsUnspecified() {
		d.macAddr = spa
		d.gratuitous = spa == tpa
	}
	d.macTarget = tpa
}

// neighbour reads a neighbour solicitation or advertisement (RFC 4861) from the ICMPv6 body b:
// hop limit 255, code 0, not fragmented, and the link-layer option that names the sender's MAC
// (source for a solicitation, target for an advertisement). Without it, or with a body or option
// cut short, there is no message; the packet stays an ordinary ICMPv6 packet.
func neighbour(d *decoded, b []byte) {
	if d.ttl != 255 || d.frag || len(b) < 24 || b[1] != 0 {
		return
	}
	msg, want := uint8(msgSolicit), byte(1)
	switch b[0] {
	case 135:
	case 136:
		msg, want = msgAdvert, 2
	default:
		return
	}
	for o := b[24:]; len(o) >= 2; {
		n := int(o[1]) * 8
		if n == 0 || n > len(o) {
			return
		}
		if o[0] == want && n == 8 {
			d.macMsg, d.mac = msg, [6]byte(o[2:8])
			d.macTarget = netip.AddrFrom16([16]byte(b[8:24]))
			if msg == msgSolicit {
				if !d.src.IsUnspecified() {
					d.macAddr = d.src
				}
			} else {
				d.macAddr, d.gratuitous = d.macTarget, b[4]&0x40 == 0
			}
			return
		}
		o = o[n:]
	}
}

// decodeIPv4 reads an IPv4 packet that had cut more bytes on the wire than b holds. A total length
// of 0, as a sender's own capture holds with segmentation offload, means the length on the wire (#64).
func decodeIPv4(o *decoded, b []byte, cut int) {
	if len(b) < 20 {
		*o = decoded{bad: MalformedTruncatedIP}
		return
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total == 0 {
		total = max(len(b)+cut, ihl)
	}
	if b[0]>>4 != 4 || ihl < 20 || total < ihl {
		*o = decoded{bad: MalformedBadIPHeader}
		return
	}
	if len(b) < ihl {
		*o = decoded{bad: MalformedTruncatedIP}
		return
	}
	*o = decoded{
		src: netip.AddrFrom4([4]byte(b[12:16])),
		dst: netip.AddrFrom4([4]byte(b[16:20])),
	}
	fw := binary.BigEndian.Uint16(b[6:8])
	fragOffset := fw & 0x1fff
	o.ttl = b[8]
	o.ipID = binary.BigEndian.Uint16(b[4:6])
	o.frag = fragOffset != 0 || fw&0x2000 != 0
	o.ipLen = total - ihl
	transport(o, b[9], b[ihl:], fragOffset != 0)
}

func decodeIPv6(o *decoded, b []byte, cut int) {
	if len(b) < 40 {
		*o = decoded{bad: MalformedTruncatedIP}
		return
	}
	if b[0]>>4 != 6 {
		*o = decoded{bad: MalformedBadIPHeader}
		return
	}
	*o = decoded{
		src: netip.AddrFrom16([16]byte(b[8:24])),
		dst: netip.AddrFrom16([16]byte(b[24:40])),
		ttl: b[7],
	}
	next, rest := b[6], b[40:]
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	consumed := 0
	for i := 0; i < 8; i++ { // extension headers, bounded
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(rest) < 8 {
				*o = decoded{bad: MalformedTruncatedIP}
				return
			}
			n := (int(rest[1]) + 1) * 8
			if len(rest) < n {
				*o = decoded{bad: MalformedTruncatedIP}
				return
			}
			next, rest = rest[0], rest[n:]
			consumed += n
		case 44: // fragment
			if len(rest) < 8 {
				*o = decoded{bad: MalformedTruncatedIP}
				return
			}
			later := binary.BigEndian.Uint16(rest[2:4])>>3 != 0
			o.frag = true
			next, rest = rest[0], rest[8:]
			consumed += 8
			if later {
				o.ipLen = v6Len(plen, consumed, len(rest)+cut)
				transport(o, next, rest, true)
				return
			}
		case 51: // authentication header
			if len(rest) < 8 {
				*o = decoded{bad: MalformedTruncatedIP}
				return
			}
			n := (int(rest[1]) + 2) * 4
			if len(rest) < n {
				*o = decoded{bad: MalformedTruncatedIP}
				return
			}
			next, rest = rest[0], rest[n:]
			consumed += n
		default:
			o.ipLen = v6Len(plen, consumed, len(rest)+cut)
			transport(o, next, rest, false)
			return
		}
	}
	*o = decoded{bad: MalformedBadIPHeader}
}

// v6Len is the transport's length from an IPv6 payload length of plen with consumed bytes of
// extension headers; a payload length of 0 (a jumbogram, segmentation offload) gives onWire, what
// followed those headers on the wire.
func v6Len(plen, consumed, onWire int) int {
	if plen == 0 {
		return onWire
	}
	return max(plen-consumed, 0)
}

// transport fills in the protocol and, unless this is a later fragment, the ports, TCP header
// fields and ICMP type.
func transport(d *decoded, proto byte, b []byte, laterFragment bool) {
	d.ipProto = proto
	d.laterFrag = laterFragment
	switch proto {
	case 6:
		d.proto = ProtoTCP
		if laterFragment {
			return
		}
		if len(b) < 20 || int(b[12]>>4)*4 < 20 {
			*d = decoded{bad: MalformedTruncatedTransport}
			return
		}
	case 17:
		d.proto = ProtoUDP
		if laterFragment {
			return
		}
		if len(b) < 8 {
			*d = decoded{bad: MalformedTruncatedTransport}
			return
		}
	case 1, 58:
		d.proto = ProtoICMP
		if !laterFragment && len(b) >= 2 {
			d.icmpType, d.icmpCode, d.hasICMP = b[0], b[1], true
			if proto == 58 {
				neighbour(d, b[:min(len(b), max(d.ipLen, 0))])
			}
		}
		return
	default:
		return
	}
	d.sport = binary.BigEndian.Uint16(b[0:2])
	d.dport = binary.BigEndian.Uint16(b[2:4])
	if proto == 6 {
		d.seq = binary.BigEndian.Uint32(b[4:8])
		d.ack = binary.BigEndian.Uint32(b[8:12])
		d.tcpHdr = int(b[12]>>4) * 4
		d.tcpFlags = b[13]
		d.win = binary.BigEndian.Uint16(b[14:16])
	}
}

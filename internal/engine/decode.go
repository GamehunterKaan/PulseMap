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
}

// decode reads addresses, protocol and ports from one frame of the given link type.
// It never panics and never allocates; every length comes from data and is checked.
func decode(link int, data []byte) (d decoded) {
	decodeTo(&d, link, data)
	return d
}

// decodeTo is decode into o, which it overwrites whole: the indexer reuses one decoded.
func decodeTo(o *decoded, link int, data []byte) {
	var ethType uint16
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
		decodeIPv4(o, data)
		return
	case 0x86dd:
		decodeIPv6(o, data)
		return
	}
	*o = decoded{nonIP: true}
}

func decodeIPv4(o *decoded, b []byte) {
	if len(b) < 20 {
		*o = decoded{bad: MalformedTruncatedIP}
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if b[0]>>4 != 4 || ihl < 20 || int(binary.BigEndian.Uint16(b[2:4])) < ihl {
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
	o.ipLen = int(binary.BigEndian.Uint16(b[2:4])) - ihl
	transport(o, b[9], b[ihl:], fragOffset != 0)
}

func decodeIPv6(o *decoded, b []byte) {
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
				o.ipLen = v6Len(plen, consumed, rest)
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
			o.ipLen = v6Len(plen, consumed, rest)
			transport(o, next, rest, false)
			return
		}
	}
	*o = decoded{bad: MalformedBadIPHeader}
}

// v6Len is the transport's length from an IPv6 payload length of plen with consumed bytes of
// extension headers; a payload length of 0 (a jumbogram) gives what was captured.
func v6Len(plen, consumed int, rest []byte) int {
	if plen == 0 {
		return len(rest)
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

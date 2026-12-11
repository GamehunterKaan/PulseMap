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
}

// decode reads addresses, protocol and ports from one frame of the given link type.
// It never panics and never allocates; every length comes from data and is checked.
func decode(link int, data []byte) decoded {
	var ethType uint16
	switch link {
	case linkEthernet:
		if len(data) < 14 {
			return decoded{bad: MalformedTruncatedLink}
		}
		ethType = binary.BigEndian.Uint16(data[12:14])
		data = data[14:]
		for i := 0; i < 2 && (ethType == 0x8100 || ethType == 0x88a8); i++ { // up to two VLAN tags
			if len(data) < 4 {
				return decoded{bad: MalformedTruncatedLink}
			}
			ethType = binary.BigEndian.Uint16(data[2:4])
			data = data[4:]
		}
	case linkNull, linkLoop:
		if len(data) < 4 {
			return decoded{bad: MalformedTruncatedLink}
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
			return decoded{bad: MalformedTruncatedIP}
		}
		switch data[0] >> 4 {
		case 4:
			ethType = 0x0800
		case 6:
			ethType = 0x86dd
		default:
			return decoded{bad: MalformedBadIPHeader}
		}
	case linkLinuxSLL:
		if len(data) < 16 {
			return decoded{bad: MalformedTruncatedLink}
		}
		ethType = binary.BigEndian.Uint16(data[14:16])
		data = data[16:]
	case linkLinuxSLL2:
		if len(data) < 20 {
			return decoded{bad: MalformedTruncatedLink}
		}
		ethType = binary.BigEndian.Uint16(data[0:2])
		data = data[20:]
	default:
		return decoded{bad: MalformedUnsupportedLink}
	}
	switch ethType {
	case 0x0800:
		return decodeIPv4(data)
	case 0x86dd:
		return decodeIPv6(data)
	}
	return decoded{nonIP: true}
}

func decodeIPv4(b []byte) decoded {
	if len(b) < 20 {
		return decoded{bad: MalformedTruncatedIP}
	}
	ihl := int(b[0]&0x0f) * 4
	if b[0]>>4 != 4 || ihl < 20 || int(binary.BigEndian.Uint16(b[2:4])) < ihl {
		return decoded{bad: MalformedBadIPHeader}
	}
	if len(b) < ihl {
		return decoded{bad: MalformedTruncatedIP}
	}
	d := decoded{
		src: netip.AddrFrom4([4]byte(b[12:16])),
		dst: netip.AddrFrom4([4]byte(b[16:20])),
	}
	fragOffset := binary.BigEndian.Uint16(b[6:8]) & 0x1fff
	return transport(d, b[9], b[ihl:], fragOffset != 0)
}

func decodeIPv6(b []byte) decoded {
	if len(b) < 40 {
		return decoded{bad: MalformedTruncatedIP}
	}
	if b[0]>>4 != 6 {
		return decoded{bad: MalformedBadIPHeader}
	}
	d := decoded{
		src: netip.AddrFrom16([16]byte(b[8:24])),
		dst: netip.AddrFrom16([16]byte(b[24:40])),
	}
	next, rest := b[6], b[40:]
	for i := 0; i < 8; i++ { // extension headers, bounded
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(rest) < 8 {
				return decoded{bad: MalformedTruncatedIP}
			}
			n := (int(rest[1]) + 1) * 8
			if len(rest) < n {
				return decoded{bad: MalformedTruncatedIP}
			}
			next, rest = rest[0], rest[n:]
		case 44: // fragment
			if len(rest) < 8 {
				return decoded{bad: MalformedTruncatedIP}
			}
			later := binary.BigEndian.Uint16(rest[2:4])>>3 != 0
			next, rest = rest[0], rest[8:]
			if later {
				return transport(d, next, rest, true)
			}
		case 51: // authentication header
			if len(rest) < 8 {
				return decoded{bad: MalformedTruncatedIP}
			}
			n := (int(rest[1]) + 2) * 4
			if len(rest) < n {
				return decoded{bad: MalformedTruncatedIP}
			}
			next, rest = rest[0], rest[n:]
		default:
			return transport(d, next, rest, false)
		}
	}
	return decoded{bad: MalformedBadIPHeader}
}

// transport fills in the protocol and, unless this is a later fragment, the ports.
func transport(d decoded, proto byte, b []byte, laterFragment bool) decoded {
	d.ipProto = proto
	switch proto {
	case 6:
		d.proto = ProtoTCP
		if laterFragment {
			return d
		}
		if len(b) < 20 || int(b[12]>>4)*4 < 20 {
			return decoded{bad: MalformedTruncatedTransport}
		}
	case 17:
		d.proto = ProtoUDP
		if laterFragment {
			return d
		}
		if len(b) < 8 {
			return decoded{bad: MalformedTruncatedTransport}
		}
	case 1, 58:
		d.proto = ProtoICMP
		return d
	default:
		return d
	}
	d.sport = binary.BigEndian.Uint16(b[0:2])
	d.dport = binary.BigEndian.Uint16(b[2:4])
	return d
}

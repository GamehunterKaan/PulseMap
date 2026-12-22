package engine

import "time"

// Per-flow facts (D148(3), D196 §2.1): what kinds of packet each direction of a flow sent, its
// TTL range and, for TCP, its health counts. Kept by the indexer, in file order, never filtered.

// FlowFacts is one flow's facts, by direction: 0 sent by the flow's A (which sent its first
// packet), 1 by its B.
type FlowFacts struct {
	Dir    [2]DirFacts
	Health [2]Health
}

// DirFacts is what one direction of a flow sent.
type DirFacts struct {
	Seen                 uint16 // the Seen… bits: kinds of packet seen, decided per packet
	SYNs, RSTs           uint8  // SYN-without-ACK and RST packets; saturate at 255
	TTLMin, TTLMax       uint8  // IPv4 TTL or IPv6 hop limit; valid when this way has packets
	RSTTTLMin, RSTTTLMax uint8  // the same over the RST packets; valid when Seen has SeenRST
}

// Health is one direction of a TCP flow's health counts (D148(7), D191(3)); they saturate at
// 65,535. Resets are DirFacts.RSTs.
type Health struct {
	Resent     uint16 // segments with data, SYN or FIN ending at or before the highest seen: resent or out of order
	ZeroWindow uint16 // window 0, not SYN, FIN or RST
	DupACK     uint16 // no data, the same ACK and window as this way's previous ACK, the other way has data unacknowledged
}

// Seen bits. Their meaning depends on the flow's protocol; the fragment bits are the same for
// all. A packet sets every bit it meets; of SeenNull, SeenXmas, SeenSYNFIN, SeenOddNoACK and
// SeenFINNoACK at most one.
const (
	// TCP.
	SeenSYN      = 1 << 0  // SYN without ACK
	SeenSYNACK   = 1 << 1  // SYN and ACK
	SeenFIN      = 1 << 2  // FIN, with or without ACK
	SeenRST      = 1 << 3  // RST
	SeenACKOnly  = 1 << 4  // ACK alone, no data
	SeenData     = 1 << 5  // payload (from the IP length)
	SeenNull     = 1 << 6  // no flags (but perhaps ECE or CWR, which none of these look at)
	SeenXmas     = 1 << 7  // FIN, PSH and URG
	SeenSYNFIN   = 1 << 8  // SYN and FIN
	SeenOddNoACK = 1 << 9  // no ACK and none of the four above or SeenFINNoACK, SYN and RST excepted
	SeenFINNoACK = 1 << 12 // FIN without ACK (and not Xmas or SYN+FIN)

	// ICMP and ICMPv6, types mapped apart.
	SeenEchoRequest     = 1 << 0  // v4 8, v6 128
	SeenEchoReply       = 1 << 1  // v4 0, v6 129
	SeenPortUnreachable = 1 << 2  // v4 3 code 3, v6 1 code 4
	SeenUnreachable     = 1 << 3  // other v4 3, v6 1
	SeenTimeExceeded    = 1 << 4  // v4 11, v6 3
	SeenRedirect        = 1 << 5  // v4 5, v6 137
	SeenRouterAdvert    = 1 << 6  // v4 9, v6 134
	SeenRouterSolicit   = 1 << 7  // v4 10, v6 133
	SeenNeighborSolicit = 1 << 8  // v6 135
	SeenNeighborAdvert  = 1 << 9  // v6 136
	SeenParamProblem    = 1 << 10 // v4 12, v6 4
	SeenICMPOther       = 1 << 11 // any other type

	// Every protocol.
	SeenFragment      = 1 << 14 // a fragment, first or later
	SeenLaterFragment = 1 << 15 // a later fragment: no transport header, ports 0
)

const (
	seenTCPMask  = 1<<10 - 1 | SeenFINNoACK | SeenFragment | SeenLaterFragment
	seenICMPMask = 1<<12 - 1 | SeenFragment | SeenLaterFragment
	seenAnyMask  = SeenFragment | SeenLaterFragment
)

// seenMask is the Seen bits a flow of this protocol can have.
func seenMask(p Proto) uint16 {
	switch p {
	case ProtoTCP:
		return seenTCPMask
	case ProtoICMP:
		return seenICMPMask
	}
	return seenAnyMask
}

// TCP flags.
const (
	tcpFIN = 1 << iota
	tcpSYN
	tcpRST
	tcpPSH
	tcpACK
	tcpURG
	tcpECE
	tcpCWR
)

// repeatWindow: a TCP packet equal to its direction's previous one within this is a repeat
// (D196 §10 D7): a capture holding every packet twice, not a resend.
const repeatWindow = 10 * time.Millisecond

// dirState is one direction's state while indexing, freed when indexing ends.
type dirState struct {
	high      uint32 // highest sequence end seen
	lastAck   uint32
	lastPrint uint32 // the previous packet's seq, ack, flags and length, hashed
	lastUS    uint32 // the previous packet's time in microseconds, wrapping
	lastWin   uint16
	bits      uint8
}

const (
	stPackets = 1 << iota // this way has sent a packet
	stHigh                // high is set
	stAck                 // lastAck and lastWin are set
	stPrint               // lastPrint and lastUS are set
)

// flowState is one flow's state while indexing.
type flowState [2]dirState

func sat8(v *uint8) {
	if *v < 255 {
		*v++
	}
}

func sat16(v *uint16) {
	if *v < 65535 {
		*v++
	}
}

// after reports whether sequence number a is after b, in 32-bit serial arithmetic.
func after(a, b uint32) bool { return int32(a-b) > 0 }

// icmpSeen maps an ICMP or ICMPv6 type and code to its Seen bit.
func icmpSeen(v6 bool, typ, code uint8) uint16 {
	if v6 {
		switch typ {
		case 128:
			return SeenEchoRequest
		case 129:
			return SeenEchoReply
		case 1:
			if code == 4 {
				return SeenPortUnreachable
			}
			return SeenUnreachable
		case 3:
			return SeenTimeExceeded
		case 137:
			return SeenRedirect
		case 134:
			return SeenRouterAdvert
		case 133:
			return SeenRouterSolicit
		case 135:
			return SeenNeighborSolicit
		case 136:
			return SeenNeighborAdvert
		case 4:
			return SeenParamProblem
		}
		return SeenICMPOther
	}
	switch typ {
	case 8:
		return SeenEchoRequest
	case 0:
		return SeenEchoReply
	case 3:
		if code == 3 {
			return SeenPortUnreachable
		}
		return SeenUnreachable
	case 11:
		return SeenTimeExceeded
	case 5:
		return SeenRedirect
	case 9:
		return SeenRouterAdvert
	case 10:
		return SeenRouterSolicit
	case 12:
		return SeenParamProblem
	}
	return SeenICMPOther
}

// tcpSeen is the Seen bits of one TCP packet with these flags and payload. ECE and CWR, which any
// packet of a connection using ECN may carry, are left out (#94).
func tcpSeen(f uint8, payload int) uint16 {
	f &^= tcpECE | tcpCWR
	var s uint16
	switch f & (tcpSYN | tcpACK) {
	case tcpSYN:
		s |= SeenSYN
	case tcpSYN | tcpACK:
		s |= SeenSYNACK
	}
	if f&tcpFIN != 0 {
		s |= SeenFIN
	}
	if f&tcpRST != 0 {
		s |= SeenRST
	}
	if f == tcpACK && payload == 0 {
		s |= SeenACKOnly
	}
	if payload > 0 {
		s |= SeenData
	}
	switch {
	case f == 0:
		s |= SeenNull
	case f&(tcpFIN|tcpPSH|tcpURG) == tcpFIN|tcpPSH|tcpURG:
		s |= SeenXmas
	case f&(tcpSYN|tcpFIN) == tcpSYN|tcpFIN:
		s |= SeenSYNFIN
	case f&tcpACK != 0, f&(tcpSYN|tcpRST) != 0:
	case f&tcpFIN != 0:
		s |= SeenFINNoACK
	default:
		s |= SeenOddNoACK
	}
	return s
}

// observe adds one packet, sent in direction dir at ts (nanoseconds since the epoch), to its
// flow's facts and state. It returns whether the packet repeats its direction's previous one.
func observe(ff *FlowFacts, st *flowState, d *decoded, dir int, ts int64) (repeat bool) {
	df, me := &ff.Dir[dir], &st[dir]
	if me.bits&stPackets == 0 {
		df.TTLMin, df.TTLMax = d.ttl, d.ttl
		me.bits |= stPackets
	} else {
		df.TTLMin, df.TTLMax = min(df.TTLMin, d.ttl), max(df.TTLMax, d.ttl)
	}
	if d.frag {
		df.Seen |= SeenFragment
	}
	if d.laterFrag {
		df.Seen |= SeenLaterFragment
		return false
	}
	switch d.proto {
	case ProtoICMP:
		if d.hasICMP {
			df.Seen |= icmpSeen(d.src.Is6(), d.icmpType, d.icmpCode)
		}
		return false
	case ProtoTCP:
	default:
		return false
	}
	f := d.tcpFlags
	payload := max(d.ipLen-d.tcpHdr, 0)
	df.Seen |= tcpSeen(f, payload)
	if f&(tcpSYN|tcpACK) == tcpSYN {
		sat8(&df.SYNs)
	}
	if f&tcpRST != 0 {
		if sat8(&df.RSTs); df.RSTs == 1 {
			df.RSTTTLMin, df.RSTTTLMax = d.ttl, d.ttl
		} else {
			df.RSTTTLMin, df.RSTTTLMax = min(df.RSTTTLMin, d.ttl), max(df.RSTTTLMax, d.ttl)
		}
	}

	// A repeat: a segment with data and the same seq, ack, flags, length and IPv4 identification
	// as this way's previous packet, soon after. Duplicate ACKs and keep-alives carry at most a byte, so
	// they never count, even from a sender whose identification stays the same (contract §12.2).
	print := uint32(d.seq)*0x9e3779b1 ^ d.ack*0x85ebca77 ^ uint32(f)<<24 ^ uint32(payload)*0xc2b2ae3d ^ uint32(d.ipID)*0x27d4eb2f
	us := uint32(ts / 1000)
	repeat = payload > 1 && me.bits&stPrint != 0 && print == me.lastPrint && us-me.lastUS < uint32(repeatWindow/time.Microsecond)
	me.lastPrint, me.lastUS, me.bits = print, us, me.bits|stPrint

	// Health (H1, H3).
	other := &st[1-dir]
	// A new connection on a reused tuple starts afresh; a SYN sent again with the same ISN, before
	// any data, is resent (M3-S2).
	if f&(tcpSYN|tcpACK) == tcpSYN && (me.bits&stHigh == 0 || d.seq+1 != me.high) {
		me.bits &^= stHigh | stAck
		other.bits &^= stHigh | stAck
	}
	h := &ff.Health[dir]
	seg := uint32(payload)
	if f&tcpSYN != 0 {
		seg++
	}
	if f&tcpFIN != 0 {
		seg++
	}
	if seg > 0 && f&tcpRST == 0 {
		end := d.seq + seg
		keepalive := payload <= 1 && f&(tcpSYN|tcpFIN) == 0 && me.bits&stHigh != 0 && d.seq == me.high-1
		switch {
		case keepalive:
		case me.bits&stHigh != 0 && !after(end, me.high):
			sat16(&h.Resent)
		default:
			me.high, me.bits = end, me.bits|stHigh
		}
	}
	if d.win == 0 && f&(tcpSYN|tcpFIN|tcpRST) == 0 {
		sat16(&h.ZeroWindow)
	}
	if f&tcpACK != 0 {
		if payload == 0 && f&(tcpSYN|tcpFIN|tcpRST) == 0 && me.bits&stAck != 0 && d.ack == me.lastAck &&
			d.win == me.lastWin && other.bits&stHigh != 0 && after(other.high, d.ack) {
			sat16(&h.DupACK)
		}
		me.lastAck, me.lastWin, me.bits = d.ack, d.win, me.bits|stAck
	}
	return repeat
}

// pages is an append-only array in fixed pages, so growing it never copies: its peak is its size
// (M3-S1).
type pages[T any] struct{ p [][]T }

const pageBits = 16

func (a *pages[T]) add() {
	if len(a.p) == 0 || len(a.p[len(a.p)-1]) == 1<<pageBits {
		a.p = append(a.p, make([]T, 0, 1<<pageBits))
	}
	last := &a.p[len(a.p)-1]
	*last = (*last)[:len(*last)+1]
}

func (a *pages[T]) at(i int) *T { return &a.p[i>>pageBits][i&(1<<pageBits-1)] }

// flat copies the pages into one slice.
func (a *pages[T]) flat() []T {
	n := 0
	for _, p := range a.p {
		n += len(p)
	}
	out := make([]T, 0, n)
	for _, p := range a.p {
		out = append(out, p...)
	}
	return out
}

package main

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
)

// options shape a generated capture. The same options and seed always give the same bytes.
type options struct {
	Packets   int
	Hosts     int
	Seed      uint64
	Rate      float64 // mean packets per second
	IPv6      float64 // share of IP packets that are IPv6
	NonIP     float64 // share of frames that are ARP
	Malformed float64 // share of frames that are damaged on purpose
	Flows     int     // if > 0, IP packets belong to this many long-lived flows (D31); else each gets a random source port
	Network   bool    // network-shaped traffic among Hosts endpoints (D76); Flows is then unused
	Snap      int     // if > 0, frames are captured to at most this many bytes, as a capture's snap length
}

// manifest is the truth about a generated capture; engine tests compare against it.
type manifest struct {
	Frames        int64            `json:"frames"`
	IP            int64            `json:"ip"`
	NonIP         int64            `json:"nonIP"`
	TCP           int64            `json:"tcp"`
	UDP           int64            `json:"udp"`
	ICMP          int64            `json:"icmp"`
	Malformed     map[string]int64 `json:"malformed"`
	Endpoints     int              `json:"endpoints"`
	Conversations int              `json:"conversations"`
	Flows         int              `json:"flows"`
	Bytes         int64            `json:"bytes"` // wire bytes of IP packets
	FirstNs       int64            `json:"firstNs"`
	LastNs        int64            `json:"lastNs"`
}

type packetWriter interface {
	WritePacket(ci gopacket.CaptureInfo, data []byte) error
}

var epoch = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// generate writes Ethernet frames to w and returns what it wrote.
func generate(w packetWriter, o options) (manifest, error) {
	r := rand.New(rand.NewPCG(o.Seed, 0x9e3779b97f4a7c15))
	m := manifest{Malformed: map[string]int64{}}
	hosts4 := make([]netip.Addr, o.Hosts)
	hosts6 := make([]netip.Addr, o.Hosts)
	for i := range hosts4 {
		hosts4[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		hosts6[i] = netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
	}
	endpoints := map[netip.Addr]bool{}
	convs := map[[2]netip.Addr]bool{}
	flowsSeen := map[flowKey]bool{}
	// Zipf-like: a few busy hosts, a long tail.
	pick := func() int { return int(math.Floor(float64(o.Hosts) * math.Pow(r.Float64(), 2.5))) }
	pickProto := func(v6 bool) byte {
		switch p := r.Float64(); {
		case p < 0.65:
			return 6
		case p < 0.92:
			return 17
		case v6:
			return 58
		}
		return 1
	}
	var net *network
	if o.Network {
		net = newNetwork(r, o.Hosts, o.IPv6)
	}
	var flows []genFlow
	for i := 0; i < o.Flows && net == nil; i++ {
		a, b := pick(), pick()
		if a == b {
			b = (b + 1) % o.Hosts
		}
		f := genFlow{src: hosts4[a], dst: hosts4[b]}
		if r.Float64() < o.IPv6 {
			f.src, f.dst = hosts6[a], hosts6[b]
		}
		f.proto = pickProto(f.src.Is6())
		f.sport, f.dport = uint16(1024+r.IntN(60000)), []uint16{443, 53, 80, 22, 8080}[r.IntN(5)]
		flows = append(flows, f)
	}
	ts := epoch
	buf := make([]byte, 0, 1600)
	seqs := map[tcpWay]uint32{} // each TCP way's next sequence number
	for i := 0; i < o.Packets; i++ {
		ts = ts.Add(time.Duration(r.ExpFloat64() / o.Rate * float64(time.Second)))
		a, b := pick(), pick()
		if a == b {
			b = (b + 1) % o.Hosts
		}
		buf = buf[:0]
		var frame []byte
		switch roll := r.Float64(); {
		case roll < o.NonIP:
			frame = arp(buf)
			m.NonIP++
		case roll < o.NonIP+o.Malformed:
			var kind string
			frame, kind = damaged(buf, r, hosts4[a], hosts4[b])
			m.Malformed[kind]++
		default:
			var f genFlow
			if net != nil {
				f = net.next()
			} else if len(flows) > 0 { // a few busy flows, a long tail; either direction
				f = flows[int(float64(len(flows))*math.Pow(r.Float64(), 2.5))]
				if r.Float64() < 0.5 {
					f.src, f.dst, f.sport, f.dport = f.dst, f.src, f.dport, f.sport
				}
			} else {
				f.src, f.dst = hosts4[a], hosts4[b]
				if r.Float64() < o.IPv6 {
					f.src, f.dst = hosts6[a], hosts6[b]
				}
				f.proto = pickProto(f.src.Is6())
				f.sport, f.dport = uint16(1024+r.IntN(60000)), []uint16{443, 53, 80, 22, 8080}[r.IntN(5)]
			}
			src, dst, proto := f.src, f.dst, f.proto
			switch proto {
			case 6:
				m.TCP++
			case 17:
				m.UDP++
			default:
				m.ICMP++
				f.sport, f.dport = 0, 0
			}
			payload := r.IntN(1200)
			var seg tcpSeg
			if proto == 6 { // a running sequence each way, acknowledging the other: no false health counts
				me, other := tcpWay{src, dst, f.sport, f.dport}, tcpWay{dst, src, f.dport, f.sport}
				seg.seq, seg.ack = me.next(seqs), other.next(seqs)
				seqs[me] = seg.seq + uint32(payload)
			}
			frame = ipPacket(buf, src, dst, proto, f.sport, f.dport, payload, seg)
			flowsSeen[f.key()] = true
			m.IP++
			m.Bytes += int64(len(frame))
			endpoints[src], endpoints[dst] = true, true
			convs[[2]netip.Addr{min4(src, dst), max4(src, dst)}] = true
			if m.IP == 1 {
				m.FirstNs = ts.UnixNano()
			}
			m.LastNs = ts.UnixNano()
		}
		m.Frames++
		data := frame
		if o.Snap > 0 && len(data) > o.Snap {
			data = data[:o.Snap]
		}
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(data), Length: len(frame), InterfaceIndex: 0}, data); err != nil {
			return m, err
		}
	}
	m.Endpoints, m.Conversations, m.Flows = len(endpoints), len(convs), len(flowsSeen)
	return m, nil
}

// genFlow is one 5-tuple, src the side that sends.
type genFlow struct {
	src, dst     netip.Addr
	proto        byte
	sport, dport uint16
}

// tcpWay is one direction of a TCP flow.
type tcpWay struct {
	src, dst netip.Addr
	sp, dp   uint16
}

// next is w's next sequence number, starting from a hash of w so the random stream is untouched.
func (w tcpWay) next(seqs map[tcpWay]uint32) uint32 {
	if s, ok := seqs[w]; ok {
		return s
	}
	h := fnv.New32a()
	h.Write(w.src.AsSlice())
	h.Write(w.dst.AsSlice())
	h.Write([]byte{byte(w.sp >> 8), byte(w.sp), byte(w.dp >> 8), byte(w.dp)})
	seqs[w] = h.Sum32()
	return seqs[w]
}

// tcpSeg is a TCP header's sequence and acknowledgement numbers.
type tcpSeg struct{ seq, ack uint32 }

type flowKey struct {
	a, b   netip.Addr
	ap, bp uint16
	proto  byte
}

// key is the same for both directions.
func (f genFlow) key() flowKey {
	if f.dst.Less(f.src) || (f.dst == f.src && f.dport < f.sport) {
		return flowKey{f.dst, f.src, f.dport, f.sport, f.proto}
	}
	return flowKey{f.src, f.dst, f.sport, f.dport, f.proto}
}

func min4(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return a
	}
	return b
}

func max4(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return b
	}
	return a
}

func ethernet(buf []byte, ethType uint16) []byte {
	buf = append(buf, 0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2)
	return binary.BigEndian.AppendUint16(buf, ethType)
}

func arp(buf []byte) []byte {
	buf = ethernet(buf, 0x0806)
	return append(buf, make([]byte, 28)...)
}

// ipPacket builds Ethernet + IPv4/IPv6 + a TCP, UDP or ICMP header + payload zeros. A TCP
// header carries seg's numbers, ACK (and PSH with data) and a window of 64,240.
func ipPacket(buf []byte, src, dst netip.Addr, proto byte, sport, dport uint16, payload int, seg tcpSeg) []byte {
	var l4 []byte
	switch proto {
	case 6:
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint32(l4[4:8], seg.seq)
		binary.BigEndian.PutUint32(l4[8:12], seg.ack)
		l4[12], l4[13] = 5<<4, 0x10 // ACK
		if payload > 0 {
			l4[13] |= 0x08 // PSH
		}
		binary.BigEndian.PutUint16(l4[14:16], 64240)
	case 17:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+payload))
	default:
		l4 = make([]byte, 8)
		l4[0] = 8
	}
	if proto == 6 || proto == 17 {
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
	}
	body := append(l4, make([]byte, payload)...)
	if src.Is4() {
		buf = ethernet(buf, 0x0800)
		h := make([]byte, 20)
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(body)))
		h[8], h[9] = 64, proto
		s, d := src.As4(), dst.As4()
		copy(h[12:16], s[:])
		copy(h[16:20], d[:])
		return append(append(buf, h...), body...)
	}
	buf = ethernet(buf, 0x86dd)
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body)))
	h[6], h[7] = proto, 64
	s, d := src.As16(), dst.As16()
	copy(h[8:24], s[:])
	copy(h[24:40], d[:])
	return append(append(buf, h...), body...)
}

// damaged returns a frame the engine must count as malformed, and the kind it must report.
func damaged(buf []byte, r *rand.Rand, src, dst netip.Addr) ([]byte, string) {
	full := ipPacket(buf, src, dst, 6, 40000, 443, 0, tcpSeg{})
	switch r.IntN(3) {
	case 0: // IPv4 header cut short
		return full[:14+12], "truncated-ip"
	case 1: // IHL below the minimum
		full[14] = 0x43
		return full, "bad-ip-header"
	default: // TCP header cut short
		return full[:14+20+8], "truncated-transport"
	}
}

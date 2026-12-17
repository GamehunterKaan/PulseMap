package engine

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// The MAC table (D148(7), D191, D196 §2.4, §10, §11): which MAC each address was bound to by ARP
// or IPv6 neighbour discovery, and who asked. Built while indexing from the messages' bodies
// only (M1), kept in meta. ARP frames still count as NonIP (M7).

// MAC is a link-layer address.
type MAC [6]byte

// NoEndpoint is a MAC entry's Endpoint when no IP endpoint has its address.
const NoEndpoint = EndpointID(1<<32 - 1)

// MACTable is what the capture's ARP and neighbour discovery said.
type MACTable struct {
	Entries       []MACEntry  // by VLAN and address, sorted; at most 65,536
	Senders       []MACSender // by VLAN and MAC, sorted; at most 65,536
	Untracked     int64       // messages whose entry or sender didn't fit
	LinkLayer     bool        // some frame had an Ethernet-like link layer (Ethernet, Linux cooked)
	FramesCapped  bool        // the frame lists reached 1,048,576 frames in all; later ones aren't kept
	TargetsCapped bool        // 262,144 distinct (sender, address asked for) pairs were counted; later ones aren't
}

// MACEntry is one address in one VLAN.
type MACEntry struct {
	VLAN     uint16     // the outer VLAN ID, 0 for none (M5)
	Addr     netip.Addr // IPv4 from ARP, IPv6 from neighbour discovery
	Endpoint EndpointID // the IP endpoint with this address, or NoEndpoint
	Bindings []MACBinding
	MoreMACs uint32 // messages binding the address to a MAC beyond the four kept; saturates
}

// MACBinding is one MAC an address was bound to, in order of first seen; at most 4 an entry.
type MACBinding struct {
	MAC                           MAC
	ND                            bool          // neighbour discovery gave it (the address is IPv6)
	First, Last                   time.Duration // may be negative or outside Span() (M4)
	Requests, Replies, Gratuitous uint32        // saturating; a gratuitous message is also a request or reply
	Frames                        []MACFrame    // the first 8 messages
}

// MACSender is one MAC that sent ARP or neighbour discovery messages.
type MACSender struct {
	VLAN           uint16
	MAC            MAC
	First, Last    time.Duration
	Requests       uint32     // ARP requests and neighbour solicitations; saturating
	Targets        uint32     // distinct addresses asked for; saturates at 65,535
	PeakPerSecond  uint32     // most messages in one second, bucketed by timestamp (M3)
	PeakNewTargets uint32     // most addresses first asked for within 60 s, by timestamp; at most Targets
	Frames         []MACFrame // the last 8 messages
}

// MACFrame is one message's frame number and time.
type MACFrame struct {
	Frame uint64
	At    time.Duration
}

const (
	maxMACEntries    = 1 << 16
	maxMACSenders    = 1 << 16
	maxBindings      = 4
	maxMACFrames     = 8       // per binding and per sender
	maxTableFrms     = 1 << 20 // in the whole table
	maxPairs         = 1 << 18 // distinct (sender, target) pairs counted
	maxTargets       = 65535
	newTargetsWindow = 60 * time.Second // PeakNewTargets' stretch (D183's gap)
)

// ethernetLike reports whether a link type carries ARP and MACs.
func ethernetLike(link int) bool {
	return link == linkEthernet || link == linkLinuxSLL || link == linkLinuxSLL2
}

type macKey struct {
	vlan uint16
	addr netip.Addr
}

type senderKey struct {
	vlan uint16
	mac  MAC
}

type pairKey struct {
	sender int32
	target netip.Addr
}

// macBuild is the table while indexing. Times are absolute (nanoseconds since 1970) until
// table makes them offsets.
type macBuild struct {
	t       MACTable
	entries map[macKey]int32
	senders map[senderKey]int32
	pairs   map[pairKey]struct{}
	second  []int64   // per sender: the second being counted
	inSec   []uint32  // per sender: messages in it
	newAt   [][]int64 // per sender: when addresses were first asked for, the last 60 s of them
	frames  int       // frames kept in all
	any     bool      // a message was seen
	first   int64     // the earliest message's time
}

// keep reports whether one more frame may be kept, marking the table capped if not.
func (m *macBuild) keep() bool {
	if m.frames >= maxTableFrms {
		m.t.FramesCapped = true
		return false
	}
	m.frames++
	return true
}

// observe adds one message, frame number frame at ts nanoseconds.
func (m *macBuild) observe(d *decoded, frame uint64, ts int64) {
	if m.entries == nil {
		m.entries, m.senders, m.pairs = map[macKey]int32{}, map[senderKey]int32{}, map[pairKey]struct{}{}
	}
	if !m.any || ts < m.first {
		m.any, m.first = true, ts
	}
	at := time.Duration(ts)
	fr := MACFrame{frame, at}
	request := d.macMsg == msgARPRequest || d.macMsg == msgSolicit
	untracked := false
	if d.macAddr.IsValid() {
		k := macKey{d.vlan, d.macAddr}
		i, ok := m.entries[k]
		if !ok && len(m.t.Entries) < maxMACEntries {
			i, ok = int32(len(m.t.Entries)), true
			m.entries[k] = i
			m.t.Entries = append(m.t.Entries, MACEntry{VLAN: d.vlan, Addr: d.macAddr})
		}
		if ok {
			e := &m.t.Entries[i]
			j := slices.IndexFunc(e.Bindings, func(b MACBinding) bool { return b.MAC == d.mac })
			if j < 0 && len(e.Bindings) < maxBindings {
				j = len(e.Bindings)
				e.Bindings = append(e.Bindings, MACBinding{MAC: d.mac, ND: d.macAddr.Is6(), First: at, Last: at})
			}
			if j < 0 {
				sat32(&e.MoreMACs)
			} else {
				b := &e.Bindings[j]
				b.First, b.Last = min(b.First, at), max(b.Last, at)
				if request {
					sat32(&b.Requests)
				} else {
					sat32(&b.Replies)
				}
				if d.gratuitous {
					sat32(&b.Gratuitous)
				}
				if len(b.Frames) < maxMACFrames && m.keep() {
					b.Frames = append(b.Frames, fr)
				}
			}
		} else {
			untracked = true
		}
	}
	k := senderKey{d.vlan, d.mac}
	i, ok := m.senders[k]
	if !ok && len(m.t.Senders) < maxMACSenders {
		i, ok = int32(len(m.t.Senders)), true
		m.senders[k] = i
		m.t.Senders = append(m.t.Senders, MACSender{VLAN: d.vlan, MAC: d.mac, First: at, Last: at})
		m.second, m.inSec, m.newAt = append(m.second, ts/1e9), append(m.inSec, 0), append(m.newAt, nil)
	}
	if !ok {
		untracked = true
	} else {
		s := &m.t.Senders[i]
		s.First, s.Last = min(s.First, at), max(s.Last, at)
		if sec := ts / 1e9; sec != m.second[i] {
			m.second[i], m.inSec[i] = sec, 0
		}
		m.inSec[i]++
		s.PeakPerSecond = max(s.PeakPerSecond, m.inSec[i])
		if request {
			sat32(&s.Requests)
			if !d.gratuitous && d.macTarget.IsValid() {
				pk := pairKey{i, d.macTarget}
				if _, seen := m.pairs[pk]; !seen {
					if len(m.pairs) < maxPairs {
						m.pairs[pk] = struct{}{}
						s.Targets = min(s.Targets+1, maxTargets)
						// A 60 s window over first asks, ending at the latest stamp seen; the times kept are
						// bounded by maxPairs. One stamped earlier counts at the latest, so the times stay
						// in order, unless it falls before the window: reordering can only undercount.
						w := m.newAt[i]
						at := ts
						if len(w) > 0 {
							at = max(at, w[len(w)-1])
						}
						if ts > at-int64(newTargetsWindow) {
							n := 0
							for n < len(w) && w[n] <= at-int64(newTargetsWindow) {
								n++
							}
							w = append(w[n:], at)
							m.newAt[i] = w
							s.PeakNewTargets = min(max(s.PeakNewTargets, uint32(len(w))), s.Targets)
						}
					} else {
						m.t.TargetsCapped = true
					}
				}
			}
		}
		switch {
		case len(s.Frames) < maxMACFrames:
			if m.keep() {
				s.Frames = append(s.Frames, fr)
			}
		default: // the last 8: drop the oldest
			copy(s.Frames, s.Frames[1:])
			s.Frames[len(s.Frames)-1] = fr
		}
	}
	if untracked {
		m.t.Untracked++
	}
}

func sat32(v *uint32) {
	if *v < 1<<32-1 {
		*v++
	}
}

// table is the finished table: times as offsets from start (nanoseconds since 1970), rows
// sorted, each entry's endpoint looked up. The build state is dropped.
func (m *macBuild) table(start int64, eps map[netip.Addr]EndpointID) *MACTable {
	t := m.t
	*m = macBuild{}
	off := func(d *time.Duration) { *d -= time.Duration(start) }
	offFrames := func(fs []MACFrame) {
		for i := range fs {
			off(&fs[i].At)
		}
	}
	for i := range t.Entries {
		e := &t.Entries[i]
		e.Endpoint = NoEndpoint
		if id, ok := eps[e.Addr]; ok {
			e.Endpoint = id
		}
		for j := range e.Bindings {
			b := &e.Bindings[j]
			off(&b.First)
			off(&b.Last)
			offFrames(b.Frames)
		}
	}
	for i := range t.Senders {
		s := &t.Senders[i]
		off(&s.First)
		off(&s.Last)
		offFrames(s.Frames)
	}
	slices.SortFunc(t.Entries, func(a, b MACEntry) int { return cmp.Or(cmp.Compare(a.VLAN, b.VLAN), a.Addr.Compare(b.Addr)) })
	slices.SortFunc(t.Senders, func(a, b MACSender) int {
		return cmp.Or(cmp.Compare(a.VLAN, b.VLAN), slices.Compare(a.MAC[:], b.MAC[:]))
	})
	return &t
}

// MACs returns the MAC table once indexing has ended (after a cancel, of what was indexed); nil
// before. Shared and read-only. LinkLayer false means no frame could carry ARP.
func (v *View) MACs() *MACTable {
	v.x.mu.RLock()
	defer v.x.mu.RUnlock()
	if !v.x.finished {
		return nil
	}
	return v.x.macs
}

// macFramesIn returns those of frames the MAC table lists with a time in w, a time outside the
// span counting at its nearest edge (D197(2)). A capture with no IP packet has no span to place
// them in: there every frame listed counts, whatever w.
func (x *index) macFramesIn(frames []uint64, w Window) []uint64 {
	if len(frames) == 0 {
		return nil
	}
	asked := make(map[uint64]bool, len(frames))
	for _, f := range frames {
		asked[f] = true
	}
	var out []uint64
	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.macs == nil {
		return nil
	}
	noSpan := x.span.End <= x.span.Start
	look := func(fs []MACFrame) {
		for _, f := range fs {
			at := min(max(f.At, x.span.Start), x.span.End-1)
			if asked[f.Frame] && (noSpan || at >= w.Start && at < w.End) {
				asked[f.Frame] = false // once
				out = append(out, f.Frame)
			}
		}
	}
	for _, e := range x.macs.Entries {
		for _, b := range e.Bindings {
			look(b.Frames)
		}
	}
	for _, s := range x.macs.Senders {
		look(s.Frames)
	}
	return out
}

// The MAC table in meta.
const (
	macEntryMeta   = 2 + 17 + 4 + 4 + 1  // VLAN, address, endpoint, MoreMACs, bindings
	macBindingMeta = 6 + 1 + 16 + 12 + 1 // MAC, ND, first and last, counts, frames
	macSenderMeta  = 2 + 6 + 16 + 16 + 1 // VLAN, MAC, first and last, counts and the two peaks, frames
	macFrameMeta   = 16                  // frame number and time
	macTableMeta   = 8 + 3 + 4 + 4       // Untracked, the three flags, the two row counts
	macTableBound  = macTableMeta + maxMACEntries*(macEntryMeta+maxBindings*macBindingMeta) + maxMACSenders*macSenderMeta + maxTableFrms*macFrameMeta
)

// appendMACs encodes t (nil: an empty table) for meta.
func appendMACs(b []byte, t *MACTable) []byte {
	if t == nil {
		t = &MACTable{}
	}
	u8 := func(v uint8) { b = append(b, v) }
	u16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	i64 := func(v int64) { b = binary.LittleEndian.AppendUint64(b, uint64(v)) }
	flag := func(v bool) {
		if v {
			u8(1)
		} else {
			u8(0)
		}
	}
	frames := func(fs []MACFrame) {
		u8(uint8(len(fs)))
		for _, f := range fs {
			i64(int64(f.Frame))
			i64(int64(f.At))
		}
	}
	i64(t.Untracked)
	flag(t.LinkLayer)
	flag(t.FramesCapped)
	flag(t.TargetsCapped)
	u32(uint32(len(t.Entries)))
	for _, e := range t.Entries {
		u16(e.VLAN)
		a := e.Addr.As16()
		b = append(b, a[:]...)
		flag(e.Addr.Is4())
		u32(uint32(e.Endpoint))
		u32(e.MoreMACs)
		u8(uint8(len(e.Bindings)))
		for _, x := range e.Bindings {
			b = append(b, x.MAC[:]...)
			flag(x.ND)
			i64(int64(x.First))
			i64(int64(x.Last))
			u32(x.Requests)
			u32(x.Replies)
			u32(x.Gratuitous)
			frames(x.Frames)
		}
	}
	u32(uint32(len(t.Senders)))
	for _, s := range t.Senders {
		u16(s.VLAN)
		b = append(b, s.MAC[:]...)
		i64(int64(s.First))
		i64(int64(s.Last))
		u32(s.Requests)
		u32(s.Targets)
		u32(s.PeakPerSecond)
		u32(s.PeakNewTargets)
		frames(s.Frames)
	}
	return b
}

// readMACs decodes and checks the table written by appendMACs (D66): rows sorted and distinct
// within the caps, endpoints that have the entry's address, frame lists within their caps, in
// frame order and within the capture's frames (its size / 16), times in order, and the flags
// agreeing with what is kept. Nil if anything fails; r is then bad.
func readMACs(r *metaReader, eps []Endpoint, captureSize int64) *MACTable {
	t := &MACTable{}
	flag := func() bool {
		v := r.take(1)[0]
		if v > 1 {
			r.bad = true
		}
		return v == 1
	}
	maxFrame := uint64(max(captureSize/16, 0))
	total := 0
	frames := func(capacity int) []MACFrame {
		n := int(r.take(1)[0])
		if n > capacity || n*macFrameMeta > len(r.b) {
			r.bad = true
			return nil
		}
		var fs []MACFrame
		for i := range n {
			f := MACFrame{uint64(r.i64()), time.Duration(r.i64())}
			if f.Frame == 0 || f.Frame > maxFrame || (i > 0 && f.Frame <= fs[i-1].Frame) {
				r.bad = true
			}
			fs = append(fs, f)
		}
		total += n
		return fs
	}
	t.Untracked = r.i64()
	t.LinkLayer, t.FramesCapped, t.TargetsCapped = flag(), flag(), flag()
	if t.Untracked < 0 {
		r.bad = true
	}
	n := r.count(macEntryMeta, maxMACEntries)
	if n > 0 {
		t.Entries = make([]MACEntry, n)
	}
	for i := range t.Entries {
		e := &t.Entries[i]
		e.VLAN = r.u16()
		a16 := [16]byte(r.take(16))
		if flag() {
			a4 := netip.AddrFrom16(a16)
			if !a4.Is4In6() {
				r.bad = true
			}
			e.Addr = a4.Unmap()
		} else {
			e.Addr = netip.AddrFrom16(a16)
		}
		e.Endpoint = EndpointID(r.u32())
		e.MoreMACs = r.u32()
		if e.VLAN > 0x0fff || (e.Endpoint != NoEndpoint && (int(e.Endpoint) >= len(eps) || eps[e.Endpoint].Addr != e.Addr)) ||
			(i > 0 && cmp.Or(cmp.Compare(t.Entries[i-1].VLAN, e.VLAN), t.Entries[i-1].Addr.Compare(e.Addr)) >= 0) {
			r.bad = true
		}
		nb := int(r.take(1)[0])
		if nb == 0 || nb > maxBindings || nb*macBindingMeta > len(r.b) || (e.MoreMACs > 0 && nb < maxBindings) {
			r.bad = true
			return nil
		}
		e.Bindings = make([]MACBinding, nb)
		for j := range e.Bindings {
			x := &e.Bindings[j]
			x.MAC = MAC(r.take(6))
			x.ND = flag()
			x.First, x.Last = time.Duration(r.i64()), time.Duration(r.i64())
			x.Requests, x.Replies, x.Gratuitous = r.u32(), r.u32(), r.u32()
			x.Frames = frames(maxMACFrames)
			if x.ND != e.Addr.Is6() || x.First > x.Last || uint64(x.Gratuitous) > uint64(x.Requests)+uint64(x.Replies) ||
				uint64(len(x.Frames)) > uint64(x.Requests)+uint64(x.Replies) {
				r.bad = true
			}
			for k := range j {
				if e.Bindings[k].MAC == x.MAC {
					r.bad = true
				}
			}
		}
		if r.bad {
			return nil
		}
	}
	n = r.count(macSenderMeta, maxMACSenders)
	if n > 0 {
		t.Senders = make([]MACSender, n)
	}
	for i := range t.Senders {
		s := &t.Senders[i]
		s.VLAN = r.u16()
		s.MAC = MAC(r.take(6))
		s.First, s.Last = time.Duration(r.i64()), time.Duration(r.i64())
		s.Requests, s.Targets, s.PeakPerSecond, s.PeakNewTargets = r.u32(), r.u32(), r.u32(), r.u32()
		s.Frames = frames(maxMACFrames)
		if s.VLAN > 0x0fff || s.First > s.Last || s.Targets > maxTargets || s.Targets > s.Requests || s.PeakPerSecond == 0 ||
			s.PeakNewTargets > s.Targets || (s.PeakNewTargets == 0) != (s.Targets == 0) ||
			(i > 0 && cmp.Or(cmp.Compare(t.Senders[i-1].VLAN, s.VLAN), slices.Compare(t.Senders[i-1].MAC[:], s.MAC[:])) >= 0) {
			r.bad = true
		}
		if r.bad {
			return nil
		}
	}
	if total > maxTableFrms || (t.FramesCapped && total != maxTableFrms) || (len(t.Entries) > 0 && len(t.Senders) == 0) {
		r.bad = true
	}
	if r.bad {
		return nil
	}
	return t
}

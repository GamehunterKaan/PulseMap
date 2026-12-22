package detect

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Description is a finding in words: a short subject label for the pane's Subject column and a
// one-line summary of its evidence.
type Description struct{ Subject, Summary string }

// KindTitle is a kind's display name ("Port scan").
func KindTitle(k engine.FindingKind) string { return titleOf(k.String()) }

// Describe words f, which c's findings hold, from its numbers. It reads only c's shared tables,
// so it is safe on any goroutine and costs a few microseconds.
func Describe(f engine.Finding, c *engine.Capture) Description {
	d := describer{f: f, eps: c.Endpoints(), convs: c.Conversations(), flows: c.Flows(), facts: c.FlowFacts(), macs: c.MACs()}
	return Description{Subject: d.subject(), Summary: d.summary()}
}

type describer struct {
	f     engine.Finding
	eps   []engine.Endpoint
	convs []engine.Conversation
	flows []engine.Flow
	facts []engine.FlowFacts // nil once the capture is closed
	macs  *engine.MACTable   // nil for none
}

// entry and sender are the finding's first MAC table rows, nil if it has none or they are gone.
func (d describer) entry() *engine.MACEntry {
	if d.macs == nil || len(d.f.MACEntries) == 0 || int(d.f.MACEntries[0]) >= len(d.macs.Entries) {
		return nil
	}
	return &d.macs.Entries[d.f.MACEntries[0]]
}

func (d describer) sender() *engine.MACSender {
	if d.macs == nil || len(d.f.MACSenders) == 0 || int(d.f.MACSenders[0]) >= len(d.macs.Senders) {
		return nil
	}
	return &d.macs.Senders[d.f.MACSenders[0]]
}

func macString(m engine.MAC) string { return net.HardwareAddr(m[:]).String() }

func vlan(v uint16) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf(" (VLAN %d)", v)
}

// macNames names the MACs of the entry's bindings in bits, joined by sep.
func macNames(e *engine.MACEntry, bits int64, sep string) string {
	var ns []string
	for i, b := range e.Bindings {
		if bits&(1<<i) != 0 {
			ns = append(ns, macString(b.MAC))
		}
	}
	return strings.Join(ns, sep)
}

// ends gives flow f's opener and the side it reached, with their ports.
func (d describer) ends(f engine.FlowID) (src, dst engine.EndpointID, sport, dport uint16) {
	fl := &d.flows[f]
	o := 0
	if int(f) < len(d.facts) {
		o = opener(fl, &d.facts[f])
	}
	src, dst, dport = ends(fl, o)
	sport = fl.APort
	if o == 1 {
		sport = fl.BPort
	}
	return src, dst, sport, dport
}

func (d describer) n(k nkey) int64 {
	for _, x := range d.f.Numbers {
		if nkey(x.Key) == k {
			return x.Value
		}
	}
	return 0
}

func (d describer) has(k nkey) bool {
	for _, x := range d.f.Numbers {
		if nkey(x.Key) == k {
			return true
		}
	}
	return false
}

func (d describer) addr(e engine.EndpointID) string {
	if int(e) < len(d.eps) {
		return d.eps[e].Addr.String()
	}
	return "?"
}

func (d describer) subject() string {
	s := d.f.Subject
	switch {
	case len(s.Endpoints) == 1:
		return d.addr(s.Endpoints[0])
	case len(s.Endpoints) > 1:
		return fmt.Sprintf("%s and %d more", d.addr(s.Endpoints[0]), len(s.Endpoints)-1)
	case len(s.Conversations) == 1 && int(s.Conversations[0]) < len(d.convs):
		return d.pair(s.Conversations[0])
	case len(s.Flows) == 1 && int(s.Flows[0]) < len(d.flows):
		src, dst, sp, dp := d.ends(s.Flows[0])
		return fmt.Sprintf("%s → %s", hostPort(d.addr(src), sp), hostPort(d.addr(dst), dp))
	case d.f.Proto != engine.ProtoOther:
		return d.f.Proto.String()
	case d.entry() != nil:
		e := d.entry()
		return e.Addr.String() + vlan(e.VLAN)
	case d.sender() != nil:
		s := d.sender()
		return macString(s.MAC) + vlan(s.VLAN)
	}
	return "the capture"
}

// pair names a conversation with the side its flows came from first, when the finding's numbers or
// flows say so ("10.99.1.1 → 10.0.0.10"), else both ends.
func (d describer) pair(c engine.ConversationID) string {
	cv := d.convs[c]
	if d.has(nFrom) {
		src, dst := cv.A, cv.B
		if d.n(nFrom) == 1 {
			src, dst = dst, src
		}
		return d.addr(src) + " → " + d.addr(dst)
	}
	if len(d.f.Flows) > 0 && int(d.f.Flows[0]) < len(d.flows) {
		src, dst, _, _ := d.ends(d.f.Flows[0])
		return d.addr(src) + " → " + d.addr(dst)
	}
	return d.addr(cv.A) + " ↔ " + d.addr(cv.B)
}

func hostPort(a string, p uint16) string {
	if p == 0 {
		return a
	}
	if strings.Contains(a, ":") {
		return fmt.Sprintf("[%s]:%d", a, p)
	}
	return fmt.Sprintf("%s:%d", a, p)
}

func (d describer) summary() string {
	n := d.n
	var s string
	switch d.f.Kind.String() {
	case "scan.port", "scan.udp":
		s = fmt.Sprintf("reached %d ports in %s, %s unanswered or refused; most pairs here reach %d", n(nPorts), dur(n(nWindow)), pct(n(nUnanswered)), n(nMedian))
	case "scan.sweep":
		s = fmt.Sprintf("reached %d hosts on port %d in %s, %s unanswered or refused", n(nHosts), n(nPort), dur(n(nWindow)), pct(n(nUnanswered)))
		if n(nPorts) > 1 {
			s += fmt.Sprintf("; %d ports swept", n(nPorts))
		}
	case "scan.slow":
		if d.has(nTotalPorts) {
			s = fmt.Sprintf("reached %d ports over %s, %s unanswered or refused, never many at once", n(nTotalPorts), dur(n(nDuration)), pct(n(nUnanswered)))
		} else {
			s = fmt.Sprintf("reached %d hosts over %s, %s unanswered or refused, never many at once", n(nTotalHosts), dur(n(nDuration)), pct(n(nUnanswered)))
		}
	case "scan.odd-flags":
		s = fmt.Sprintf("sent %d probes with %s to %s, answered by RST or nothing", n(nFlows), oddNames(n(nReason)), plural(n(nHosts), "host"))
	case "scan.ping":
		s = fmt.Sprintf("sent echo requests to %d hosts in %s, %s unanswered", n(nHosts), dur(n(nWindow)), pct(n(nUnanswered)))
	case "conn.syn-flood":
		s = fmt.Sprintf("%d new connections a second at the peak to port %d for %s, %s never completed, from %s",
			n(nPeak), n(nPort), dur(n(nDuration)), pct(n(nShare)), plural(n(nSources), "source"))
	case "conn.failed":
		s = fmt.Sprintf("%d of %d connection attempts to port %d failed (%s unanswered, the rest refused), from %s",
			n(nFlows), n(nCount), n(nPort), pct(n(nUnanswered)), plural(n(nSources), "source"))
	case "conn.half-open":
		s = fmt.Sprintf("%d connections to port %d answered and then left by their opener, from %s", n(nFlows), n(nPort), plural(n(nSources), "source"))
	case "conn.resets":
		s = fmt.Sprintf("%d of %d connections to port %d carry RST", n(nFlows), n(nCount), n(nPort))
	case "icmp-msg.burst":
		s = fmt.Sprintf("sent %d ICMP packets within %s", n(nCount), dur(n(nWindow)))
	case "icmp-msg.unreachable", "icmp-msg.time-exceeded":
		what := map[string]string{"icmp-msg.unreachable": "destination-unreachable", "icmp-msg.time-exceeded": "time-exceeded"}[d.f.Kind.String()]
		if n(nSide) == 0 {
			s = fmt.Sprintf("sent %d %s messages within %s, to %s", n(nCount), what, dur(n(nWindow)), plural(n(nPeers), "host"))
		} else {
			s = fmt.Sprintf("received %d %s messages within %s, from %s", n(nCount), what, dur(n(nWindow)), plural(n(nPeers), "source"))
		}
	case "icmp-msg.redirect":
		s = fmt.Sprintf("sent %d ICMP redirects", n(nCount))
	case "header.fragments":
		s = fmt.Sprintf("sent %d later fragments of %s on average", n(nCount), size(n(nBytes)))
	case "icmp-msg.router-adv":
		s = fmt.Sprintf("%d sources sent router advertisements", n(nSources))
	case "header.ttl":
		s = fmt.Sprintf("packets from %s arrived with TTLs from %d to %d", d.side(), n(nMin), n(nMax))
		if d.has(nRSTMin) {
			s += fmt.Sprintf("; its RSTs at %d–%d", n(nRSTMin), n(nRSTMax))
		}
	case "health.resent":
		s = fmt.Sprintf("%s segments from %s resent or out of order, %s of its %d packets", atLeast(n(nCount)), d.side(), pct(n(nShare)), n(nPackets))
	case "health.zero-window":
		s = fmt.Sprintf("%s advertised a zero window %s times", d.side(), atLeast(n(nCount)))
	case "health.dup-ack":
		s = fmt.Sprintf("%s sent %s duplicate ACKs", d.side(), atLeast(n(nCount)))
	case "context.out-of-order":
		s = fmt.Sprintf("%d packets (%s) timestamped before the one before them: rates and TCP health may be off", n(nPackets), pct(n(nShare)))
	case "context.repeats":
		s = fmt.Sprintf("%d TCP packets (%s) repeat the one before them: the capture likely holds packets twice, so TCP health is not shown", n(nPackets), pct(n(nShare)))
	case "conn.repeated":
		s = fmt.Sprintf("%d similar connections to port %d within %s, about %s each", n(nFlows), n(nPort), dur(n(nWindow)), size(n(nBytes)))
	case "outlier.fan-out":
		s = fmt.Sprintf("exchanged traffic with %d peers it contacted; the median endpoint here contacts %d", n(nPeers), n(nMedian)) + d.ownHost()
	case "outlier.fan-in":
		s = fmt.Sprintf("contacted by %d peers; the median endpoint here is contacted by %d", n(nPeers), n(nMedian)) + d.ownHost()
	case "beacon.connection":
		s = fmt.Sprintf("%d connections to port %d, one every %s ± %s", n(nFlows), n(nPort), dur(n(nInterval)), pct(n(nJitter)))
	case "pattern.long-lived":
		s = fmt.Sprintf("lasted %s, %s of the capture, %d packets", dur(n(nDuration)), pct(n(nShare)), n(nPackets))
	case "pattern.amplification":
		s = fmt.Sprintf("received %s from %d sources on amplifier ports, having sent them %s", size(n(nBytesBack)), n(nSources), size(n(nBytes)))
	case "pattern.dns-volume":
		s = fmt.Sprintf("sent %d packets on ports 53 or 853, %s each on average; the median source sends %d", n(nPackets), size(n(nBytes)), n(nMedian))
	case "pattern.dhcp-servers":
		s = fmt.Sprintf("%d endpoints sent from UDP port 67 to port 68", n(nSources))
	case "pattern.asymmetric":
		s = fmt.Sprintf("sent %s one way and %s back, %s to one", size(n(nBytes)), size(n(nBytesBack)), ratio(n(nRatio)))
	case "header.odd-address":
		s = map[int64]string{oddSelf: "sent packets to itself", oddLoopback: "sent packets from a loopback address",
			oddMulticast: "sent packets from a multicast address", oddBroadcast: "sent packets from the broadcast address",
			oddReserved: "sent packets from a reserved address"}[n(nReason)]
		s += fmt.Sprintf(": %d packets in %d flows", n(nPackets), n(nFlows))
	case "header.ip-proto":
		var ps []string
		for _, x := range d.f.Numbers {
			if nkey(x.Key) == nProto {
				ps = append(ps, protoName(x.Value))
			}
		}
		s = fmt.Sprintf("used IP protocol %s: %d packets in %d flows", strings.Join(ps, ", "), n(nPackets), n(nFlows))
	case "spike.capture", "spike.protocol":
		s = fmt.Sprintf("%d packets in %s at the peak, %s times the usual %d", n(nPeak), dur(n(nBucket)), ratio(n(nRatio)), n(nMedian))
	case "spike.endpoint", "spike.conversation", "spike.broadcast":
		s = fmt.Sprintf("%d packets in %s at the peak, against a usual %.1f", n(nPeak), dur(n(nBucket)), float64(n(nTypical))/1000)
	case "context.gap":
		s = fmt.Sprintf("%d stretches with no packets, the longest %s", n(nCount), dur(n(nDuration)))
		if n(nCount) == 1 {
			s = fmt.Sprintf("no packets for %s", dur(n(nDuration)))
		}
	case "context.one-way":
		s = fmt.Sprintf("%s of %d TCP flows have no packets back: the capture likely saw one direction", pct(n(nShare)), n(nFlows))
	case "mac.change":
		s = fmt.Sprintf("bound to %d MACs one after another", n(nCount))
		if e := d.entry(); e != nil {
			s += ": " + macNames(e, n(nBindings), ", then ")
		}
		if d.has(nMoreMACs) {
			s += fmt.Sprintf("; %d more messages for further MACs", n(nMoreMACs))
		}
	case "mac.two-macs":
		s = fmt.Sprintf("claimed by %d MACs at once, together for %s", n(nCount), dur(n(nWindow)))
		if e := d.entry(); e != nil {
			s = fmt.Sprintf("claimed by %s at once, together for %s", macNames(e, n(nBindings), " and "), dur(n(nWindow)))
		}
	case "mac.gratuitous":
		from := ""
		if sd := d.sender(); sd != nil {
			from = " from " + macString(sd.MAC)
		}
		s = fmt.Sprintf("%d unsolicited announcements%s for %s, up to %d messages a second", n(nCount), from, addresses(n(nHosts)), n(nPeak))
	case "mac.sweep":
		who := "one MAC"
		if sd := d.sender(); sd != nil {
			who = macString(sd.MAC)
		}
		s = fmt.Sprintf("%s asked for %d addresses over %s, %d of them new within a minute, up to %d messages a second", who, n(nHosts), dur(n(nDuration)), n(nCount), n(nPeak))
	case "watch":
		s = fmt.Sprintf("%d packets matching the rule, in %s", n(nPackets), plural(n(nFlows), "flow"))
	case "context.table-full":
		s = fmt.Sprintf("%d packets past the table caps were counted but not indexed", n(nPackets))
		var full []string
		for _, t := range []struct {
			bit  int64
			name string
		}{{engine.CappedEndpoints, "endpoints"}, {engine.CappedConversations, "conversations"}, {engine.CappedFlows, "flows"}} {
			if n(nReason)&t.bit != 0 {
				full = append(full, t.name)
			}
		}
		if len(full) > 0 {
			s = fmt.Sprintf("the %s table was full; ", strings.Join(full, " and ")) + s
		}
	default:
		s = KindTitle(d.f.Kind)
	}
	if n(nFallback) == 1 {
		why := "too few endpoints"
		if d.f.Kind.Family() == "spike" { // compared with its own usual second, not with others
			why = "active too briefly"
		}
		s += " (" + why + " for a relative threshold: the fixed one applied)"
	}
	if n(nOneWay) == 1 {
		s += "; graded down: the capture saw one direction only"
	}
	if d.has(nJoined) {
		s += fmt.Sprintf("; the heaviest of %d such findings here", n(nJoined))
	}
	return s
}

// ownHost says that a fan finding's endpoint is the capture's own host (D209(1)).
func (d describer) ownHost() string {
	if !d.has(nOwnHost) {
		return ""
	}
	return fmt.Sprintf("; it is the capture's own host, in %s of its conversations", pct(d.n(nOwnHost)))
}

// side names the address that sent the way a finding's nSide picks of its flow.
func (d describer) side() string {
	if len(d.f.Subject.Flows) == 0 || int(d.f.Subject.Flows[0]) >= len(d.flows) {
		return "one side"
	}
	fl := d.flows[d.f.Subject.Flows[0]]
	if d.n(nSide) == 1 {
		return d.addr(fl.B)
	}
	return d.addr(fl.A)
}

// atLeast writes a saturated count (D196: health counts stop at 65,535) as a lower bound.
func atLeast(v int64) string {
	if v >= 65535 {
		return "65,535 or more"
	}
	return fmt.Sprint(v)
}

// oddNames lists the odd flag sets of scan.odd-flags' nReason, Seen bits.
func oddNames(bits int64) string {
	var ns []string
	for _, b := range []struct {
		bit  int64
		name string
	}{{engine.SeenNull, "no flags"}, {engine.SeenFINNoACK, "FIN alone"}, {engine.SeenXmas, "FIN+PSH+URG"},
		{engine.SeenSYNFIN, "SYN+FIN"}, {engine.SeenOddNoACK, "other flags without ACK"}, {engine.SeenACKOnly, "a lone ACK"}} {
		if bits&b.bit != 0 {
			ns = append(ns, b.name)
		}
	}
	return strings.Join(ns, ", ")
}

func addresses(v int64) string {
	if v == 1 {
		return "1 address"
	}
	return fmt.Sprintf("%d addresses", v)
}

func plural(v int64, word string) string {
	if v == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", v, word)
}

func pct(v int64) string {
	if v%10_000 == 0 {
		return fmt.Sprintf("%d %%", v/10_000)
	}
	return fmt.Sprintf("%.1f %%", float64(v)/10_000)
}

func ratio(v int64) string { return fmt.Sprintf("%.1f", float64(v)/1000) }

func dur(ns int64) string {
	d := time.Duration(ns)
	switch {
	case d >= time.Hour:
		return d.Round(time.Minute).String()
	case d >= time.Second:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func size(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

var protoNames = map[int64]string{4: "4 (IP in IP)", 41: "41 (IPv6 in IPv4)", 47: "47 (GRE)", 50: "50 (ESP)", 51: "51 (AH)", 132: "132 (SCTP)"}

func protoName(p int64) string {
	if s, ok := protoNames[p]; ok {
		return s
	}
	return fmt.Sprint(p)
}

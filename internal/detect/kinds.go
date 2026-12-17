// Package detect turns a finished index into findings (D148): it runs every detector once
// indexing ends, grades and explains each finding in numbers, and hands the list to the engine,
// which stores and caches it (D190, D196). The engine owns the Finding type and the kind names;
// detect owns the detectors, the thresholds and the wording.
package detect

// Version names the detector set, the thresholds' meanings and the evidence keys. It is part of
// the findings key, so any change to a detector's logic, a default or a key's meaning bumps it
// and cached findings are recomputed rather than misread.
const Version = 5

// Threshold is one adjustable number of a detector, as the settings pane shows it.
type Threshold struct {
	Key, Label, Unit        string
	Default, Min, Max, Step float64
	Integer                 bool
}

// Detector describes one kind of finding for the settings pane.
type Detector struct {
	Name        string // the kind's kept name (D192)
	Title, Help string
	On          bool // on by default
	Thresholds  []Threshold
}

func count(key, label, unit string, def, min, max float64) Threshold {
	return Threshold{Key: key, Label: label, Unit: unit, Default: def, Min: min, Max: max, Step: 1, Integer: true}
}

func share(key, label string, def float64) Threshold {
	return Threshold{Key: key, Label: label, Unit: "%", Default: def, Min: 1, Max: 100, Step: 1, Integer: true}
}

func factor(key, label string, def float64) Threshold {
	return Threshold{Key: key, Label: label, Unit: "×", Default: def, Min: 1.5, Max: 1000, Step: 0.5}
}

func seconds(key, label string, def, min, max float64) Threshold {
	return Threshold{Key: key, Label: label, Unit: "s", Default: def, Min: min, Max: max, Step: 1, Integer: true}
}

// detectors is every kind in the order the settings pane lists them, with the defaults of
// PulseMap-notes\M3-pmgen-cases.md. Every default is provisional until tuned on real captures
// (D148(9)).
var detectors = []Detector{
	{"scan.port", "Port scan", "One source reaching many ports on one host in a short time, most of them unanswered or refused.", true, []Threshold{
		count("ports", "Ports at least", "ports", 20, 3, 65535), seconds("seconds", "Within", 60, 1, 3600), share("unanswered", "Unanswered or refused at least", 80)}},
	{"scan.sweep", "Host sweep", "One source reaching many hosts on one TCP or UDP port in a short time, most of them unanswered or refused.", true, []Threshold{
		count("hosts", "Hosts at least", "hosts", 30, 3, 1<<20), seconds("seconds", "Within", 60, 1, 3600), share("unanswered", "Unanswered or refused at least", 60)}},
	{"scan.ping", "Ping sweep", "One source sending ICMP echo requests to many hosts in a short time.", true, []Threshold{
		count("hosts", "Hosts at least", "hosts", 30, 3, 1<<20), seconds("seconds", "Within", 60, 1, 3600)}},
	{"scan.slow", "Slow scan", "A port scan or host sweep spread over the whole capture, never fast enough to count as one in a short time.", true, []Threshold{
		count("ports", "Ports at least", "ports", 20, 3, 65535), count("hosts", "Hosts at least", "hosts", 30, 3, 1<<20), share("unanswered", "Unanswered or refused at least", 80)}},
	{"scan.odd-flags", "Odd TCP flags", "TCP packets with flag combinations no ordinary stack sends: none, FIN without ACK, FIN+PSH+URG, SYN+FIN, or ACK with no connection.", true, []Threshold{
		count("flows", "Flows at least", "flows", 5, 1, 1<<20)}},
	{"scan.udp", "UDP scan", "One source reaching many UDP ports on one host in a short time, mostly unanswered or refused.", true, []Threshold{
		count("ports", "Ports at least", "ports", 20, 3, 65535), seconds("seconds", "Within", 60, 1, 3600), share("unanswered", "Unanswered or refused at least", 80)}},

	{"conn.syn-flood", "SYN flood", "Many new TCP connections a second to one service, few of them completed.", true, []Threshold{
		count("rate", "New connections a second at least", "/s", 100, 10, 1<<20), seconds("seconds", "For at least", 2, 1, 600), share("incomplete", "Incomplete at least", 90)}},
	{"conn.half-open", "Half-open connections", "Connections answered with SYN-ACK and then left: the opener never completed them.", true, []Threshold{
		count("flows", "Connections at least", "flows", 20, 1, 1<<20)}},
	{"conn.failed", "Failed connections", "Connection attempts to one service refused or never answered.", true, []Threshold{
		count("attempts", "Attempts at least", "flows", 20, 1, 1<<20), share("failed", "Failed at least", 50)}},
	{"conn.resets", "Reset-heavy", "An endpoint or service whose connections end in RST more often than not.", true, []Threshold{
		count("flows", "Connections at least", "flows", 20, 1, 1<<20), share("resets", "Reset at least", 50)}},
	{"conn.repeated", "Repeated short connections", "Many small, similar connections from one source to one service.", true, []Threshold{
		count("flows", "Connections at least", "flows", 50, 3, 1<<20), count("packets", "Packets each at most", "packets", 20, 1, 10000),
		share("similar", "Sizes within", 20), seconds("seconds", "Within", 600, 10, 86400)}},

	{"outlier.fan-out", "Fan-out", "An endpoint exchanging traffic with far more peers it contacted than the capture's others.", true, []Threshold{
		count("peers", "Peers at least", "peers", 50, 3, 1<<20), factor("factor", "Times the median at least", 10)}},
	{"outlier.fan-in", "Fan-in", "An endpoint contacted by far more peers than the capture's others; servers do this by nature.", true, []Threshold{
		count("peers", "Peers at least", "peers", 50, 3, 1<<20), factor("factor", "Times the median at least", 10)}},

	{"spike.capture", "Traffic spike", "A second with far more packets than the capture's usual second.", true, []Threshold{
		factor("factor", "Times the median at least", 10), count("packets", "Packets at least", "packets", 100, 1, 1<<30)}},
	{"spike.protocol", "Protocol spike", "A second with far more packets of one protocol than its usual second.", true, []Threshold{
		factor("factor", "Times the median at least", 10), count("packets", "Packets at least", "packets", 100, 1, 1<<30)}},
	{"spike.endpoint", "Endpoint spike", "An endpoint's busiest second far above its usual one.", true, []Threshold{
		factor("factor", "Times its usual second at least", 10), count("packets", "Packets at least", "packets", 200, 1, 1<<30)}},
	{"spike.conversation", "Conversation spike", "A conversation's busiest second far above its usual one.", true, []Threshold{
		factor("factor", "Times its usual second at least", 10), count("packets", "Packets at least", "packets", 200, 1, 1<<30)}},
	{"spike.broadcast", "Broadcast or multicast storm", "A second with far more packets to a broadcast or multicast address than usual.", true, []Threshold{
		factor("factor", "Times its usual second at least", 10), count("packets", "Packets at least", "packets", 100, 1, 1<<30)}},

	{"icmp-msg.burst", "ICMP burst", "One source sending many ICMP packets a second.", true, []Threshold{
		count("rate", "Packets a second at least", "/s", 50, 1, 1<<20), seconds("seconds", "For at least", 2, 1, 600)}},
	{"icmp-msg.unreachable", "Unreachable messages", "Many destination-unreachable messages from one source or to one destination.", true, []Threshold{
		count("messages", "Messages at least", "messages", 100, 1, 1<<30), seconds("seconds", "Within", 10, 1, 3600)}},
	{"icmp-msg.redirect", "Redirects", "ICMP redirects, which tell hosts to route through another gateway.", true, []Threshold{
		count("messages", "Messages at least", "messages", 5, 1, 1<<30)}},
	{"icmp-msg.time-exceeded", "Time exceeded", "Many time-exceeded messages: a routing loop or heavy tracing.", true, []Threshold{
		count("messages", "Messages at least", "messages", 50, 1, 1<<30), seconds("seconds", "Within", 60, 1, 3600)}},
	{"icmp-msg.router-adv", "Several routers advertising", "Router advertisements from more than one source.", true, []Threshold{
		count("sources", "Sources at least", "sources", 2, 2, 1000)}},

	{"beacon.connection", "Beaconing", "Connections from one source to one service starting at evenly spaced times.", true, []Threshold{
		count("flows", "Connections at least", "flows", 8, 3, 1<<20), seconds("seconds", "Spaced at least", 1, 1, 86400), share("jitter", "Jitter at most", 10)}},

	{"pattern.long-lived", "Long-lived flow", "A flow lasting nearly the whole capture, and at least an hour.", true, []Threshold{
		share("share", "Of the capture at least", 90), seconds("seconds", "And at least", 3600, 1, 86400*7)}},
	{"pattern.amplification", "Amplification", "UDP from amplifier ports (19, 53, 123, 161, 389, 1900, 11211) bringing one destination far more bytes than it sent.", true, []Threshold{
		factor("factor", "Bytes back times bytes sent at least", 10), count("bytes", "Bytes back at least", "bytes", 1<<20, 1024, 1<<40)}},
	{"pattern.dns-volume", "Port 53 volume", "One source sending far more on ports 53, 5353 or 853 than the others, or unusually large queries.", true, []Threshold{
		factor("factor", "Times the median source at least", 10), count("packets", "Packets at least", "packets", 1000, 10, 1<<30), count("size", "Or mean query at least", "bytes", 200, 64, 65535)}},
	{"pattern.dhcp-servers", "Several DHCP servers", "More than one endpoint sending from UDP port 67 to port 68.", true, []Threshold{
		count("servers", "Servers at least", "servers", 2, 2, 1000)}},
	{"pattern.asymmetric", "Most one-sided flows", "The flows sending most in one direction against the other; uploads, backups and streams do this.", true, []Threshold{
		factor("factor", "One way times the other at least", 50), count("bytes", "Bytes at least", "bytes", 1<<20, 1024, 1<<40), count("top", "Show at most", "flows", 20, 1, 1000)}},

	{"header.odd-address", "Odd addresses", "Packets from a multicast, broadcast, loopback or reserved address, or to themselves.", true, nil},
	{"header.ip-proto", "Unusual IP protocols", "IP protocols other than TCP, UDP, ICMP, common infrastructure (IGMP, OSPF, PIM, VRRP) and common tunnels (IPv6 in IPv4, GRE, ESP, AH).", true, nil},
	{"header.fragments", "Small fragments", "Many small IP fragments from one source, a way to slip past filters.", true, []Threshold{
		count("fragments", "Later fragments at least", "packets", 50, 1, 1<<30), count("size", "Mean size below", "bytes", 100, 8, 1500)}},
	{"header.ttl", "TTL changes", "One way of a TCP connection arriving with widely varying TTLs: from one starting TTL (the path changed), or RSTs starting from another than its other packets (injected by someone else).", true, []Threshold{
		count("spread", "TTL spread at least", "hops", 10, 2, 255)}},

	{"health.resent", "Resent or out of order", "TCP segments sent again or arriving out of order (one count; Wireshark splits it).", true, []Threshold{
		count("segments", "Segments at least", "packets", 20, 1, 1<<30), share("share", "Of the packets that way at least", 5)}},
	{"health.zero-window", "Zero windows", "A receiver advertising a zero window: it can't keep up.", true, []Threshold{
		count("packets", "Packets at least", "packets", 10, 1, 1<<30)}},
	{"health.dup-ack", "Duplicate ACKs", "Repeated acknowledgements, sent when segments go missing.", true, []Threshold{
		count("packets", "Packets at least", "packets", 30, 1, 1<<30)}},

	{"mac.change", "MAC changed", "An address whose MAC changed during the capture: the new one seen after the old one stopped.", true, nil},
	{"mac.two-macs", "Two MACs for one address", "Two MACs claiming one address at the same time, both seen over a stretch.", true, []Threshold{
		seconds("seconds", "Both seen over at least", 10, 1, 3600)}},
	{"mac.gratuitous", "Gratuitous announcements", "Many unsolicited ARP or neighbour announcements from one MAC.", true, []Threshold{
		count("rate", "A second at least", "/s", 10, 1, 1<<20), count("total", "Or in all at least", "frames", 100, 1, 1<<30)}},
	{"mac.sweep", "Address sweep", "One sender asking for many addresses (ARP requests or neighbour solicitations), on average within the time given.", true, []Threshold{
		count("targets", "Addresses at least", "addresses", 50, 3, 65535), seconds("seconds", "Within", 60, 1, 3600)}},

	{"context.table-full", "Tables full", "The capture had more endpoints, conversations or flows than PulseMap keeps; later traffic was counted but not indexed.", true, nil},
	{"context.gap", "Gap in time", "A stretch with no packets.", true, []Threshold{
		seconds("seconds", "At least", 60, 1, 86400)}},
	{"context.one-way", "One direction only", "Most connections show no packets coming back: the capture likely saw one direction.", true, []Threshold{
		share("share", "One-way flows at least", 90)}},
	{"context.out-of-order", "Out of order", "Timestamps running backwards: rates and TCP health may be off.", true, []Threshold{
		share("share", "Packets at least", 1)}},
	{"context.repeats", "Packets captured twice", "Data segments repeated exactly, IP identification included: the capture likely holds every packet twice, so TCP health is not shown.", true, []Threshold{
		share("share", "TCP packets at least", 10)}},

	{"watch", "Watch rule", "Traffic matching one of your watch rules.", true, nil},
}

var familyTitles = map[string]string{
	"scan": "Scans", "conn": "Connections", "outlier": "Outliers", "spike": "Spikes",
	"icmp-msg": "ICMP messages", "beacon": "Beaconing", "pattern": "Patterns", "header": "Headers",
	"health": "TCP health", "mac": "MAC addresses", "context": "Context", "watch": "Watch rules",
}

// byName indexes detectors by kind name.
var byName = func() map[string]int {
	m := make(map[string]int, len(detectors))
	for i, d := range detectors {
		m[d.Name] = i
	}
	return m
}()

// Detectors returns every kind's settings entry in the settings pane's order. Callers must not
// modify it.
func Detectors() []Detector { return detectors }

// FamilyTitle is a family's display name ("Scans"), or the family itself if unknown.
func FamilyTitle(family string) string {
	if t, ok := familyTitles[family]; ok {
		return t
	}
	return family
}

// titleOf is a kind's display name by its kept name.
func titleOf(name string) string {
	if i, ok := byName[name]; ok {
		return detectors[i].Title
	}
	return name
}

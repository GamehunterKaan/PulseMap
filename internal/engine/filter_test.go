package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// Tests of the filter language (SPEC §5, D67).

func key(src, dst string, proto uint8, sport, dport uint16) packetKey {
	return packetKey{src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst), ipProto: proto, sport: sport, dport: dport}
}

func TestFilterMatches(t *testing.T) {
	web := key("10.0.0.1", "192.0.2.7", 6, 51000, 443)
	dns := key("10.0.0.1", "10.0.0.53", 17, 5353, 53)
	ping6 := key("fd00::1", "fd00::2", 58, 0, 0)
	ping := key("10.0.0.1", "10.0.0.2", 1, 0, 0)
	mapped := key("::ffff:10.0.0.1", "10.0.0.9", 6, 1, 2)
	tests := []struct {
		expr string
		want []bool // web, dns, ping6, ping
	}{
		{"tcp", []bool{true, false, false, false}},
		{"udp", []bool{false, true, false, false}},
		{"icmp", []bool{false, false, true, true}},
		{"ip", []bool{true, true, false, true}},
		{"ip6", []bool{false, false, true, false}},
		{"host 10.0.0.1", []bool{true, true, false, true}},
		{"src host 10.0.0.1", []bool{true, true, false, true}},
		{"dst host 10.0.0.1", []bool{false, false, false, false}},
		{"dst 192.0.2.7", []bool{true, false, false, false}},
		{"src 10.0.0.0/8", []bool{true, true, false, true}},
		{"net 192.0.2.0/24", []bool{true, false, false, false}},
		{"net fd00::/16", []bool{false, false, true, false}},
		{"dst net 10.0.0.0/30", []bool{false, false, false, true}},
		{"port 53", []bool{false, true, false, false}},
		{"src port 53", []bool{false, false, false, false}},
		{"dst port 443", []bool{true, false, false, false}},
		{"tcp port 53", []bool{false, false, false, false}},
		{"udp dst port 53", []bool{false, true, false, false}},
		{"portrange 400-500", []bool{true, false, false, false}},
		{"tcp src portrange 50000-52000", []bool{true, false, false, false}},
		{"port 0", []bool{false, false, false, false}}, // ports belong to TCP and UDP only
		{"not tcp", []bool{false, true, true, true}},
		{"! tcp && !udp", []bool{false, false, true, true}},
		{"tcp or udp", []bool{true, true, false, false}},
		{"tcp || icmp and ip6", []bool{true, false, true, false}}, // and binds tighter
		{"(tcp || icmp) and ip6", []bool{false, false, true, false}},
		{"not (host 10.0.0.1 or ip6)", []bool{false, false, false, false}},
		{"host 10.0.0.1 and not port 53", []bool{true, false, false, true}},
	}
	for _, tt := range tests {
		f, err := ParseFilter(tt.expr)
		if err != nil {
			t.Errorf("%q: %v", tt.expr, err)
			continue
		}
		for i, k := range []packetKey{web, dns, ping6, ping} {
			if got := f.matchKey(&k); got != tt.want[i] {
				t.Errorf("%q on packet %d = %v, want %v", tt.expr, i, got, tt.want[i])
			}
		}
	}
	if f, _ := ParseFilter("host 10.0.0.1"); !f.matchKey(&mapped) {
		t.Error("a v4-mapped IPv6 address must match its IPv4 form")
	}
}

func TestFilterErrors(t *testing.T) {
	tests := []struct {
		expr, at string // at: the token the error must point at; "" for the end
	}{
		{"port 80 or 443", "443"},
		{"port 80 443", "443"},
		{"host", ""},
		{"host example.com", "example.com"},
		{"host 10.0.0.0/8", "10.0.0.0/8"},
		{"net 10.0.0.1", "10.0.0.1"},
		{"port 65536", "65536"},
		{"portrange 90-80", "90-80"},
		{"(tcp", ""},
		{"tcp)", ")"},
		{"and tcp", "and"},
		{"tcp and", ""},
		{"len > 100", "len"},
		{"ether host 00:11:22:33:44:55", "ether"},
		{"tcp[13] & 2 != 0", "tcp[13]"},
		{"10.0.0.1", "10.0.0.1"},
		{"src", ""},
		{"src foo", "foo"},
		{"tcp port http", "http"},
		{"", ""},
		{"a & b", "a"},
	}
	for _, tt := range tests {
		_, err := ParseFilter(tt.expr)
		var fe *FilterError
		if !errors.As(err, &fe) {
			t.Errorf("%q: err = %v, want a *FilterError", tt.expr, err)
			continue
		}
		pos := len(tt.expr)
		if tt.at != "" {
			pos = strings.Index(tt.expr, tt.at)
			if tt.expr == "port 80 or 443" || tt.expr == "port 80 443" {
				pos = strings.LastIndex(tt.expr, tt.at)
			}
		}
		if fe.Pos != pos || fe.End < fe.Pos || fe.End > len(tt.expr) {
			t.Errorf("%q: error %q at [%d, %d), want at %d", tt.expr, fe.Msg, fe.Pos, fe.End, pos)
		}
	}
}

func TestFilterBounds(t *testing.T) {
	if _, err := ParseFilter(strings.Repeat("tcp or ", 600) + "tcp"); err == nil {
		t.Error("an expression over the length bound must be refused")
	}
	if _, err := ParseFilter(strings.Repeat("(", 100) + "tcp" + strings.Repeat(")", 100)); err == nil {
		t.Error("nesting over the bound must be refused")
	}
	if _, err := ParseFilter(strings.Repeat("not ", 50) + "tcp"); err != nil {
		t.Errorf("50 nots are within the bound: %v", err)
	}
	if _, err := ParseFilter("ip" + strings.Repeat(" or ip", maxFilterTerms-1)); err != nil {
		t.Errorf("%d terms are within the bound: %v", maxFilterTerms, err)
	}
	expr := "ip" + strings.Repeat(" or ip", maxFilterTerms)
	_, err := ParseFilter(expr)
	if fe, ok := err.(*FilterError); !ok || fe.Pos != len(expr)-2 || fe.End != len(expr) {
		t.Errorf("term %d: %v, want an error at the last term (D38)", maxFilterTerms+1, err)
	}
}

// A net with host bits set is refused like tcpdump (D37); IPv4-mapped IPv6 prefixes match IPv4
// packets, as IPv4-mapped hosts do (#9).
func TestFilterNetPrefixes(t *testing.T) {
	for _, expr := range []string{"net 10.0.0.1/8", "dst 10.0.0.1/8", "net fd00::1/64"} {
		_, err := ParseFilter(expr)
		fe, ok := err.(*FilterError)
		if !ok || expr[fe.Pos:fe.End] != expr[strings.LastIndex(expr, " ")+1:] || !strings.Contains(fe.Msg, "host bits") {
			t.Errorf("%q: %v, want a host-bits error at the prefix", expr, err)
		}
	}
	v4 := key("10.1.2.3", "192.0.2.1", 6, 1000, 80)
	for expr, want := range map[string]bool{
		"net ::ffff:10.0.0.0/104":  true,
		"src ::ffff:10.1.2.0/120":  true,
		"dst ::ffff:10.1.2.0/120":  false,
		"net ::ffff:192.0.2.1/128": true,
		"net ::/0":                 false, // an IPv6 prefix: IPv4 packets are not in it
		"net 10.0.0.0/8":           true,
	} {
		f, err := ParseFilter(expr)
		if err != nil {
			t.Fatalf("%q: %v", expr, err)
		}
		if got := f.matchKey(&v4); got != want {
			t.Errorf("%q matches 10.1.2.3 → 192.0.2.1: %v, want %v", expr, got, want)
		}
	}
}

// "host A" and "net A/32" (or /128) match the same packets, mapped or not.
func TestFilterHostIsFullPrefix(t *testing.T) {
	addrs := []string{"10.0.0.1", "10.0.0.2", "::ffff:10.0.0.1", "fd00::1", "fd00::2"}
	for _, a := range addrs {
		bits := 32
		if netip.MustParseAddr(a).Is6() {
			bits = 128
		}
		host, err1 := ParseFilter("host " + a)
		net, err2 := ParseFilter(fmt.Sprintf("net %s/%d", a, bits))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		for _, s := range addrs {
			for _, d := range addrs {
				k := key(s, d, 17, 1, 2)
				if host.matchKey(&k) != net.matchKey(&k) {
					t.Errorf("host %s and its full prefix differ on %s → %s", a, s, d)
				}
			}
		}
	}
}

// FuzzParseFilter: no panic, a bounded error position, and a parsed filter evaluates (D25).
func FuzzParseFilter(f *testing.F) {
	for _, s := range []string{"tcp", "host 10.0.0.1 and not port 53", "(tcp || icmp) && ip6",
		"src net fd00::/16 or dst portrange 1-1024", "port 80 or 443", "udp dst port 53", "!(!(ip))", "finding scan.port or not finding", "tcp and finding mac"} {
		f.Add(s)
	}
	keys := []packetKey{key("10.0.0.1", "10.0.0.2", 6, 1, 2), key("fd00::1", "::ffff:10.0.0.1", 17, 53, 53),
		key("192.0.2.7", "10.0.0.1", 1, 0, 0), key("fd00::2", "fd00::1", 58, 0, 0), key("10.0.0.2", "10.0.0.1", 47, 0, 0)}
	f.Fuzz(func(t *testing.T, expr string) {
		flt, err := ParseFilter(expr)
		if err != nil {
			var fe *FilterError
			if !errors.As(err, &fe) || fe.Pos < 0 || fe.Pos > fe.End || fe.End > len(expr) {
				t.Fatalf("%q: bad error %#v", expr, err)
			}
			return
		}
		// Matching invariants: "not (e)" is the opposite of e, "(e) and (e)" and "(e) or (e)" are e.
		neg, _ := ParseFilter("not (" + expr + ")")
		both, _ := ParseFilter("(" + expr + ") and (" + expr + ")")
		either, _ := ParseFilter("(" + expr + ") or (" + expr + ")")
		for i := range keys {
			m := flt.matchKey(&keys[i])
			if neg != nil && neg.matchKey(&keys[i]) == m {
				t.Fatalf("%q and its negation agree on %+v", expr, keys[i])
			}
			if (both != nil && both.matchKey(&keys[i]) != m) || (either != nil && either.matchKey(&keys[i]) != m) {
				t.Fatalf("%q combined with itself changes its match on %+v", expr, keys[i])
			}
		}
	})
}

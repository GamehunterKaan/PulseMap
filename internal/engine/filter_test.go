package engine

import (
	"errors"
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
}

// FuzzParseFilter: no panic, a bounded error position, and a parsed filter evaluates (D25).
func FuzzParseFilter(f *testing.F) {
	for _, s := range []string{"tcp", "host 10.0.0.1 and not port 53", "(tcp || icmp) && ip6",
		"src net fd00::/16 or dst portrange 1-1024", "port 80 or 443", "udp dst port 53", "!(!(ip))"} {
		f.Add(s)
	}
	keys := []packetKey{key("10.0.0.1", "10.0.0.2", 6, 1, 2), key("fd00::1", "::ffff:10.0.0.1", 17, 53, 53)}
	f.Fuzz(func(t *testing.T, expr string) {
		flt, err := ParseFilter(expr)
		if err != nil {
			var fe *FilterError
			if !errors.As(err, &fe) || fe.Pos < 0 || fe.Pos > fe.End || fe.End > len(expr) {
				t.Fatalf("%q: bad error %#v", expr, err)
			}
			return
		}
		for i := range keys {
			flt.matchKey(&keys[i])
		}
	})
}

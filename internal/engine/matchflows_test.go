package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestMatchFlows: every rule on every flow, per direction, in one call (D196 D4, C3).
func TestMatchFlows(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	// Per flow, from A then from B: flow 0 .1→.2 tcp 1000→80, flow 1 .3→.1 udp 5000→53,
	// flow 2 .1→.2 icmp, flow 3 .1→.2 tcp later fragment (no ports).
	rules := []struct {
		expr string
		want string
	}{
		{"src host 192.0.2.1", "10 01 10 10"},
		{"udp", "00 11 00 00"},
		{"tcp port 80", "11 00 00 00"},
		{"not tcp", "00 11 11 00"},
		{"dst port 53 or dst port 80", "10 10 00 00"},
	}
	var fs []*Filter
	for _, r := range rules {
		f, err := ParseFilter(r.expr)
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	got, err := c.MatchFlows(context.Background(), fs)
	if err != nil || len(got) != len(rules) {
		t.Fatalf("%d results, %v", len(got), err)
	}
	for i, r := range rules {
		s := ""
		for id := range FlowID(4) {
			if id > 0 {
				s += " "
			}
			for _, fromB := range []bool{false, true} {
				s += map[bool]string{false: "0", true: "1"}[got[i].Has(id, fromB)]
			}
		}
		if s != r.want {
			t.Errorf("%q: %s, want %s", r.expr, s, r.want)
		}
		if got[i].Has(4, false) || got[i].Has(1<<20, true) {
			t.Errorf("%q: a flow past the table matches", r.expr)
		}
	}
	if got, err := c.MatchFlows(context.Background(), nil); err != nil || len(got) != 0 {
		t.Errorf("no rules: %v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.MatchFlows(ctx, fs); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	c.Close()
	if _, err := c.MatchFlows(context.Background(), fs); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

// TestMatchFlowsWide: flows past the first word of bits; a rule using finding is refused by index.
func TestMatchFlowsWide(t *testing.T) {
	var pkts []timed
	for i := range 70 {
		pkts = append(pkts, timed{time.Duration(i) * time.Millisecond, v4(1, 2, 17, ports(uint16(1000+i), 53, 8))})
	}
	c := openBytes(t, pcapOf(t, pkts...))
	if n := len(c.Flows()); n != 70 {
		t.Fatalf("%d flows", n)
	}
	odd, _ := ParseFilter("src port 1033 or dst port 1069")
	got, err := c.MatchFlows(context.Background(), []*Filter{odd})
	if err != nil {
		t.Fatal(err)
	}
	for _, fl := range c.Flows() {
		for _, fromB := range []bool{false, true} {
			want := (fl.APort == 1033 && !fromB) || (fl.APort == 1069 && fromB)
			if got[0].Has(fl.ID, fromB) != want {
				t.Errorf("flow %d (port %d) from B %v: %v", fl.ID, fl.APort, fromB, !want)
			}
		}
	}
	fin, _ := ParseFilter("finding")
	if _, err := c.MatchFlows(context.Background(), []*Filter{odd, fin}); err == nil || !strings.Contains(err.Error(), "rule 1") {
		t.Errorf("finding rule: %v", err)
	}
}

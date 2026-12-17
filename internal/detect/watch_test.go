package detect

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestCheckWatch(t *testing.T) {
	if err := CheckWatch("tcp port 23"); err != nil {
		t.Errorf("a plain rule refused: %v", err)
	}
	var fe *engine.FilterError
	if err := CheckWatch("tcp port 23 and finding scan"); !errors.As(err, &fe) || fe.Pos != 16 || fe.End != 23 || !strings.Contains(fe.Msg, "finding") {
		t.Errorf("finding: %v, want an error at 16–23", err)
	}
	if err := CheckWatch("tcp port"); !errors.As(err, &fe) {
		t.Errorf("a broken rule: %v", err)
	}
}

// Rules over a fake match: one finding per rule and conversation, counting the packets of the
// ways matched, at least MinPackets; a broken rule and one using finding are left out.
func TestWatchRules(t *testing.T) {
	b := newBuilder()
	background(b, 300*time.Second)
	telnet := b.flow(engine.ProtoTCP, "10.0.1.50", 40000, "10.0.0.40", 23, 30*time.Second, 30, 20)
	telnet2 := b.flow(engine.ProtoTCP, "10.0.1.50", 40001, "10.0.0.40", 23, 60*time.Second, 5, 5)
	few := b.flow(engine.ProtoTCP, "10.0.1.51", 40000, "10.0.0.40", 23, 30*time.Second, 2, 1)
	in := b.done()
	var asked []*engine.Filter
	in.match = func(ctx context.Context, fs []*engine.Filter) ([]engine.FlowDirBits, error) {
		asked = fs
		out := make([]engine.FlowDirBits, len(fs))
		for i := range out {
			out[i] = make(engine.FlowDirBits, (2*len(in.flows)+63)/64)
		}
		set := func(rule int, f engine.FlowID, fromB bool) {
			bit := uint64(f)<<1 | map[bool]uint64{false: 0, true: 1}[fromB]
			out[rule][bit>>6] |= 1 << (bit & 63)
		}
		for _, f := range []engine.FlowID{telnet, telnet2, few} { // rule 0, both ways
			set(0, f, false)
			set(0, f, true)
		}
		set(1, telnet, false) // rule 1 (src only): the client's packets
		return out, nil
	}
	cfg := Config{Watch: []WatchRule{
		{Name: "telnet", Filter: "tcp port 23", Grade: "high", MinPackets: 10},
		{Name: "from client", Filter: "src host 10.0.1.50", Grade: "low"},
		{Name: "broken", Filter: "tcp port"},
		{Name: "uses finding", Filter: "finding scan"},
	}}
	cfg.Normalize()
	fs, _ := detect(in, resolve(cfg))
	if len(asked) != 2 {
		t.Fatalf("%d rules asked, want 2", len(asked))
	}
	got := ofKind(in, fs, "watch")
	if len(got) != 2 {
		t.Fatalf("%d watch findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		pk, _ := numOf(f, nPackets)
		switch f.rule {
		case 0:
			if fl, _ := numOf(f, nFlows); f.grade != high || pk != 60 || fl != 2 || len(f.members) != 2 {
				t.Errorf("telnet: grade %d, %d packets, %d flows", f.grade, pk, fl)
			}
		case 1:
			if f.grade != low || pk != 30 {
				t.Errorf("from client: grade %d, %d packets, want 30 (one way)", f.grade, pk)
			}
		default:
			t.Errorf("rule %d", f.rule)
		}
	}
	if len(ofKind(in, fs, "watch", "10.0.1.51")) != 0 {
		t.Error("3 packets passed MinPackets 10")
	}
}

// Served names the rules of the list served: after a Rerun with the rules reordered, the
// finding's Rule indexes the new list; Normalize never writes into the caller's rules.
func TestServedRules(t *testing.T) {
	cc, err := cases.Generate("watch", 1)
	if err != nil {
		t.Fatal(err)
	}
	c := openCase(t, cc)
	mine := []WatchRule{{Name: "telnet", Filter: "tcp port 23"}} // no grade: Normalize gives medium
	ch := make(chan struct{}, 1)
	r := Start(c, Config{Watch: mine}, signal(ch))
	waitFinal(t, c, ch)
	if mine[0].Grade != "" {
		t.Errorf("the caller's rule changed: grade %q", mine[0].Grade)
	}
	ruleName := func() string {
		cfg, ok := r.Served()
		list, _, _ := c.Findings()
		for _, f := range list {
			if f.Kind.String() == "watch" && ok && int(f.Rule) < len(cfg.Watch) {
				return cfg.Watch[f.Rule].Name
			}
		}
		return ""
	}
	if got := ruleName(); got != "telnet" {
		t.Fatalf("first pass: rule %q", got)
	}
	r.Rerun(Config{Watch: []WatchRule{{Name: "ssh", Filter: "tcp port 22"}, {Name: "telnet again", Filter: "tcp port 23"}}})
	time.Sleep(10 * time.Millisecond)
	waitFinal(t, c, ch)
	if got := ruleName(); got != "telnet again" {
		t.Errorf("after the rerun: rule %q, want the served list's", got)
	}
	if cfg, _ := r.Served(); len(cfg.Watch) != 2 || cfg.Watch[0].Grade != "medium" {
		t.Errorf("served %+v, want the normalized rules", cfg.Watch)
	}
}

// watchEvery is watch as first built: a finding for every matched conversation, the kind's cap
// dropping the rest in add. TestWatchKeepsTheSame holds watch to it.
func (r *run) watchEvery() {
	in := r.in
	var fs []*engine.Filter
	var idx []int
	for i, w := range r.s.watch {
		if CheckWatch(w.Filter) == nil {
			f, _ := engine.ParseFilter(w.Filter)
			fs, idx = append(fs, f), append(idx, i)
		}
	}
	bits, _ := in.match(r.ctx, fs)
	for j, b := range bits {
		rule := r.s.watch[idx[j]]
		need := max(rule.MinPackets, 1)
		g := map[string]grade{"low": low, "medium": medium, "high": high}[rule.Grade]
		type conv struct {
			flows []engine.FlowID
			pk    int64
		}
		var order []engine.ConversationID
		byConv := map[engine.ConversationID]*conv{}
		for i := range in.flows {
			f := engine.FlowID(i)
			var pk int64
			if b.Has(f, false) {
				pk += in.totals[i][0].Packets
			}
			if b.Has(f, true) {
				pk += in.totals[i][1].Packets
			}
			if pk == 0 {
				continue
			}
			cv := in.flows[i].Conv
			c := byConv[cv]
			if c == nil {
				c = &conv{}
				byConv[cv] = c
				order = append(order, cv)
			}
			c.flows, c.pk = append(c.flows, f), c.pk+pk
		}
		for _, cv := range order {
			c := byConv[cv]
			if c.pk < need {
				continue
			}
			r.add(finding{kind: "watch", grade: g, rule: uint16(idx[j]), subject: engine.Selection{Conversations: []engine.ConversationID{cv}},
				members: c.flows, spans: []engine.Window{in.spanOf(c.flows)}, weight: c.pk,
				nums: []num{{nPackets, c.pk}, {nFlows, int64(len(c.flows))}}})
		}
	}
}

// Thousands of matched conversations under three rules, hundreds tied at the cap's edge: watch
// keeps exactly the findings, flows and omitted count of building one for every conversation.
func TestWatchKeepsTheSame(t *testing.T) {
	b := newBuilder()
	for i := range 3000 {
		b.flow(engine.ProtoTCP, host("10.1", i), 40000, "10.0.0.80", 443, time.Duration(i)*time.Millisecond, int64(5+i%2), 0)
		if i%7 == 0 { // a second flow in some conversations
			b.flow(engine.ProtoTCP, host("10.1", i), 40001, "10.0.0.80", 443, time.Duration(i)*time.Millisecond, 2, 2)
		}
	}
	in := b.done()
	in.match = func(ctx context.Context, fs []*engine.Filter) ([]engine.FlowDirBits, error) {
		out := make([]engine.FlowDirBits, len(fs))
		for r := range out {
			out[r] = make(engine.FlowDirBits, (2*len(in.flows)+63)/64)
			for f := range in.flows {
				for d := range 2 {
					if r == 2 || (f+d+r)%(r+2) != 0 { // rules 0 and 1 partly one way; rule 2 everything
						bit := uint64(f)<<1 | uint64(d)
						out[r][bit>>6] |= 1 << (bit & 63)
					}
				}
			}
		}
		return out, nil
	}
	cfg := Config{Watch: []WatchRule{{Name: "a", Filter: "tcp", Grade: "low"}, {Name: "b", Filter: "port 443", Grade: "low", MinPackets: 3}, {Name: "c", Filter: "ip", Grade: "medium"}}}
	s := resolve(cfg)
	fast, slow := &run{ctx: context.Background(), in: in, s: s}, &run{ctx: context.Background(), in: in, s: s}
	fast.watch()
	slow.watchEvery()
	kf, of := finish(fast.out)
	for k, n := range fast.dropped {
		of[k] += n
	}
	ks, os := finish(slow.out)
	for k, n := range slow.dropped {
		os[k] += n
	}
	edge := 0 // conversations weighing what the last kept one does: ties the cap must break
	for _, f := range slow.out {
		if f.grade == ks[len(ks)-1].grade && f.weight == ks[len(ks)-1].weight {
			edge++
		}
	}
	if len(ks) != maxPerKind || os["watch"] == 0 || edge < 2*maxPerKind/10 {
		t.Fatalf("the reference kept %d, omitted %d, %d at the edge: the case doesn't test the cap", len(ks), os["watch"], edge)
	}
	if !reflect.DeepEqual(kf, ks) || !reflect.DeepEqual(of, os) {
		t.Errorf("kept %d (omitted %v), want %d (omitted %v); first differing: %v", len(kf), of, len(ks), os, firstDiff(kf, ks))
	}
}

func firstDiff(a, b []finding) string {
	for i := range min(len(a), len(b)) {
		if !reflect.DeepEqual(a[i], b[i]) {
			return fmt.Sprintf("#%d: %+v against %+v", i, a[i], b[i])
		}
	}
	return "lengths"
}

package engine

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestKindTable(t *testing.T) {
	ks := Kinds()
	if len(ks) != 46 { // D192
		t.Fatalf("%d kinds, want 46", len(ks))
	}
	name := regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)?$`)
	grammar := map[string]bool{"tcp": true, "udp": true, "icmp": true, "ip": true, "ip6": true, "host": true, "net": true,
		"port": true, "portrange": true, "src": true, "dst": true, "and": true, "or": true, "not": true, "finding": true}
	families := map[string]bool{}
	for _, k := range ks {
		n := k.String()
		if !name.MatchString(n) || grammar[n] || grammar[k.Family()] {
			t.Errorf("kind name %q", n)
		}
		if got, ok := KindByName(n); !ok || got != k {
			t.Errorf("KindByName(%q) = %d, %v; want %d", n, got, ok, k)
		}
		if k.Context() != strings.HasPrefix(n, "context.") {
			t.Errorf("%s: Context() = %v", n, k.Context())
		}
		families[k.Family()] = true
	}
	if len(families) != 12 {
		t.Errorf("%d families, want 12", len(families))
	}
	if _, ok := KindByName("scan"); ok {
		t.Error("a family is not a kind")
	}
	if FindingKind(0).String() != "" || FindingKind(len(kindNames)).String() != "" {
		t.Error("no kind has a name")
	}
}

func kind(t testing.TB, name string) FindingKind {
	k, ok := KindByName(name)
	if !ok {
		t.Fatalf("no kind %s", name)
	}
	return k
}

// findingsCapture is flowCapture, indexed: endpoints .1 .2 .3 (0–2); flows 0 tcp .1–.2, 1 udp
// .3→.1, 2 icmp .1→.2, 3 a later fragment .1→.2; 7 frames.
func findingsCapture(t *testing.T) *Capture {
	data := flowCapture(t)
	c, err := open(bytes.NewReader(data), nil, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	t.Cleanup(func() { c.Close() })
	return c
}

func flowBits(flows int, ids ...FlowID) FlowBits {
	b := make(FlowBits, (flows+63)/64)
	for _, id := range ids {
		b.Set(id)
	}
	return b
}

// set holds one finding of kind k with these flows, and k's flow set.
func set(t testing.TB, k FindingKind, flows ...FlowID) FindingSet {
	f := Finding{Kind: k, Grade: GradeMedium, Subject: Selection{Flows: flows}, Flows: flows,
		Spans: []Window{{0, time.Millisecond}}}
	kf := make([]FlowBits, len(kindNames))
	if len(flows) > 0 {
		kf[k] = flowBits(4, flows...)
	}
	return FindingSet{Findings: []Finding{f}, KindFlows: kf, Omitted: make([]uint32, len(kindNames))}
}

func TestFindingsState(t *testing.T) {
	c := findingsCapture(t)
	list, marks, st := c.Findings()
	if len(list) != 0 || len(marks) != 0 || st.Phase != FindingsNone || st.Gen != 0 {
		t.Fatalf("before detection: %v %v %+v", list, marks, st)
	}
	ch := c.Changes()
	c.ExpectFindings()
	if _, _, st = c.Findings(); st.Phase != FindingsExpected || st.Gen != 0 || c.Changes() == ch {
		t.Fatalf("expected: %+v", st)
	}
	c.FindingsProgress(3, 10)
	if _, _, st = c.Findings(); st.Phase != FindingsRunning || st.Done != 3 || st.Total != 10 || st.Gen != 0 {
		t.Fatalf("running: %+v", st)
	}
	s := set(t, kind(t, "scan.port"), 0)
	if err := c.SetFindings(s); err != nil {
		t.Fatal(err)
	}
	list, marks, st = c.Findings()
	if len(list) != 1 || len(marks) != 1 || !marks[0] || st.Phase != FindingsDone || !st.Fresh || st.Partial ||
		!st.NotKept || st.Gen != 1 || len(st.Omitted) != len(kindNames) {
		t.Fatalf("done: %v %v %+v", list, marks, st)
	}
	// A rerun keeps the list served until it is replaced (D196).
	c.ExpectFindings()
	if list, _, st = c.Findings(); len(list) != 1 || st.Fresh || st.Phase != FindingsExpected || st.Gen != 1 {
		t.Fatalf("rerun: %v %+v", list, st)
	}
	boom := errors.New("boom")
	c.EndFindings(boom)
	if list, _, st = c.Findings(); len(list) != 1 || st.Phase != FindingsFailed || st.Err != boom {
		t.Fatalf("failed: %v %+v", list, st)
	}
	c.EndFindings(nil)
	if _, _, st = c.Findings(); st.Phase != FindingsStopped || st.Err != nil {
		t.Fatalf("stopped: %+v", st)
	}
	c.Close()
	if err := c.SetFindings(s); !errors.Is(err, ErrClosed) {
		t.Errorf("SetFindings after Close: %v", err)
	}
	c.ExpectFindings()
	c.FindingsProgress(1, 2)
	c.EndFindings(boom)
	if _, _, after := c.Findings(); after.Gen != st.Gen || after.Phase != FindingsStopped {
		t.Errorf("after Close: %+v", after)
	}
}

func TestFindingsPartialAfterCancel(t *testing.T) {
	c := findingsCapture(t)
	c.x.cancelled.Store(true) // as Cancel leaves it
	if err := c.SetFindings(set(t, kind(t, "scan.port"), 0)); err != nil {
		t.Fatal(err)
	}
	if _, _, st := c.Findings(); !st.Partial {
		t.Errorf("not partial: %+v", st)
	}
}

func TestSetFindingsRefuses(t *testing.T) {
	c := findingsCapture(t)
	port, watch, spike, gap := kind(t, "scan.port"), kind(t, "watch"), kind(t, "spike.protocol"), kind(t, "context.gap")
	if err := c.SetFindings(set(t, port, 0, 1)); err != nil {
		t.Fatalf("a good set: %v", err)
	}
	if err := c.SetFindings(FindingSet{}); err != nil {
		t.Fatalf("an empty set: %v", err)
	}
	ctx := set(t, gap)
	ctx.Findings[0].Subject = Selection{}
	if err := c.SetFindings(ctx); err != nil {
		t.Fatalf("a context finding: %v", err)
	}
	mac := kind(t, "mac.change")
	toMAC := func(s *FindingSet) { // the finding becomes a MAC finding, which may carry frames and rows
		s.Findings[0].Kind, s.KindFlows[mac], s.KindFlows[port] = mac, s.KindFlows[port], nil
	}
	cases := map[string]func(s *FindingSet){
		"no kind":            func(s *FindingSet) { s.Findings[0].Kind = 0 },
		"kind past table":    func(s *FindingSet) { s.Findings[0].Kind = FindingKind(len(kindNames)) },
		"grade 0":            func(s *FindingSet) { s.Findings[0].Grade = 0 },
		"grade 4":            func(s *FindingSet) { s.Findings[0].Grade = GradeHigh + 1 },
		"two subject kinds":  func(s *FindingSet) { s.Findings[0].Subject.Endpoints = []EndpointID{0} },
		"subject unsorted":   func(s *FindingSet) { s.Findings[0].Subject.Flows = []FlowID{1, 0} },
		"subject past table": func(s *FindingSet) { s.Findings[0].Subject = Selection{Endpoints: []EndpointID{3}} },
		"subject too big":    func(s *FindingSet) { s.Findings[0].Subject = Selection{Endpoints: make([]EndpointID, maxFindingIDs+1)} },
		"flows repeated":     func(s *FindingSet) { s.Findings[0].Flows = []FlowID{0, 0} },
		"flow past table":    func(s *FindingSet) { s.Findings[0].Flows = []FlowID{0, 4} },
		"flow not in kind":   func(s *FindingSet) { s.KindFlows[port] = flowBits(4, 0) },
		"kind set too short": func(s *FindingSet) { s.KindFlows[port] = FlowBits{} },
		"kind set past flows": func(s *FindingSet) {
			s.KindFlows[port] = flowBits(4, 0, 1)
			s.KindFlows[port][0] |= 1 << 4
		},
		"kind set on no kind":  func(s *FindingSet) { s.KindFlows[0] = flowBits(4) },
		"kind sets too long":   func(s *FindingSet) { s.KindFlows = append(s.KindFlows, nil) },
		"omitted too long":     func(s *FindingSet) { s.Omitted = append(s.Omitted, 0) },
		"no span":              func(s *FindingSet) { s.Findings[0].Spans = nil },
		"empty span":           func(s *FindingSet) { s.Findings[0].Spans = []Window{{5, 5}} },
		"spans overlap":        func(s *FindingSet) { s.Findings[0].Spans = []Window{{0, 5}, {4, 9}} },
		"spans out of order":   func(s *FindingSet) { s.Findings[0].Spans = []Window{{6, 9}, {0, 5}} },
		"too many spans":       func(s *FindingSet) { s.Findings[0].Spans = make([]Window, maxSpans+1) },
		"too many numbers":     func(s *FindingSet) { s.Findings[0].Numbers = make([]Number, maxNumbers+1) },
		"rule on a scan":       func(s *FindingSet) { s.Findings[0].Rule = 1 },
		"proto on a scan":      func(s *FindingSet) { s.Findings[0].Proto = ProtoTCP },
		"frames on a scan":     func(s *FindingSet) { s.Findings[0].Frames = []uint64{1} },
		"MAC row on a scan":    func(s *FindingSet) { s.Findings[0].MACEntries = []uint32{0} },
		"frames unsorted":      func(s *FindingSet) { toMAC(s); s.Findings[0].Frames = []uint64{4, 2} },
		"frame 0":              func(s *FindingSet) { toMAC(s); s.Findings[0].Frames = []uint64{0} },
		"frame past capture":   func(s *FindingSet) { toMAC(s); s.Findings[0].Frames = []uint64{8} },
		"too many frames":      func(s *FindingSet) { toMAC(s); s.Findings[0].Frames = make([]uint64, maxFindingRows+1) },
		"MAC row, no table":    func(s *FindingSet) { toMAC(s); s.Findings[0].MACEntries = []uint32{0} },
		"MAC sender, no table": func(s *FindingSet) { toMAC(s); s.Findings[0].MACSenders = []uint32{0} },
		"context with flows":   func(s *FindingSet) { s.Findings[0].Kind = gap },
		"unread with findings": func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{port}, "x" },
		"unread unsorted":      func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{gap, spike}, "x" },
		"unread repeated":      func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{gap, gap}, "x" },
		"unread no kind":       func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{0}, "x" },
		"unread, no reason":    func(s *FindingSet) { s.Unread = []FindingKind{gap} },
		"reason, no unread":    func(s *FindingSet) { s.UnreadErr = "x" },
		"reason two lines":     func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{gap}, "a\nb" },
		"reason too long":      func(s *FindingSet) { s.Unread, s.UnreadErr = []FindingKind{gap}, strings.Repeat("x", 257) },
		"context kind set":     func(s *FindingSet) { s.KindFlows[gap] = s.KindFlows[port] },
		"duplicate identity":   func(s *FindingSet) { s.Findings = append(s.Findings, s.Findings[0]) },
	}
	for name, change := range cases {
		s := set(t, port, 0, 1)
		change(&s)
		err := c.SetFindings(s)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		t.Logf("%s: %v", name, err)
	}
	// Refusals change nothing: the last good set (the context finding) is still served.
	if list, _, _ := c.Findings(); len(list) != 1 || list[0].Kind != gap {
		t.Errorf("after refusals: %v", list)
	}
	// The kinds that may carry a rule, a protocol and frames.
	w := set(t, watch, 1)
	w.Findings[0].Rule = maxWatchRules - 1
	sp := set(t, spike)
	sp.Findings[0].Subject, sp.Findings[0].Proto = Selection{}, ProtoUDP
	fr := set(t, mac)
	fr.Findings[0].Subject, fr.Findings[0].Frames = Selection{Endpoints: []EndpointID{0}}, []uint64{1, 7}
	for _, s := range []FindingSet{w, sp, fr} {
		if err := c.SetFindings(s); err != nil {
			t.Errorf("%v: %v", s.Findings[0].Kind, err)
		}
	}
	w.Findings[0].Rule = maxWatchRules
	if c.SetFindings(w) == nil {
		t.Error("rule past 32 accepted")
	}
	// Two watch rules on the same flows are two findings (identity includes the rule).
	w.Findings[0].Rule = 0
	w2 := w.Findings[0]
	w2.Rule = 1
	w.Findings = append(w.Findings, w2)
	if err := c.SetFindings(w); err != nil {
		t.Errorf("two rules: %v", err)
	}
}

// TestSetFindingsTotalBounds: at most 10,000 findings and 1,048,576 flow IDs in all.
func TestSetFindingsTotalBounds(t *testing.T) {
	s := FindingSet{}
	for i := range maxFindings + 1 {
		s.Findings = append(s.Findings, Finding{Kind: FindingKind(1 + i%(len(kindNames)-1)), Grade: GradeLow,
			Subject: Selection{Endpoints: []EndpointID{EndpointID(i)}}, Spans: []Window{{0, 1}}})
	}
	if err := checkFindings(&s, maxFindings+1, 0, 0, 0, 0, 0); err == nil || !strings.Contains(err.Error(), "10001 findings") {
		t.Errorf("10,001 findings: %v", err)
	}
	perKind := FindingSet{}
	for i := range maxFindingsPerKind + 1 {
		perKind.Findings = append(perKind.Findings, Finding{Kind: 1, Grade: GradeLow,
			Subject: Selection{Endpoints: []EndpointID{EndpointID(i)}}, Spans: []Window{{0, 1}}})
	}
	if err := checkFindings(&perKind, maxFindingsPerKind+1, 0, 0, 0, 0, 0); err == nil || !strings.Contains(err.Error(), "more than 1000 findings of") {
		t.Errorf("1,001 of a kind: %v", err)
	}
	perKind.Findings = perKind.Findings[:maxFindingsPerKind]
	if err := checkFindings(&perKind, maxFindingsPerKind, 0, 0, 0, 0, 0); err != nil {
		t.Errorf("1,000 of a kind: %v", err)
	}
	flows := 300 * maxFindingIDs
	ids := make([]FlowID, maxFindingIDs)
	s = FindingSet{KindFlows: make([]FlowBits, len(kindNames))}
	for k := 1; k <= 40; k++ {
		s.KindFlows[k] = make(FlowBits, (flows+63)/64)
	}
	for i := range 257 {
		f := Finding{Kind: FindingKind(1 + i%40), Grade: GradeLow, Flows: make([]FlowID, maxFindingIDs), Spans: []Window{{0, 1}},
			Subject: Selection{Flows: []FlowID{FlowID(i)}}}
		for j := range ids {
			f.Flows[j] = FlowID(i*maxFindingIDs + j)
			s.KindFlows[f.Kind].Set(f.Flows[j])
		}
		s.Findings = append(s.Findings, f)
	}
	if err := checkFindings(&s, 0, 0, flows, 0, 0, 0); err == nil || !strings.Contains(err.Error(), "flow IDs in all") {
		t.Errorf("257 × 4,096 flow IDs: %v", err)
	}
	s.Findings = s.Findings[:256]
	if err := checkFindings(&s, 0, 0, flows, 0, 0, 0); err != nil {
		t.Errorf("256 × 4,096 flow IDs: %v", err)
	}
}

// waitMarks asks v for marks until they equal want.
func waitMarks(t *testing.T, v *View, want []bool) {
	t.Helper()
	var got []bool
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if _, got, _ = v.Findings(); slicesEqual(got, want) {
			return
		}
	}
	t.Fatalf("marks %v, want %v", got, want)
}

func slicesEqual(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFindingsMarks(t *testing.T) {
	c := findingsCapture(t)
	port, sweep, gap := kind(t, "scan.port"), kind(t, "scan.sweep"), kind(t, "context.gap")
	kf := make([]FlowBits, len(kindNames))
	kf[port], kf[sweep] = flowBits(4, 0), flowBits(4, 0, 1)
	s := FindingSet{KindFlows: kf, Findings: []Finding{
		{Kind: port, Grade: GradeLow, Subject: Selection{Flows: []FlowID{0}}, Flows: []FlowID{0}, Spans: []Window{{0, 1}}},
		{Kind: sweep, Grade: GradeLow, Subject: Selection{Endpoints: []EndpointID{2}}, Flows: []FlowID{0}, More: 1, Spans: []Window{{0, 1}}},
		{Kind: sweep, Grade: GradeLow, Subject: Selection{Endpoints: []EndpointID{1}}, Flows: []FlowID{1}, Spans: []Window{{0, 1}}},
		{Kind: gap, Grade: GradeLow, Spans: []Window{{0, 1}}},
	}}
	if err := c.SetFindings(s); err != nil {
		t.Fatal(err)
	}
	waitMarks(t, c.View, []bool{true, true, true, false})
	f, err := ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	udp := c.Filter(f)
	waitDone(t, udp)
	// Flow 1 (udp, .3 → .1) is in the view: the second finding through its subject (cut), the
	// third through its flows; the first finding's tcp flow isn't.
	waitMarks(t, udp, []bool{false, true, true, false})
	sel := udp.Select(Selection{Flows: []FlowID{0}})
	waitMarks(t, sel, []bool{false, true, true, false})
	// A direction with no packets doesn't mark: flow 1 has no packets from B (.1 → .3).
	f, _ = ParseFilter("src host 192.0.2.1 and udp")
	back := c.Filter(f)
	waitDone(t, back)
	waitMarks(t, back, []bool{false, false, false, false})
	udp.Release()
	if _, marks, _ := udp.Findings(); !slicesEqual(marks, []bool{false, false, false, false}) {
		t.Errorf("released view marks %v", marks)
	}
}

package engine

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The filter language (SPEC §5, D13, D67). Grammar:
//
//	expr      = and { ("or" | "||") and }
//	and       = unary { ("and" | "&&") unary }
//	unary     = ("not" | "!") unary | "(" expr ")" | primitive
//	primitive = "ip" | "ip6" | "icmp"
//	          | ["tcp" | "udp"] [dir] ("port" N | "portrange" N "-" N)
//	          | "tcp" | "udp"
//	          | [dir] "host" ADDR | [dir] "net" CIDR | dir (ADDR | CIDR)
//	          | "finding" [NAME]
//	dir       = "src" | "dst"
//
// ADDR is an IPv4 or IPv6 literal, CIDR an address and prefix length with no host bits set (D37);
// N is 0–65535. At most maxFilterTerms primitives (D38). Without dir,
// host, net and port match either side. Ports match TCP and UDP only. icmp matches ICMP and
// ICMPv6. NAME is a finding kind (scan.port) or family (scan) with flows; finding alone is any
// finding (D196 §4.3). There are no other names, no byte offsets and no inherited qualifiers: "port 80 or 443" is an
// error at "443". One evaluator serves the index and, later, live capture.

const (
	maxFilterLen   = 4096
	maxFilterDepth = 64
	// maxFilterTerms bounds the primitives in one expression (D38): the filter is evaluated twice
	// per flow, so its cost at the 3M-flow cap (D75) grows with its length.
	maxFilterTerms = 32
)

// Filter is a parsed filter expression: immutable and safe to share.
type Filter struct {
	expr    string
	root    node
	finding bool // it uses the finding keyword: its first at [fpos, fend)
	fpos    int
	fend    int
}

// String is the expression the filter was parsed from.
func (f *Filter) String() string { return f.expr }

// packetKey is what a filter sees of one packet.
type packetKey struct {
	src, dst     netip.Addr
	sport, dport uint16
	ipProto      uint8
	flow         FlowID
	kindFlows    []FlowBits // the served findings' flows by kind (finding); nil: none
}

// FilterError says what is wrong with an expression and where: [Pos, End) are byte offsets of
// the token at fault.
type FilterError struct {
	Pos, End int
	Msg      string
}

func (e *FilterError) Error() string { return fmt.Sprintf("%s (at %d)", e.Msg, e.Pos) }

// node is one part of a parsed filter.
type node interface{ eval(k *packetKey) bool }

type (
	orNode  struct{ a, b node }
	andNode struct{ a, b node }
	notNode struct{ a node }
	// protoNode matches IP protocol numbers.
	protoNode struct{ protos []uint8 }
	// familyNode matches IPv4 (v6 false) or IPv6.
	familyNode struct{ v6 bool }
	// addrNode matches an address or prefix on the source, destination or either side.
	addrNode struct {
		prefix   netip.Prefix
		src, dst bool
	}
	// portNode matches a port range on TCP and UDP packets, on either or one side.
	portNode struct {
		lo, hi   uint16
		src, dst bool
		protos   []uint8 // 6 and 17, or one of them
	}
	// findingNode matches the flows of the served findings of these kinds; nil: of any kind.
	findingNode struct{ kinds []FindingKind }
)

func (n orNode) eval(k *packetKey) bool  { return n.a.eval(k) || n.b.eval(k) }
func (n andNode) eval(k *packetKey) bool { return n.a.eval(k) && n.b.eval(k) }
func (n notNode) eval(k *packetKey) bool { return !n.a.eval(k) }
func (n protoNode) eval(k *packetKey) bool {
	for _, p := range n.protos {
		if k.ipProto == p {
			return true
		}
	}
	return false
}
func (n familyNode) eval(k *packetKey) bool { return k.src.Is6() == n.v6 }
func (n findingNode) eval(k *packetKey) bool {
	if n.kinds == nil {
		for _, b := range k.kindFlows {
			if b.Has(k.flow) {
				return true
			}
		}
		return false
	}
	for _, kind := range n.kinds {
		if int(kind) < len(k.kindFlows) && k.kindFlows[kind].Has(k.flow) {
			return true
		}
	}
	return false
}
func (n addrNode) eval(k *packetKey) bool {
	return (n.src && n.prefix.Contains(k.src)) || (n.dst && n.prefix.Contains(k.dst))
}
func (n portNode) eval(k *packetKey) bool {
	if !(protoNode{n.protos}).eval(k) {
		return false
	}
	in := func(p uint16) bool { return p >= n.lo && p <= n.hi }
	return (n.src && in(k.sport)) || (n.dst && in(k.dport))
}

type token struct {
	text     string
	pos, end int
}

// lex splits expr into words, parentheses and the operators && || !.
func lex(expr string) []token {
	var toks []token
	for i := 0; i < len(expr); {
		c := expr[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')' || c == '!':
			toks = append(toks, token{expr[i : i+1], i, i + 1})
			i++
		case (c == '&' || c == '|') && i+1 < len(expr) && expr[i+1] == c:
			toks = append(toks, token{expr[i : i+2], i, i + 2})
			i += 2
		default:
			j := i
			for j < len(expr) && !strings.ContainsRune(" \t\n\r()!", rune(expr[j])) &&
				!((expr[j] == '&' || expr[j] == '|') && j+1 < len(expr) && expr[j+1] == expr[j]) {
				j++
			}
			if j == i { // a lone & or |
				j = i + 1
			}
			toks = append(toks, token{expr[i:j], i, j})
			i = j
		}
	}
	return toks
}

type parser struct {
	expr    string
	toks    []token
	i       int
	depth   int
	terms   int
	finding *token // the first finding keyword
}

func (p *parser) peek() (token, bool) {
	if p.i < len(p.toks) {
		return p.toks[p.i], true
	}
	return token{pos: len(p.expr), end: len(p.expr)}, false
}

func (p *parser) fail(t token, format string, args ...any) *FilterError {
	return &FilterError{Pos: t.pos, End: t.end, Msg: fmt.Sprintf(format, args...)}
}

// ParseFilter parses expr (SPEC §5). Its error is always a *FilterError pointing at the token at
// fault.
func ParseFilter(expr string) (*Filter, error) {
	if len(expr) > maxFilterLen {
		return nil, &FilterError{Pos: maxFilterLen, End: len(expr), Msg: fmt.Sprintf("filter longer than %d characters", maxFilterLen)}
	}
	p := &parser{expr: expr, toks: lex(expr)}
	if len(p.toks) == 0 {
		return nil, &FilterError{Pos: 0, End: len(expr), Msg: "empty filter"}
	}
	root, err := p.or()
	if err != nil {
		return nil, err
	}
	if t, ok := p.peek(); ok {
		if isPrimitiveStart(t.text) || isLiteral(t.text) {
			return nil, p.fail(t, "%q: expected \"and\" or \"or\" before it", t.text)
		}
		return nil, p.fail(t, "unexpected %q", t.text)
	}
	f := &Filter{expr: expr, root: root}
	if t := p.finding; t != nil {
		f.finding, f.fpos, f.fend = true, t.pos, t.end
	}
	return f, nil
}

func (p *parser) or() (node, error) {
	a, err := p.and()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || (t.text != "or" && t.text != "||") {
			return a, nil
		}
		p.i++
		b, err := p.and()
		if err != nil {
			return nil, err
		}
		a = orNode{a, b}
	}
}

func (p *parser) and() (node, error) {
	a, err := p.unary()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || (t.text != "and" && t.text != "&&") {
			return a, nil
		}
		p.i++
		b, err := p.unary()
		if err != nil {
			return nil, err
		}
		a = andNode{a, b}
	}
}

func (p *parser) unary() (node, error) {
	t, ok := p.peek()
	if !ok {
		return nil, p.fail(t, "expression ends too early")
	}
	if p.depth++; p.depth > maxFilterDepth {
		return nil, p.fail(t, "nested more than %d deep", maxFilterDepth)
	}
	defer func() { p.depth-- }()
	switch t.text {
	case "not", "!":
		p.i++
		a, err := p.unary()
		if err != nil {
			return nil, err
		}
		return notNode{a}, nil
	case "(":
		p.i++
		a, err := p.or()
		if err != nil {
			return nil, err
		}
		c, ok := p.peek()
		if !ok || c.text != ")" {
			return nil, p.fail(c, "expected \")\" to close the \"(\" at %d", t.pos)
		}
		p.i++
		return a, nil
	}
	return p.primitive()
}

func isPrimitiveStart(s string) bool {
	switch s {
	case "ip", "ip6", "icmp", "tcp", "udp", "src", "dst", "host", "net", "port", "portrange", "finding":
		return true
	}
	return false
}

func isLiteral(s string) bool {
	if _, err := strconv.ParseUint(s, 10, 64); err == nil {
		return true
	}
	return strings.ContainsAny(s, ".:")
}

func (p *parser) next() (token, bool) {
	t, ok := p.peek()
	if ok {
		p.i++
	}
	return t, ok
}

func (p *parser) primitive() (node, error) {
	t, _ := p.next()
	if p.terms++; p.terms > maxFilterTerms {
		return nil, p.fail(t, "more than %d terms", maxFilterTerms)
	}
	switch t.text {
	case "ip":
		return familyNode{false}, nil
	case "ip6":
		return familyNode{true}, nil
	case "icmp":
		return protoNode{[]uint8{1, 58}}, nil
	case "tcp", "udp":
		proto := uint8(6)
		if t.text == "udp" {
			proto = 17
		}
		if n, ok := p.peek(); ok && (n.text == "src" || n.text == "dst" || n.text == "port" || n.text == "portrange") {
			return p.portPrimitive([]uint8{proto})
		}
		return protoNode{[]uint8{proto}}, nil
	case "src", "dst", "host", "net", "port", "portrange":
		p.i--
		if n, ok := p.lookAfterDir(); ok && (n == "port" || n == "portrange") {
			return p.portPrimitive([]uint8{6, 17})
		}
		return p.addrPrimitive()
	case "finding":
		if p.finding == nil {
			p.finding = &t
		}
		return p.findingPrimitive()
	case ")":
		return nil, p.fail(t, "unexpected \")\"")
	case "and", "or", "&&", "||":
		return nil, p.fail(t, "%q needs an expression before it", t.text)
	}
	if t.end == len(p.expr) && t.pos == t.end {
		return nil, p.fail(t, "expression ends too early")
	}
	if isLiteral(t.text) {
		return nil, p.fail(t, "%q needs a primitive before it, such as \"host\" or \"port\"", t.text)
	}
	return nil, p.fail(t, "unknown word %q", t.text)
}

// findingPrimitive is what follows "finding": a kind or family name, taken before any test for
// a literal since kind names hold a dot, or nothing.
func (p *parser) findingPrimitive() (node, error) {
	t, ok := p.peek()
	switch {
	case !ok, isPrimitiveStart(t.text):
		return findingNode{}, nil
	}
	switch t.text {
	case "and", "or", "&&", "||", "not", "!", "(", ")":
		return findingNode{}, nil
	}
	p.i++
	var kinds []FindingKind
	if k, ok := KindByName(t.text); ok {
		kinds = []FindingKind{k}
	} else {
		for _, k := range Kinds() {
			if k.Family() == t.text {
				kinds = append(kinds, k)
			}
		}
	}
	switch {
	case kinds == nil:
		return nil, p.fail(t, "%q is no finding kind or family, such as scan or scan.port", t.text)
	case kinds[0].Context():
		return nil, p.fail(t, "%q findings have no flows to match", t.text)
	}
	return findingNode{kinds}, nil
}

// UsesFindings reports whether f uses the finding keyword and where its first is, as byte offsets
// [pos, end) of the expression: a watch rule can't (D196 K5).
func (f *Filter) UsesFindings() (pos, end int, ok bool) {
	return f.fpos, f.fend, f.finding
}

// lookAfterDir returns the word after an optional src or dst, without consuming anything.
func (p *parser) lookAfterDir() (string, bool) {
	i := p.i
	if i < len(p.toks) && (p.toks[i].text == "src" || p.toks[i].text == "dst") {
		i++
	}
	if i < len(p.toks) {
		return p.toks[i].text, true
	}
	return "", false
}

// dir reads an optional src or dst: which sides a primitive tests.
func (p *parser) dir() (src, dst bool) {
	if t, ok := p.peek(); ok && (t.text == "src" || t.text == "dst") {
		p.i++
		return t.text == "src", t.text == "dst"
	}
	return true, true
}

func (p *parser) portPrimitive(protos []uint8) (node, error) {
	src, dst := p.dir()
	kw, ok := p.next()
	if !ok || (kw.text != "port" && kw.text != "portrange") {
		return nil, p.fail(kw, "expected \"port\" or \"portrange\"")
	}
	v, ok := p.next()
	if !ok {
		return nil, p.fail(v, "%q needs a number", kw.text)
	}
	n := portNode{src: src, dst: dst, protos: protos}
	if kw.text == "port" {
		port, err := parsePort(v.text)
		if err != nil {
			return nil, p.fail(v, "%q is not a port (0–65535)", v.text)
		}
		n.lo, n.hi = port, port
		return n, nil
	}
	lo, hi, found := strings.Cut(v.text, "-")
	a, errA := parsePort(lo)
	b, errB := parsePort(hi)
	if !found || errA != nil || errB != nil || a > b {
		return nil, p.fail(v, "%q is not a port range such as 1024-2047", v.text)
	}
	n.lo, n.hi = a, b
	return n, nil
}

func parsePort(s string) (uint16, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	return uint16(v), err
}

func (p *parser) addrPrimitive() (node, error) {
	src, dst := p.dir()
	kw, ok := p.peek()
	if !ok {
		return nil, p.fail(kw, "expected \"host\", \"net\", \"port\" or an address")
	}
	isNet := false
	switch kw.text {
	case "host":
		p.i++
	case "net":
		p.i++
		isNet = true
	default:
		if src == dst { // neither src nor dst, so a keyword was required
			return nil, p.fail(kw, "unknown word %q", kw.text)
		}
	}
	v, ok := p.next()
	if !ok {
		return nil, p.fail(v, "expected an address")
	}
	if strings.Contains(v.text, "/") {
		pre, err := netip.ParsePrefix(v.text)
		if err != nil || (kw.text == "host") {
			return nil, p.fail(v, "%q is not an address", v.text)
		}
		if pre != pre.Masked() { // like tcpdump (D37)
			return nil, p.fail(v, "%q has host bits set: did you mean %s?", v.text, pre.Masked())
		}
		if pre.Addr().Is4In6() && pre.Bits() >= 96 { // IPv4 packets are matched unmapped
			pre = netip.PrefixFrom(pre.Addr().Unmap(), pre.Bits()-96)
		}
		return addrNode{prefix: pre, src: src, dst: dst}, nil
	}
	a, err := netip.ParseAddr(v.text)
	if err != nil || a.Zone() != "" {
		if isNet {
			return nil, p.fail(v, "%q is not a network such as 10.0.0.0/8", v.text)
		}
		return nil, p.fail(v, "%q is not an IP address (names are not looked up)", v.text)
	}
	if isNet {
		return nil, p.fail(v, "%q needs a prefix length, such as %s/24", v.text, v.text)
	}
	return addrNode{prefix: netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), src: src, dst: dst}, nil
}

// matchKey reports whether f matches one packet; for live capture later and for the index.
func (f *Filter) matchKey(k *packetKey) bool {
	if k.src.Is4In6() || k.dst.Is4In6() {
		u := *k
		u.src, u.dst = k.src.Unmap(), k.dst.Unmap()
		return f.root.eval(&u)
	}
	return f.root.eval(k)
}

// flowSet says, per flow and direction (flow<<1 | 1 if sent by the flow's B), whether a filter
// matches its packets; a nil set matches everything, and a flow past a non-nil set's end
// matches nothing (not evaluated yet, #10). A filter needs only addresses, ports and protocol,
// all fixed per flow and direction, so it is evaluated twice per flow, not per packet (D67).
type flowSet []bool

func (s flowSet) has(flowDir uint32) bool {
	if s == nil {
		return true
	}
	i := int(flowDir&flowMask)<<1 | int(flowDir>>31)
	return i < len(s) && s[i]
}

// flowStep is how many flows the pass evaluates between publishing them to queries.
var flowStep = 1 << 14

// filterPass is a filtered view's flow set and its pass, both built on the pass's own goroutine
// so no query waits for them (#10). The pass evaluates the filter for new flows without holding
// the index's lock, publishing them flowStep at a time; queries mask by the flows evaluated so
// far, so until the set is complete they undercount and never overcount. Then, chunk by chunk as
// indexing seals them, it builds the filter's per-block totals, so filtered activity costs what
// unfiltered does (D67). s.mu is a leaf: x.mu is never taken while holding it.
//
// A pass whose filter uses finding is built for one findings identity (findingsIdent) and is
// reset in place, from nothing, when the capture's moves (D196 §4.3, §11 (b)); its goroutine
// then lives until its view is released or the capture closes. While no list is set and
// detection hasn't reached a final phase, it evaluates no flows: its view matches nothing.
type filterPass struct {
	f        *Filter
	mu       sync.Mutex
	set      flowSet         // the flows evaluated so far; never nil
	blocks   [][]protoTotals // per chunk passed: the filter's totals per block
	ident    findingsIdent   // what the set is built for (finding only)
	epoch    uint64          // moves on every reset
	passed   atomic.Int64
	finished atomic.Bool
	stopped  atomic.Bool // its view was released

	kindFlows []FlowBits // the findings evaluated against; the pass goroutine's own
}

func newFilterPass(f *Filter) *filterPass { return &filterPass{f: f, set: flowSet{}} }

// flows returns the flow set evaluated so far; nil for an unfiltered view. Cheap: no evaluation.
func (s *filterPass) flows() flowSet {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set[:len(s.set):len(s.set)]
}

// state returns the flow set evaluated so far, the pass's epoch and whether it had finished.
func (s *filterPass) state() (flowSet, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set[:len(s.set):len(s.set)], s.epoch, s.finished.Load()
}

// done reports whether the pass has caught up with a finished index for the capture's findings
// identity as it is now: false again once that moves (D196 §11 (b)).
func (s *filterPass) done(x *index) bool {
	if !s.f.finding {
		return s.finished.Load()
	}
	id, _ := x.findingsIdent()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finished.Load() && s.ident == id
}

// filtered returns the pass's block totals of chunk ci, or nil if it hasn't got there.
func (s *filterPass) filtered(ci int) []protoTotals {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ci < len(s.blocks) {
		return s.blocks[ci]
	}
	return nil
}

// run is the pass: it steps until it has caught up with a finished index or the capture
// closes. Spike S12 measures its rate.
func (s *filterPass) run(x *index) {
	for !x.closed.Load() && !s.stopped.Load() {
		switch s.step(x) {
		case stepDone:
			if !s.f.finding {
				return
			}
			time.Sleep(20 * time.Millisecond) // until the findings identity moves
		case stepIdle:
			time.Sleep(20 * time.Millisecond)
		}
	}
}

type stepResult int

const (
	stepMore stepResult = iota // did some work; step again
	stepIdle                   // caught up with an index still being built
	stepDone                   // caught up with a finished index, or the capture closed
)

// step evaluates the flows indexed so far, then passes the next chunk they cover.
func (s *filterPass) step(x *index) stepResult {
	// One snapshot of the tables, chunks and finished: every chunk in it holds only flows in it.
	// Table entries never change once published, so the snapshot is read without the lock.
	x.mu.RLock()
	flows, eps, chunks, finished := x.flows[:len(x.flows):len(x.flows)], x.endpoints[:len(x.endpoints):len(x.endpoints)], len(x.chunks), x.finished
	x.mu.RUnlock()
	if x.closed.Load() {
		return stepDone
	}
	if s.f.finding {
		id, kf := x.findingsIdent()
		s.mu.Lock()
		reset := id != s.ident || s.epoch == 0
		s.mu.Unlock()
		if reset { // only this goroutine writes the set: fresh slices, so no query's snapshot changes
			s.finished.Store(false)
			s.passed.Store(0)
			s.mu.Lock()
			s.set, s.blocks, s.ident = flowSet{}, nil, id
			s.epoch++
			s.mu.Unlock()
			s.kindFlows = kf
			x.changes.Add(1)
		}
		if id.waiting {
			return stepIdle
		}
	}
	s.mu.Lock()
	evaluated, next := len(s.set)/2, len(s.blocks)
	s.mu.Unlock()
	if evaluated < len(flows) { // only this goroutine appends to the set
		add := make(flowSet, 0, 2*flowStep)
		for _, fl := range flows[evaluated:min(evaluated+flowStep, len(flows))] {
			k := packetKey{src: eps[fl.A].Addr, dst: eps[fl.B].Addr, sport: fl.APort, dport: fl.BPort, ipProto: fl.IPProto,
				flow: fl.ID, kindFlows: s.kindFlows}
			fromA := s.f.matchKey(&k)
			k.src, k.dst, k.sport, k.dport = k.dst, k.src, k.dport, k.sport
			add = append(add, fromA, s.f.matchKey(&k))
		}
		s.mu.Lock()
		s.set = append(s.set, add...)
		s.mu.Unlock()
		x.changes.Add(1)
		return stepMore
	}
	if next < chunks { // the set covers every flow of the snapshot, so of this chunk
		fs := s.flows()
		x.mu.RLock()
		if next >= len(x.chunks) { // released since the snapshot
			x.mu.RUnlock()
			return stepDone
		}
		c := &x.chunks[next]
		bt := make([]protoTotals, len(c.blocks))
		for bi := range c.blocks {
			for _, r := range x.readBlock(next, bi) {
				if fs.has(r.flow) {
					t := &bt[bi][x.flows[r.flow&flowMask].Proto]
					t.Packets++
					t.Bytes += int64(r.size)
				}
			}
		}
		n := c.n
		x.mu.RUnlock()
		s.mu.Lock()
		s.blocks = append(s.blocks, bt)
		s.mu.Unlock()
		s.passed.Add(int64(n))
		x.changes.Add(1)
		return stepMore
	}
	if finished {
		if !s.finished.Swap(true) {
			x.changes.Add(1)
		}
		return stepDone
	}
	return stepIdle
}

// FlowDirBits is two bits per flow, one per direction: bit 2·id for the packets sent by the
// flow's A, 2·id+1 for those sent by its B.
type FlowDirBits []uint64

// Has reports whether id's bit for the direction is set.
func (b FlowDirBits) Has(id FlowID, fromB bool) bool {
	i := uint64(id)<<1 | b2u(fromB)
	return i>>6 < uint64(len(b)) && b[i>>6]&(1<<(i&63)) != 0
}

func b2u(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}

// MatchFlows evaluates each filter on every flow, each direction, in one pass over the flow
// table off the caller's lock (D196 D4, C3): watch rules. Refuses a filter using finding (K5),
// naming its index. Returns ErrIndexing before indexing
// has ended, ErrClosed once the capture is closed, and ctx's error once it is done.
func (c *Capture) MatchFlows(ctx context.Context, fs []*Filter) ([]FlowDirBits, error) {
	x := c.x
	x.mu.RLock()
	closed, finished := x.closed.Load(), x.finished
	flows, eps := x.flows[:len(x.flows):len(x.flows)], x.endpoints[:len(x.endpoints):len(x.endpoints)]
	x.mu.RUnlock()
	switch {
	case closed:
		return nil, ErrClosed
	case !finished:
		return nil, ErrIndexing
	}
	for i, f := range fs {
		if f.finding {
			return nil, fmt.Errorf("engine: watch rule %d uses \"finding\"", i)
		}
	}
	out := make([]FlowDirBits, len(fs))
	for i := range out {
		out[i] = make(FlowDirBits, (2*len(flows)+63)/64)
	}
	var k, r packetKey // outside the loop: matchKey takes their addresses, so they live on the heap
	for id, fl := range flows {
		if id%flowStep == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		k = packetKey{src: eps[fl.A].Addr, dst: eps[fl.B].Addr, sport: fl.APort, dport: fl.BPort, ipProto: fl.IPProto}
		r = packetKey{src: k.dst, dst: k.src, sport: k.dport, dport: k.sport, ipProto: k.ipProto}
		word, bit := id>>5, uint(id)%32*2
		for i, f := range fs {
			if f.matchKey(&k) {
				out[i][word] |= 1 << bit
			}
			if f.matchKey(&r) {
				out[i][word] |= 2 << bit
			}
		}
	}
	return out, ctx.Err()
}

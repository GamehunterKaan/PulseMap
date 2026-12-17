package engine

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Findings (D148, D196): what stands out in a capture. Package detect finds them; the engine
// keeps them, bounded (D25), and answers the panes. The engine never imports detect.

// FindingKind names what a finding is: an index into the engine's kind table, never 0.
type FindingKind uint16

// kindNames is the kind table (D192): `family.kind`, never renamed once released. Index 0 is
// no kind. New kinds are appended; a replaced name stays as an alias.
var kindNames = [...]string{
	"",
	"scan.port", "scan.sweep", "scan.ping", "scan.slow", "scan.odd-flags", "scan.udp",
	"conn.syn-flood", "conn.half-open", "conn.failed", "conn.resets", "conn.repeated",
	"outlier.fan-out", "outlier.fan-in",
	"spike.capture", "spike.protocol", "spike.endpoint", "spike.conversation", "spike.broadcast",
	"icmp-msg.burst", "icmp-msg.unreachable", "icmp-msg.redirect", "icmp-msg.time-exceeded", "icmp-msg.router-adv",
	"beacon.connection",
	"pattern.long-lived", "pattern.amplification", "pattern.dns-volume", "pattern.dhcp-servers", "pattern.asymmetric",
	"header.odd-address", "header.ip-proto", "header.fragments", "header.ttl",
	"health.resent", "health.zero-window", "health.dup-ack",
	"mac.change", "mac.two-macs", "mac.gratuitous", "mac.sweep",
	"context.table-full", "context.gap", "context.one-way", "context.out-of-order", "context.repeats",
	"watch",
}

var (
	kindByName     = map[string]FindingKind{}
	kindWatch      FindingKind
	kindSpikeProto FindingKind
)

func init() {
	for i, n := range kindNames[1:] {
		kindByName[n] = FindingKind(i + 1)
	}
	kindWatch, kindSpikeProto = kindByName["watch"], kindByName["spike.protocol"]
}

// Kinds returns every kind, in the table's order.
func Kinds() []FindingKind {
	ks := make([]FindingKind, len(kindNames)-1)
	for i := range ks {
		ks[i] = FindingKind(i + 1)
	}
	return ks
}

// KindByName returns the kind with this name (`scan.port`), if there is one.
func KindByName(name string) (FindingKind, bool) {
	k, ok := kindByName[name]
	return k, ok
}

func (k FindingKind) valid() bool { return k > 0 && int(k) < len(kindNames) }

// String is the kind's name, or "" for no kind.
func (k FindingKind) String() string {
	if !k.valid() {
		return ""
	}
	return kindNames[k]
}

// Family is the part of the name before its dot (`scan`); the whole name if it has none.
func (k FindingKind) Family() string {
	n := k.String()
	if i := strings.IndexByte(n, '.'); i >= 0 {
		return n[:i]
	}
	return n
}

// Context reports a kind that qualifies the others and has no flows (a table cap reached, a gap,
// one direction only): the pane always shows it, and it never matches a filter.
func (k FindingKind) Context() bool { return k.Family() == "context" }

// Grade is a finding's strength.
type Grade uint8

const (
	GradeLow Grade = iota + 1
	GradeMedium
	GradeHigh
)

// Finding is one thing that stands out. IDs and numbers only, never text: detect words it.
type Finding struct {
	Kind                   FindingKind
	Grade                  Grade
	Subject                Selection // one kind set (D89(1)), each sorted and distinct: what selecting it selects
	Flows                  []FlowID  // the flows it is made of, sorted and distinct
	More                   uint32    // flows left out of Flows
	Spans                  []Window  // when, sorted, not overlapping; may be negative (M4)
	Numbers                []Number  // the evidence
	Rule                   uint16    // the watch rule's index, for the watch kind only
	Proto                  Proto     // for spike.protocol only
	Frames                 []uint64  // ARP frames of a MAC finding, sorted (D191(1))
	MACEntries, MACSenders []uint32  // rows of the MAC table, for MAC findings
}

// Number is one piece of evidence. Its key and unit are detect's; the engine never reads them.
type Number struct {
	Key   uint16
	Value int64
}

// FlowBits is one bit per flow ID: bit i%64 of word i/64, of length (len(Flows())+63)/64.
type FlowBits []uint64

// Has reports whether id's bit is set.
func (b FlowBits) Has(id FlowID) bool { return int(id>>6) < len(b) && b[id>>6]&(1<<(id&63)) != 0 }

// Set sets id's bit; the slice must be long enough.
func (b FlowBits) Set(id FlowID) { b[id>>6] |= 1 << (id & 63) }

// FindingSet is what detect hands the engine. The engine keeps its slices as given: the caller
// never modifies them afterwards.
type FindingSet struct {
	Key       [32]byte   // detect's: what the set was computed with; opaque to the engine
	Findings  []Finding  // in detect's order
	KindFlows []FlowBits // by kind: every flow of every finding of that kind, uncut; nil if none
	Omitted   []uint32   // by kind: findings left out past the per-kind cap
	// Unread is the kinds not looked for because their packets couldn't be read (a damaged index),
	// sorted, distinct, none with findings here; UnreadErr says why, one line of at most 256
	// bytes, set exactly when Unread is. A set with Unread is never kept in the index cache.
	Unread    []FindingKind
	UnreadErr string
}

// The bounds of a FindingSet (D25, D196).
const (
	maxFindingsPerKind = 1000
	maxFindings        = 10000
	maxFindingIDs      = 4096 // Flows, and Subject's IDs, per finding
	maxSpans           = 16
	maxNumbers         = 16
	maxFindingRows     = 16 // Frames, MACEntries, MACSenders, per finding
	maxSetIDs          = 1 << 20
	maxWatchRules      = 32
)

// FindingsPhase is where detection stands for a capture.
type FindingsPhase uint8

const (
	FindingsNone     FindingsPhase = iota // nobody attached detection; final
	FindingsExpected                      // detection said findings are coming
	FindingsRunning                       // Done of Total
	FindingsDone                          // final
	FindingsFailed                        // final; Err
	FindingsStopped                       // final: detection was cancelled
)

// FindingsState says where detection stands and what the served list is.
type FindingsState struct {
	Phase       FindingsPhase
	Done, Total int64
	Partial     bool          // the served list is of a partly read capture (indexing was cancelled)
	Fresh       bool          // the served list is from the current run, not an earlier one
	NotKept     bool          // the served list isn't in the index cache
	Gen         uint64        // moves on every SetFindings, never on a phase change
	Omitted     []uint32      // the served set's, by kind
	Unread      []FindingKind // the served set's: kinds not looked for, the list is right for the rest
	UnreadErr   string        // the served set's: why
	Err         error
}

// ErrClosed is returned by calls on a closed capture.
var ErrClosed = errors.New("engine: the capture is closed")

// findingsStore is a capture's findings and their state. mu is a leaf.
type findingsStore struct {
	mu    sync.Mutex
	set   FindingSet
	state FindingsState
	setAt bool // a list has been set on this capture
}

// findingsIdent is what a finding filter's pass is built for: the list served, and whether its
// view waits for one (no list set and detection not in a final phase, D196 K3).
type findingsIdent struct {
	gen     uint64
	waiting bool
}

// findingsIdent returns the capture's findings identity and the served list's flows by kind.
func (x *index) findingsIdent() (findingsIdent, []FlowBits) {
	s := &x.findings
	s.mu.Lock()
	defer s.mu.Unlock()
	final := s.state.Phase != FindingsExpected && s.state.Phase != FindingsRunning
	return findingsIdent{gen: s.state.Gen, waiting: !final && !s.setAt}, s.set.KindFlows
}

func (x *index) changeFindings(f func(s *findingsStore)) {
	if x.closed.Load() {
		return
	}
	s := &x.findings
	s.mu.Lock()
	f(s)
	s.mu.Unlock()
	x.changes.Add(1)
}

// ExpectFindings says findings are coming: detection calls it at once when it is attached.
func (c *Capture) ExpectFindings() {
	c.x.changeFindings(func(s *findingsStore) {
		s.state.Phase, s.state.Done, s.state.Total, s.state.Fresh, s.state.Err = FindingsExpected, 0, 0, false, nil
	})
}

// FindingsProgress says detection is running and how far it is.
func (c *Capture) FindingsProgress(done, total int64) {
	c.x.changeFindings(func(s *findingsStore) {
		s.state.Phase, s.state.Done, s.state.Total = FindingsRunning, done, total
	})
}

// EndFindings says detection ended without a new list: failed if err is set, else stopped. The
// list served stays.
func (c *Capture) EndFindings(err error) {
	c.x.changeFindings(func(s *findingsStore) {
		s.state.Phase, s.state.Err = FindingsStopped, err
		if err != nil {
			s.state.Phase = FindingsFailed
		}
	})
}

// SetFindings checks s against the bounds and the capture's tables and, if it holds, serves it in
// place of the previous list: the phase becomes Done. Refused whole otherwise, changing nothing.
// Detection calls it once indexing has ended.
func (c *Capture) SetFindings(s FindingSet) error {
	x := c.x
	if x.closed.Load() {
		return ErrClosed
	}
	x.mu.RLock()
	me, ms := x.macRows()
	err := checkFindings(&s, len(x.endpoints), len(x.convs), len(x.flows), x.stats.Frames, me, ms)
	x.mu.RUnlock()
	if err != nil {
		return err
	}
	if x.closed.Load() {
		return ErrClosed
	}
	partial := x.cancelled.Load()
	x.changeFindings(func(st *findingsStore) {
		st.set, st.setAt = s, true
		st.state.Gen++
		st.state.Phase, st.state.Fresh, st.state.Partial, st.state.Err = FindingsDone, true, partial, nil
		st.state.Omitted, st.state.NotKept = s.Omitted, true
		st.state.Unread, st.state.UnreadErr = s.Unread, s.UnreadErr
	})
	if c.entry != nil {
		c.entry.saveFindings(x)
	}
	return nil
}

func badFinding(i int, format string, args ...any) error {
	return fmt.Errorf("engine: finding %d: %s", i, fmt.Sprintf(format, args...))
}

// sortedIDs reports whether ids are strictly ascending and below n.
// macRows is the MAC table's rows: entries and senders. Under mu.
func (x *index) macRows() (entries, senders int) {
	if x.macs == nil {
		return 0, 0
	}
	return len(x.macs.Entries), len(x.macs.Senders)
}

func sortedIDs[T ~uint32](ids []T, n int) bool {
	for i, id := range ids {
		if int(id) >= n || (i > 0 && id <= ids[i-1]) {
			return false
		}
	}
	return true
}

// checkFindings checks every bound of D196 §3 against tables of these sizes.
func checkFindings(s *FindingSet, eps, convs, flows int, frames int64, macEntries, macSenders int) error {
	nk := len(kindNames)
	words := (flows + 63) / 64
	if len(s.Findings) > maxFindings {
		return fmt.Errorf("engine: %d findings, at most %d", len(s.Findings), maxFindings)
	}
	if len(s.KindFlows) > nk || len(s.Omitted) > nk {
		return errors.New("engine: KindFlows or Omitted longer than the kind table")
	}
	unread := make([]bool, nk)
	for i, k := range s.Unread {
		if !k.valid() || (i > 0 && k <= s.Unread[i-1]) {
			return errors.New("engine: Unread not sorted, distinct, known kinds")
		}
		if (int(k) < len(s.KindFlows) && s.KindFlows[k] != nil) || (int(k) < len(s.Omitted) && s.Omitted[k] != 0) {
			return fmt.Errorf("engine: Unread kind %s has findings", k)
		}
		unread[k] = true
	}
	if (len(s.Unread) == 0) != (s.UnreadErr == "") || len(s.UnreadErr) > 256 || strings.ContainsAny(s.UnreadErr, "\r\n") {
		return errors.New("engine: UnreadErr must be one line of at most 256 bytes, set exactly when Unread is")
	}
	for k, b := range s.KindFlows {
		if b == nil {
			continue
		}
		if k == 0 || FindingKind(k).Context() {
			return fmt.Errorf("engine: KindFlows[%d] for no kind or a context kind", k)
		}
		if len(b) != words {
			return fmt.Errorf("engine: KindFlows[%d] has %d words, want %d", k, len(b), words)
		}
		if flows%64 != 0 && b[words-1]>>(flows%64) != 0 {
			return fmt.Errorf("engine: KindFlows[%d] names a flow past the table", k)
		}
	}
	perKind := make([]int, nk)
	var flowIDs, subjectIDs int
	seen := make(map[string]int, len(s.Findings))
	for i := range s.Findings {
		f := &s.Findings[i]
		if !f.Kind.valid() {
			return badFinding(i, "no such kind %d", f.Kind)
		}
		if unread[f.Kind] {
			return badFinding(i, "%s is in Unread", f.Kind)
		}
		if perKind[f.Kind]++; perKind[f.Kind] > maxFindingsPerKind {
			return badFinding(i, "more than %d findings of %s", maxFindingsPerKind, f.Kind)
		}
		if f.Grade < GradeLow || f.Grade > GradeHigh {
			return badFinding(i, "grade %d", f.Grade)
		}
		sub := f.Subject
		sets := 0
		for _, n := range []int{len(sub.Endpoints), len(sub.Conversations), len(sub.Flows)} {
			if n > 0 {
				sets++
			}
		}
		nsub := len(sub.Endpoints) + len(sub.Conversations) + len(sub.Flows)
		if sets > 1 || nsub > maxFindingIDs || !sortedIDs(sub.Endpoints, eps) ||
			!sortedIDs(sub.Conversations, convs) || !sortedIDs(sub.Flows, flows) {
			return badFinding(i, "the subject holds more than one kind, more than %d IDs, or IDs unsorted or outside the tables", maxFindingIDs)
		}
		if len(f.Flows) > maxFindingIDs || !sortedIDs(f.Flows, flows) {
			return badFinding(i, "more than %d flows, or flows unsorted or outside the table", maxFindingIDs)
		}
		if f.Kind.Context() && (len(f.Flows) > 0 || f.More > 0) {
			return badFinding(i, "a context finding with flows")
		}
		if len(f.Flows) > 0 {
			kf := FlowBits(nil)
			if int(f.Kind) < len(s.KindFlows) {
				kf = s.KindFlows[f.Kind]
			}
			for _, id := range f.Flows {
				if !kf.Has(id) {
					return badFinding(i, "flow %d is missing from KindFlows", id)
				}
			}
		}
		if len(f.Spans) == 0 || len(f.Spans) > maxSpans {
			return badFinding(i, "%d spans, want 1 to %d", len(f.Spans), maxSpans)
		}
		for j, w := range f.Spans {
			if w.End <= w.Start || (j > 0 && w.Start < f.Spans[j-1].End) {
				return badFinding(i, "spans empty, out of order or overlapping")
			}
		}
		if len(f.Numbers) > maxNumbers {
			return badFinding(i, "more than %d numbers", maxNumbers)
		}
		if (f.Kind == kindWatch && f.Rule >= maxWatchRules) || (f.Kind != kindWatch && f.Rule != 0) {
			return badFinding(i, "rule %d on %s", f.Rule, f.Kind)
		}
		if f.Proto > ProtoICMP || (f.Kind != kindSpikeProto && f.Proto != ProtoOther) {
			return badFinding(i, "protocol %d on %s", f.Proto, f.Kind)
		}
		if len(f.Frames) > maxFindingRows || len(f.MACEntries) > maxFindingRows || len(f.MACSenders) > maxFindingRows {
			return badFinding(i, "more than %d frames or MAC rows", maxFindingRows)
		}
		for j, fr := range f.Frames {
			if fr == 0 || int64(fr) > frames || (j > 0 && fr <= f.Frames[j-1]) {
				return badFinding(i, "frames unsorted or past the capture")
			}
		}
		if f.Kind.Family() != "mac" && len(f.Frames)+len(f.MACEntries)+len(f.MACSenders) > 0 {
			return badFinding(i, "frames or MAC rows on %s", f.Kind)
		}
		if !sortedIDs(f.MACEntries, macEntries) || !sortedIDs(f.MACSenders, macSenders) {
			return badFinding(i, "MAC rows unsorted or outside the table")
		}
		if flowIDs += len(f.Flows); flowIDs > maxSetIDs {
			return badFinding(i, "more than %d flow IDs in all", maxSetIDs)
		}
		if subjectIDs += nsub; subjectIDs > maxSetIDs {
			return badFinding(i, "more than %d subject IDs in all", maxSetIDs)
		}
		id := findingIdentity(f)
		if j, dup := seen[id]; dup {
			return badFinding(i, "the same kind, subject, protocol, MAC rows and rule as finding %d", j)
		}
		seen[id] = i
	}
	return nil
}

// findingIdentity is what makes a finding itself across reruns (D196 §11 C2).
func findingIdentity(f *Finding) string {
	var b strings.Builder
	fmt.Fprint(&b, f.Kind, "|", f.Proto, "|", f.Rule, "|", f.Subject.Endpoints, f.Subject.Conversations, f.Subject.Flows,
		"|", f.MACEntries, f.MACSenders)
	return b.String()
}

// Findings returns the list served (shared and read-only: SetFindings replaces it whole, never
// modifies it), for this view one mark per finding, and the state. A mark says the finding has
// packets in the view's filter: from its flows and, where Flows was cut (More > 0), also from
// its subject's flows, so a cut finding may be marked with no packet in the view. Context
// findings and findings without flows are never marked. Marks are worked out off the caller,
// once per list and pass step; until they are, they come back false. A selection view gives its
// parent's marks; a released view none.
func (v *View) Findings() ([]Finding, []bool, FindingsState) {
	x := v.x
	s := &x.findings
	s.mu.Lock()
	list, st := s.set.Findings, s.state
	s.mu.Unlock()
	if v.sel != nil {
		v = v.parent
	}
	return list, v.findingMarks(list, st.Gen), st
}

// markCache is a view's marks for one list and one step of its pass.
type markCache struct {
	mu        sync.Mutex
	gen       uint64
	epoch     uint64 // the pass's
	evaluated int    // flows of the pass evaluated when the marks were worked out
	finished  bool
	marks     []bool
	busy      bool
}

func (v *View) findingMarks(list []Finding, gen uint64) []bool {
	if v.released() || len(list) == 0 {
		return make([]bool, len(list))
	}
	if v.pass == nil { // the capture's own view: every flow is in it
		marks := make([]bool, len(list))
		for i := range list {
			marks[i] = len(list[i].Flows) > 0 && !list[i].Kind.Context()
		}
		return marks
	}
	fs, epoch, finished := v.pass.state()
	m := &v.marks
	m.mu.Lock()
	defer m.mu.Unlock()
	fresh := m.gen == gen && m.epoch == epoch && m.evaluated == len(fs)/2 && m.finished == finished
	if !fresh && !m.busy {
		m.busy = true
		go v.workMarks(list, gen, epoch, fs, finished)
	}
	if m.gen != gen || len(m.marks) != len(list) {
		return make([]bool, len(list))
	}
	return m.marks
}

// workMarks works out marks for list against fs, on its own goroutine.
func (v *View) workMarks(list []Finding, gen, epoch uint64, fs flowSet, finished bool) {
	x := v.x
	x.mu.RLock()
	marks := computeMarks(list, fs, x.flows, x.flowTotals)
	x.mu.RUnlock()
	m := &v.marks
	m.mu.Lock()
	m.gen, m.epoch, m.evaluated, m.finished, m.marks, m.busy = gen, epoch, len(fs)/2, finished, marks, false
	m.mu.Unlock()
	x.changes.Add(1)
}

// computeMarks marks each finding with packets in fs. Under x.mu (read).
func computeMarks(list []Finding, fs flowSet, flows []Flow, totals [][2]Bucket) []bool {
	in := func(id FlowID) bool {
		if int(id) >= len(totals) {
			return false
		}
		t := &totals[id]
		return (t[0].Packets > 0 && fs.has(uint32(id))) || (t[1].Packets > 0 && fs.has(uint32(id)|fromB))
	}
	marks := make([]bool, len(list))
	// Cut findings: their subjects' IDs, to look up in one pass over the flows.
	var byEp, byConv, byFlow map[uint32][]int
	for i := range list {
		f := &list[i]
		if f.Kind.Context() || len(f.Flows) == 0 {
			continue
		}
		for _, id := range f.Flows {
			if in(id) {
				marks[i] = true
				break
			}
		}
		if marks[i] || f.More == 0 {
			continue
		}
		if byEp == nil {
			byEp, byConv, byFlow = map[uint32][]int{}, map[uint32][]int{}, map[uint32][]int{}
		}
		for _, id := range f.Subject.Endpoints {
			byEp[uint32(id)] = append(byEp[uint32(id)], i)
		}
		for _, id := range f.Subject.Conversations {
			byConv[uint32(id)] = append(byConv[uint32(id)], i)
		}
		for _, id := range f.Subject.Flows {
			byFlow[uint32(id)] = append(byFlow[uint32(id)], i)
		}
	}
	if byEp == nil {
		return marks
	}
	mark := func(ids []int) {
		for _, i := range ids {
			marks[i] = true
		}
	}
	for _, fl := range flows[:min(len(flows), len(totals))] {
		if !in(fl.ID) {
			continue
		}
		mark(byEp[uint32(fl.A)])
		mark(byEp[uint32(fl.B)])
		mark(byConv[uint32(fl.Conv)])
		mark(byFlow[uint32(fl.ID)])
	}
	return marks
}

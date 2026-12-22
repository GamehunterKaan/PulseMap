package ui

import (
	"context"
	"math"
	"math/bits"
	"sort"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// shared is the state every pane reads (SPEC §6, D86, D89, E2.3a): the capture and its playback,
// the filter and its view, the window, the selection, and the window's totals, counted once off
// the frame for every pane to read. The View embeds it; a pane keeps a pointer to it.
//
// Every method runs on the frame goroutine.
type shared struct {
	player
	wake func() // asks for a frame; set by the window, nil in tests

	filter *engine.Filter
	fview  *engine.View // capture.Filter(filter), made once per filter; nil while unfiltered
	held   *engine.View // a filtered view an export is writing: released when it ends, not before
	match  struct {     // what matched() last counted
		view    *engine.View
		changes uint64
		n       int64
	}

	win    engine.Window // the window, while zoomed
	zoomed bool          // false: the window is the whole capture and grows with indexing (S4)

	sel selection

	// The finding the Findings pane selected (D148(5)); the Timeline tints its span. It stays
	// selected while the selection is the one picking it made (selGen), and moves to its place
	// in a new list (in: the list f was last matched in).
	finding struct {
		f      *engine.Finding
		selGen uint64
		in     []engine.Finding
	}

	// The Findings pane's Strength and Kinds choices, which the Graph's rings and the Timeline's
	// marks follow too (D203).
	choice findingChoice

	// The latest finished count (nil before the first), and the one running.
	derived *derived
	scan    scanner
}

// view is what the panes query: the filtered view, or the capture's own; nil with no capture.
func (s *shared) view() *engine.View {
	switch {
	case s.capture == nil:
		return nil
	case s.fview != nil:
		return s.fview
	}
	return s.capture.View
}

// setFilter makes every pane show only what f matches; nil shows everything. The selection is
// kept (D89(4)). A filtered view starts a pass over the index, so call it once per filter.
func (s *shared) setFilter(f *engine.Filter) {
	if s.capture == nil {
		return
	}
	if s.fview != nil && s.fview != s.held {
		s.fview.Release() // its pass stops: passes don't stack up
	}
	s.filter, s.fview = f, nil
	if f != nil {
		s.fview = s.capture.Filter(f)
	}
}

// matched is how many packets of the whole capture the filter lets through; ok is false with no
// filter, or until the capture is indexed and the filter's pass is done. Counted again only when
// the view changes.
func (s *shared) matched() (n int64, ok bool) {
	v := s.fview
	if v == nil || !v.Progress().Done || !s.capture.Progress().Done {
		return 0, false
	}
	if s.match.view != v || s.match.changes != v.Changes() {
		s.match.view, s.match.changes, s.match.n = v, v.Changes(), 0
		for _, b := range v.Activity(s.capture.Span(), 1) {
			s.match.n += b.Packets
		}
	}
	return s.match.n, true
}

// window is the time range the panes show (SPEC §1): the whole capture, growing while it
// indexes, until the user narrows it. Empty with no capture.
func (s *shared) window() engine.Window {
	switch {
	case s.capture == nil:
		return engine.Window{}
	case s.zoomed:
		return s.win
	}
	return s.capture.Span()
}

// setWindow narrows the window to w, clamped to the capture; a w covering the capture, or an
// empty one, shows the whole capture again. A window without the playhead stays where it is put
// (see followPlayhead).
func (s *shared) setWindow(w engine.Window) {
	if s.capture == nil {
		return
	}
	span := s.capture.Span()
	w.Start, w.End = max(w.Start, span.Start), min(w.End, span.End)
	if w.End <= w.Start || w == span {
		s.zoomed = false
		return
	}
	s.win, s.zoomed = w, true
	s.follow = s.playheadIn(w)
}

// playheadIn reports whether w holds the playhead; at the capture's end the last window does.
func (s *shared) playheadIn(w engine.Window) bool {
	return s.playhead >= w.Start && (s.playhead < w.End || s.playhead == w.End && w.End == s.capture.Span().End)
}

// placeWindow sets a window of the given width starting near start, moved as little as needed
// to lie inside the capture.
func (s *shared) placeWindow(start, width time.Duration) {
	if s.capture == nil {
		return
	}
	span := s.capture.Span()
	width = min(width, span.End-span.Start)
	start = min(max(start, span.Start), span.End-width)
	s.setWindow(engine.Window{Start: start, End: start + width})
}

// followPlayhead keeps the playhead in a narrowed window: playing past its end pages it forward
// by its own width, and a seek outside it moves it by whole widths to contain the playhead
// (S4.4, as prototyped in S27). A window the user moved off the playhead stays put, playing or
// not, until the playhead comes into it or a seek (D310).
func (s *shared) followPlayhead() {
	was := s.seen
	s.seen = s.playhead
	if !s.zoomed || s.capture == nil {
		return
	}
	w := s.win
	width := w.End - w.Start
	if s.playheadIn(w) || width <= 0 {
		s.follow = true
		return
	}
	if was < w.Start && s.playhead >= w.End { // it crossed the window between two frames
		s.follow = true
	}
	if !s.follow {
		return
	}
	k := int64(math.Floor(float64(s.playhead-w.Start) / float64(width)))
	s.placeWindow(w.Start+time.Duration(k)*width, width)
}

// wholeCapture shows the whole capture again.
func (s *shared) wholeCapture() { s.zoomed = false }

// selKind is what a selection holds: one kind of item at a time (D89(1)).
type selKind uint8

const (
	selNone selKind = iota
	selEndpoints
	selConversations
	selFlows
)

// selection is the endpoints, conversations or flows picked, by ID (engine.EndpointID,
// ConversationID or FlowID as uint32). It has no time range of its own: the window bounds it
// (D89(2)). It isn't saved between runs.
type selection struct {
	kind selKind
	ids  bitset
	n    int
	gen  uint64 // moves on every change, so what is derived from a selection knows it is stale
}

func (s *selection) has(k selKind, id uint32) bool { return k == s.kind && s.ids.has(id) }

// count is how many items are selected.
func (s *selection) count() int { return s.n }

// each calls fn with every selected ID, in order.
func (s *selection) each(fn func(id uint32)) { s.ids.each(fn) }

// selectOnly replaces the selection with ids of kind k (a click).
func (s *shared) selectOnly(k selKind, ids ...uint32) {
	s.sel.kind, s.sel.ids, s.sel.n = selNone, s.sel.ids[:0], 0
	s.addToSelection(k, ids...)
}

// addToSelection adds ids of kind k (a Shift+click range, a subnet's endpoints); picking another
// kind replaces the selection.
func (s *shared) addToSelection(k selKind, ids ...uint32) {
	if k != s.sel.kind {
		s.sel.kind, s.sel.ids, s.sel.n = k, s.sel.ids[:0], 0
	}
	for _, id := range ids {
		if s.sel.ids.set(id) {
			s.sel.n++
		}
	}
	if s.sel.n == 0 {
		s.sel.kind = selNone
	}
	s.sel.gen++
}

// toggleSelected adds id of kind k or takes it out (a Ctrl+click); another kind replaces the
// selection.
func (s *shared) toggleSelected(k selKind, id uint32) {
	if s.sel.has(k, id) {
		s.sel.ids.unset(id)
		s.sel.n--
		if s.sel.n == 0 {
			s.sel.kind = selNone
		}
		s.sel.gen++
		return
	}
	s.addToSelection(k, id)
}

// clearSelection empties the selection (Escape, a click on empty space).
func (s *shared) clearSelection() {
	if s.sel.kind != selNone {
		s.sel.kind, s.sel.ids, s.sel.n = selNone, s.sel.ids[:0], 0
		s.sel.gen++
	}
}

// selectedFinding is the finding picked in the Findings pane while the selection is still its
// subject, or nil.
func (s *shared) selectedFinding() *engine.Finding {
	if s.finding.selGen != s.sel.gen || s.finding.f == nil || s.capture == nil {
		return nil
	}
	list, _, _ := s.view().Findings()
	if !sameList(s.finding.in, list) {
		f := s.finding.f
		s.finding.f, s.finding.in = nil, list
		for i := range list {
			if sameFinding(&list[i], f) {
				s.finding.f = &list[i]
				break
			}
		}
	}
	return s.finding.f
}

// findingChoice is which findings the Strength and Kinds choices let through: gen moves on every
// change, for what is worked out from it.
type findingChoice struct {
	minGrade engine.Grade
	hidden   map[engine.FindingKind]bool // kinds unticked in the checklist
	gen      int
}

func (c *findingChoice) shows(f *engine.Finding) bool {
	return f.Grade >= c.minGrade && !c.hidden[f.Kind]
}

// selectFinding selects f's subject and remembers f as the selected finding; a finding with no
// subject (a watch rule's) clears the selection.
func (s *shared) selectFinding(f *engine.Finding) {
	sub := f.Subject
	switch {
	case len(sub.Endpoints) > 0:
		s.selectOnly(selEndpoints, ids32(sub.Endpoints)...)
	case len(sub.Conversations) > 0:
		s.selectOnly(selConversations, ids32(sub.Conversations)...)
	case len(sub.Flows) > 0:
		s.selectOnly(selFlows, ids32(sub.Flows)...)
	default:
		s.clearSelection()
	}
	s.finding.f, s.finding.selGen, s.finding.in = f, s.sel.gen, nil
}

func ids32[T ~uint32](ids []T) []uint32 {
	out := make([]uint32, len(ids))
	for i, id := range ids {
		out[i] = uint32(id)
	}
	return out
}

// strength is how strongly a pane highlights an item (D89(3)).
type strength uint8

const (
	notSelected     strength = iota
	carriesSelected          // carries selected packets in the window and filter: drawn lightly
	selected                 // selected: the warm accent and a thicker outline
)

// strength says how an item of kind k is highlighted. Selected items are known at once; the
// lighter state follows once it has been worked out off the frame for this selection.
func (s *shared) strength(k selKind, id uint32) strength {
	if s.sel.has(k, id) {
		return selected
	}
	if d := s.derived; d != nil && d.selGen == s.sel.gen && d.lit[k].has(id) {
		return carriesSelected
	}
	return notSelected
}

// windowTotals is one count of the window through the filtered view (E2.3a), made off the frame
// and never changed. Panes sum from it rather than scanning the window themselves: a window
// holding 100M packets takes about 11 s to scan (S10).
type windowTotals struct {
	window  engine.Window
	filter  *engine.Filter // the filter it was counted with; nil: none
	changes uint64         // the view's Changes() and Progress().Done when counted
	done    bool

	flows     []engine.FlowActivity         // flows with packets in the window, in ID order
	convs     []engine.ConversationActivity // summed from flows, in ID order
	endpoints []endpointActivity            // sent and received, summed from flows, in ID order
}

// endpointActivity is one endpoint's traffic in a window, sent and received.
type endpointActivity struct {
	Endpoint       engine.EndpointID
	Packets, Bytes int64
}

// flow, conv and endpoint find one item's totals; false when it has no packets in the window.
func (t *windowTotals) flow(id engine.FlowID) (engine.FlowActivity, bool) {
	i := sort.Search(len(t.flows), func(i int) bool { return t.flows[i].Flow >= id })
	if i < len(t.flows) && t.flows[i].Flow == id {
		return t.flows[i], true
	}
	return engine.FlowActivity{}, false
}

func (t *windowTotals) conv(id engine.ConversationID) (engine.ConversationActivity, bool) {
	i := sort.Search(len(t.convs), func(i int) bool { return t.convs[i].Conv >= id })
	if i < len(t.convs) && t.convs[i].Conv == id {
		return t.convs[i], true
	}
	return engine.ConversationActivity{}, false
}

func (t *windowTotals) endpoint(id engine.EndpointID) (endpointActivity, bool) {
	i := sort.Search(len(t.endpoints), func(i int) bool { return t.endpoints[i].Endpoint >= id })
	if i < len(t.endpoints) && t.endpoints[i].Endpoint == id {
		return t.endpoints[i], true
	}
	return endpointActivity{}, false
}

// totals is the latest count of the window, which may be of an earlier window, filter or index
// while a new one is counted (its fields say which); nil before the first count.
func (s *shared) totals() *windowTotals {
	if s.derived == nil {
		return nil
	}
	return s.derived.totals
}

// derived is what is worked out off the frame from the window, filter and selection.
type derived struct {
	totals *windowTotals
	selGen uint64    // the selection the lit sets are for
	lit    [4]bitset // by selKind: items carrying selected packets in the window and filter
}

const (
	scanSettle = 250 * time.Millisecond // a new window or filter is counted once still this long (D85)
	scanEvery  = 500 * time.Millisecond // at most this often while indexing
)

// scanner runs one count at a time off the frame.
type scanner struct {
	running bool
	out     chan *derived
	asked   engine.Window // the window last seen, and since when
	filter  *engine.Filter
	since   time.Time
	at      time.Time // when the last count started
	still   bool      // tests: count on the frame goroutine, at once

	// The running count: what it is for, and how to stop it once a new window or filter settles.
	runWin    engine.Window
	runFilter *engine.Filter
	cancel    context.CancelFunc
}

// refreshShared takes a finished count and starts the next one when the window, filter, index
// or selection has moved on. It returns when to look again while a change is settling.
func (s *shared) refreshShared(now time.Time) (again time.Time) {
	win := s.window()
	if win != s.scan.asked || s.filter != s.scan.filter {
		s.scan.asked, s.scan.filter, s.scan.since = win, s.filter, now
	}
	if s.scan.running {
		select {
		case d := <-s.scan.out:
			s.scan.running = false
			s.scan.cancel()
			if d != nil && d.totals.filter == s.filter {
				s.derived = d // a cancelled count, or one for a replaced filter, is dropped
			}
		default:
			// A new window or filter, once settled, stops a count of the old one (E2 item 2).
			moved := s.zoomed && s.scan.runWin != win || s.scan.runFilter != s.filter
			if moved && now.Sub(s.scan.since) >= scanSettle {
				s.scan.cancel()
			}
			return time.Time{}
		}
	}
	view := s.view()
	if view == nil {
		return time.Time{}
	}
	changes, done := view.Changes(), view.Progress().Done
	d := s.derived
	rescan := d == nil
	if d != nil {
		t := d.totals
		moved := s.zoomed && t.window != win || t.filter != s.filter
		grown := t.changes != changes || t.done != done || !s.zoomed && t.window != win
		switch {
		case moved && !s.scan.still && now.Sub(s.scan.since) < scanSettle:
			return s.scan.since.Add(scanSettle)
		case moved:
			rescan = true
		case grown && (done || s.scan.still || now.Sub(s.scan.at) >= scanEvery):
			rescan = true
		case grown:
			return s.scan.at.Add(scanEvery)
		}
		if !rescan && d.selGen == s.sel.gen {
			return time.Time{}
		}
	}
	in := deriveIn{ctx: context.Background(), c: s.capture, view: view, window: win, filter: s.filter, changes: changes, done: done,
		kind: s.sel.kind, ids: s.sel.ids.clone(), selGen: s.sel.gen}
	if !rescan {
		in.totals = d.totals // only the selection changed: no new scan
	}
	if s.scan.still {
		s.derived = derive(in)
		return time.Time{}
	}
	if rescan {
		s.scan.at = now
	}
	s.scan.running = true
	s.scan.runWin, s.scan.runFilter = win, s.filter
	in.ctx, s.scan.cancel = context.WithCancel(context.Background())
	out, wake := s.scan.out, s.wake
	go func() {
		out <- derive(in)
		if wake != nil {
			wake()
		}
	}()
	return time.Time{}
}

// resetShared forgets the previous capture's filter, window, selection and counts; a count still
// running finishes on its own and is dropped.
func (s *shared) resetShared() {
	s.held = nil
	if s.scan.running {
		s.scan.cancel()
	}
	s.filter, s.fview, s.zoomed, s.derived = nil, nil, false, nil
	s.sel = selection{gen: s.sel.gen + 1}
	s.finding.f = nil
	s.scan = scanner{out: make(chan *derived, 1), still: s.scan.still}
}

type deriveIn struct {
	ctx     context.Context // a cancelled count returns nil
	c       *engine.Capture
	view    *engine.View
	window  engine.Window
	filter  *engine.Filter
	changes uint64
	done    bool
	totals  *windowTotals // reuse: only the selection changed
	kind    selKind
	ids     bitset
	selGen  uint64
}

// derive counts the window, if asked, and works out which items carry selected packets. It runs
// off the frame.
func derive(in deriveIn) *derived {
	t := in.totals
	if t == nil {
		if t = countWindow(in); t == nil {
			return nil
		}
	}
	d := &derived{totals: t, selGen: in.selGen}
	if in.kind == selNone {
		return d
	}
	flows := in.c.Flows() // empty if the capture closed meanwhile
	for _, fa := range t.flows {
		if int(fa.Flow) >= len(flows) {
			continue
		}
		f := flows[fa.Flow]
		var carries bool
		switch in.kind {
		case selFlows:
			carries = in.ids.has(uint32(f.ID))
		case selConversations:
			carries = in.ids.has(uint32(f.Conv))
		case selEndpoints:
			carries = in.ids.has(uint32(f.A)) || in.ids.has(uint32(f.B))
		}
		if carries {
			d.lit[selFlows].set(uint32(f.ID))
			d.lit[selConversations].set(uint32(f.Conv))
			d.lit[selEndpoints].set(uint32(f.A))
			d.lit[selEndpoints].set(uint32(f.B))
		}
	}
	return d
}

// countWindow scans the window once and sums its flows by conversation and endpoint.
func countWindow(in deriveIn) *windowTotals {
	t := &windowTotals{window: in.window, filter: in.filter, changes: in.changes, done: in.done}
	if t.flows = in.view.FlowActivityCtx(in.ctx, in.window); in.ctx.Err() != nil {
		return nil
	}
	flows, convs := in.c.Flows(), in.c.Conversations()
	conv := make([][2]engine.Bucket, len(convs)) // 0: sent by the conversation's A
	ep := make([]engine.Bucket, len(in.c.Endpoints()))
	for _, fa := range t.flows {
		// The tables are read after the scan, so they hold every flow it found, unless the
		// capture closed meanwhile and they came back empty.
		if int(fa.Flow) >= len(flows) {
			continue
		}
		f := flows[fa.Flow]
		if int(f.Conv) >= len(conv) || int(max(f.A, f.B)) >= len(ep) {
			continue
		}
		// The flow's A may be its conversation's B.
		fromA, fromB := fa.FromA, fa.FromB
		if f.A != convs[f.Conv].A {
			fromA, fromB = fromB, fromA
		}
		c := &conv[f.Conv]
		c[0].Packets, c[0].Bytes = c[0].Packets+fromA.Packets, c[0].Bytes+fromA.Bytes
		c[1].Packets, c[1].Bytes = c[1].Packets+fromB.Packets, c[1].Bytes+fromB.Bytes
		ep[f.A].Packets += fa.Packets
		ep[f.A].Bytes += fa.Bytes
		if f.B != f.A { // an address with itself: each packet once (D312)
			ep[f.B].Packets += fa.Packets
			ep[f.B].Bytes += fa.Bytes
		}
	}
	for id, b := range conv {
		if n := b[0].Packets + b[1].Packets; n > 0 {
			t.convs = append(t.convs, engine.ConversationActivity{Conv: engine.ConversationID(id), Packets: n, Bytes: b[0].Bytes + b[1].Bytes, FromA: b[0], FromB: b[1]})
		}
	}
	for id, b := range ep {
		if b.Packets > 0 {
			t.endpoints = append(t.endpoints, endpointActivity{Endpoint: engine.EndpointID(id), Packets: b.Packets, Bytes: b.Bytes})
		}
	}
	return t
}

// bitset is a set of small integers (IDs).
type bitset []uint64

func (b bitset) has(i uint32) bool { return int(i/64) < len(b) && b[i/64]&(1<<(i%64)) != 0 }

// set adds i and reports whether it was new.
func (b *bitset) set(i uint32) bool {
	w := int(i / 64)
	for len(*b) <= w {
		*b = append(*b, 0)
	}
	if (*b)[w]&(1<<(i%64)) != 0 {
		return false
	}
	(*b)[w] |= 1 << (i % 64)
	return true
}

func (b bitset) unset(i uint32) {
	if int(i/64) < len(b) {
		b[i/64] &^= 1 << (i % 64)
	}
}

func (b bitset) each(fn func(i uint32)) {
	for w, x := range b {
		for x != 0 {
			t := bits.TrailingZeros64(x)
			fn(uint32(w*64 + t))
			x &= x - 1
		}
	}
}

func (b bitset) clone() bitset { return append(bitset(nil), b...) }

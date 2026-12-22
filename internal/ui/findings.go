package ui

import (
	"cmp"
	"fmt"
	"image"
	"image/color"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unsafe"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/clipboard"
	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The Findings pane (D148(5), D198): what detection found, two lines a finding (strength, kind,
// subject and time; then the summary), with a search field, a strength menu, a kind checklist,
// "In window" and "Matching filter" toggles, and a sort menu in the footer. Picking a finding
// selects its subject and moves the playhead to its start. The words are detect's, made off the
// frame once per list; choosing and ordering the rows is on the frame.

func init() {
	registerPane(PaneFindings, func(v *View) pane {
		p := &Findings{s: &v.shared, wake: v.redraw, focused: func() bool { return v.hasFocus(PaneFindings) }, rules: v.servedRules,
			menu:     func(at image.Point, entries []menuEntry) { v.paneMenu(PaneFindings, at, entries) },
			front:    func() { v.dock.Show(PaneFindings); v.focus = PaneFindings },
			settings: func() { v.dock.Show(PaneSettings); v.focus = PaneSettings },
			// Through the filter field, as if typed and Enter pressed: its text and history agree.
			filterTo: func(expr string) {
				v.filterBar.setText(expr)
				v.filterBar.editor.SetCaret(0, 0) // shown from its start, "finding …", as it isn't being typed
				v.applyFilter()
			},
			// The window's, as a menu's Copy: written whether or not the pane is in front.
			toClipboard: func(s string) { v.toClipboard = &s },
			cached:      func() bool { return v.cache != nil && !v.cacheFault }}
		p.reset()
		return p
	})
}

const (
	findingRowH   = unit.Dp(42)
	findingFootH  = unit.Dp(20)
	findingBanner = unit.Dp(26)
)

// The sort orders, as the footer's menu names them.
const (
	sortStrength = iota
	sortTime
	sortKind
)

var findingSorts = [...]string{sortStrength: "strength", sortTime: "time", sortKind: "kind"}

// The strength menu: the weakest grade shown.
var findingStrengths = [...]string{engine.GradeLow: "any", engine.GradeMedium: "medium and up", engine.GradeHigh: "high"}

// Findings is the Findings pane.
type Findings struct {
	rules       func() []detect.WatchRule // the watch rules of the list served (detect's Served)
	s           *shared
	wake        func()
	focused     func() bool
	menu        func(at image.Point, entries []menuEntry) // opens a menu at a pane-local point
	front       func()                                    // brings the pane to the front of its stack and focuses it
	settings    func()                                    // shows the detection settings pane
	filterTo    func(expr string)                         // puts expr in the filter field and applies it
	toClipboard func(s string)                            // copies s through the window
	cached      func() bool                               // captures open through the index cache
	t           table

	search                 widget.Editor
	strengthBtn, kindsBtn  widget.Clickable
	sortBtn                widget.Clickable
	inWindow, matching     widget.Bool
	sortBy                 int
	kindsAt, sortAt, strAt image.Point     // where the menus open, as last drawn
	controlAt              [4]image.Point  // each toolbar control's top left, as last drawn
	bodyTop                int             // where the rows start, as last drawn
	toolH                  int             // the toolbar's height, as last drawn: its controls wrap
	searchAt               image.Rectangle // the search field, as last drawn; empty when not
	bold, small            cellText
	copy                   *string // a finding's text for the clipboard, written on the next frame
	focusSearch            bool    // give the search field the caret on the next frame
	later                  func()  // a menu a command asked for, opened once the toolbar is drawn

	rows      *findingRows      // the served list in words
	making    bool              // words are being made
	made      chan *findingRows // words made off the frame
	shown     []int             // indices into rows.rows, in the order drawn
	shownKey  shownKey
	shownMark []bool          // the marks shown was chosen with
	keep      *engine.Finding // the finding the cursor returns to once it is shown again (cursorFinding)
}

// findingRow is one finding in words.
type findingRow struct {
	f                             *engine.Finding
	title, subject, summary, when string
	search                        string       // every word it can be found by, lower-case
	addrs                         []netip.Addr // its subject's and MAC rows' addresses, for a subnet search
}

// findingRows is a list's words, made once per list.
type findingRows struct {
	list  []engine.Finding
	rules []detect.WatchRule // the watch rules the list was made with, which name its watch findings
	rows  []findingRow
}

// shownKey is what the rows shown were chosen and ordered by.
type shownKey struct {
	rows     *findingRows
	query    string
	choice   int // shared.choice.gen
	inWindow bool
	win      engine.Window
	matching bool
	sortBy   int
}

func (p *Findings) reset() {
	*p = Findings{s: p.s, wake: p.wake, focused: p.focused, menu: p.menu, front: p.front, settings: p.settings, filterTo: p.filterTo, toClipboard: p.toClipboard, cached: p.cached, rules: p.rules, made: make(chan *findingRows, 1),
		bold: cellText{font: font.Font{Weight: font.Bold}}}
	p.search.SingleLine, p.search.Submit = true, true
	p.s.choice = findingChoice{minGrade: engine.GradeLow, hidden: map[engine.FindingKind]bool{}}
}

func (p *Findings) stop() {}

// typing reports whether the search field has the caret.
func (p *Findings) typing(gtx layout.Context) bool { return gtx.Focused(&p.search) }

func (p *Findings) fieldAt(pt image.Point) bool { return pt.In(p.searchAt) }

func (p *Findings) layout(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	c := p.s.capture
	if c == nil {
		hint(gtx, th, "No capture open. Open one with Ctrl+O.")
		return
	}
	if p.copy != nil {
		gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(*p.copy))})
		p.copy = nil
	}
	list, marks, st := p.s.view().Findings()
	rules := p.rules()
	p.receive(list)
	// Detect notes the rules a list was made with just after handing it over: words made in
	// between are made again once they're known.
	if !p.making && (p.rows == nil || !sameList(p.rows.list, list) || !slices.Equal(p.rows.rules, rules)) {
		p.describe(c, list, rules)
		p.receive(list)
	}

	if p.rows == nil || len(p.rows.list) == 0 {
		p.stateText(gtx, th, c, st, p.rows != nil)
		return
	}
	p.choose(marks)
	p.searchAt = image.Rectangle{}
	if p.tooSmall(gtx, th, size, len(banners(st))) {
		hint(gtx, th, "Too small for the findings: make the pane larger.")
		return
	}
	p.toolbar(gtx, th)
	top := p.toolH
	p.small.prepare(th, gtx.Sp(12))
	for _, b := range banners(st) {
		r := image.Rect(0, top, size.X, top+gtx.Dp(findingBanner))
		fillRect(gtx.Ops, r, th.Tint)
		fillRect(gtx.Ops, image.Rect(0, r.Min.Y, gtx.Dp(3), r.Max.Y), th.Playhead)
		label(gtx, th, "!", gtx.Dp(10), top+gtx.Dp(4), 13, th.WarmText, true)
		p.small.fitPaint(gtx, b, gtx.Dp(24), top, size.X-gtx.Dp(32), r.Dy(), false, th.Text)
		top = r.Max.Y
	}
	foot := gtx.Dp(findingFootH)
	p.bodyTop = top
	body := image.Rect(0, top, size.X, max(size.Y-foot, top))
	st0 := op.Offset(body.Min).Push(gtx.Ops)
	tg := gtx
	tg.Constraints = layout.Exact(body.Size())
	p.t.onRow, p.t.onEmpty, p.t.onHeader = p.click, nil, nil
	p.bold.prepare(th, gtx.Sp(13))
	p.t.layout(tg, th, tableView{
		n:        len(p.shown),
		rowH:     findingRowH,
		draw:     func(gtx layout.Context, r, y, w, h int) { p.drawRow(gtx, th, r, y, w, h) },
		strength: p.strength,
		focused:  p.focused(),
	})
	if len(p.shown) == 0 {
		centred(tg, th, "No finding matches the search and the choices above.", body.Dy()/2-tg.Dp(10), 12, th.TextMuted)
	}
	st0.Pop()
	p.footer(gtx, th, st, size, foot)
}

// sameList reports whether a and b are the same served list: the engine replaces it whole.
func sameList(a, b []engine.Finding) bool {
	return len(a) == len(b) && unsafe.SliceData(a) == unsafe.SliceData(b)
}

// describe words list off the frame: detect's Describe costs microseconds a finding, and a list
// holds up to 10,000.
func (p *Findings) describe(c *engine.Capture, list []engine.Finding, rules []detect.WatchRule) {
	job := func() *findingRows {
		out := &findingRows{list: list, rules: rules, rows: make([]findingRow, len(list))}
		eps, convs, flows := c.Endpoints(), c.Conversations(), c.Flows()
		for i := range list {
			out.rows[i] = wordFinding(&list[i], c, eps, convs, flows)
			if f := &list[i]; f.Kind == kindWatch && int(f.Rule) < len(rules) && rules[f.Rule].Name != "" {
				out.rows[i].title += ": " + rules[f.Rule].Name
			}
		}
		return out
	}
	p.making = true
	if p.s.scan.still { // tests: at once
		p.made <- job()
		return
	}
	out, wake := p.made, p.wake
	go func() {
		out <- job()
		if wake != nil {
			wake()
		}
	}()
}

// receive takes words that have arrived; ones for a list since replaced are dropped.
func (p *Findings) receive(list []engine.Finding) {
	select {
	case r := <-p.made:
		p.making = false
		if !sameList(r.list, list) {
			return
		}
		p.keep = p.cursorFinding()
		p.rows, p.shown = r, nil // shown indexes the rows just replaced (#73)
	default:
	}
}

// sameFinding reports whether a and b are one finding in two lists: the engine's identity.
func sameFinding(a, b *engine.Finding) bool {
	return a.Kind == b.Kind && a.Proto == b.Proto && a.Rule == b.Rule &&
		slices.Equal(a.Subject.Endpoints, b.Subject.Endpoints) &&
		slices.Equal(a.Subject.Conversations, b.Subject.Conversations) &&
		slices.Equal(a.Subject.Flows, b.Subject.Flows) &&
		slices.Equal(a.MACEntries, b.MACEntries) && slices.Equal(a.MACSenders, b.MACSenders)
}

// kindWatch is the watch rules' kind, whose findings are named by their rule.
var kindWatch = func() engine.FindingKind {
	for _, k := range engine.Kinds() {
		if k.String() == "watch" {
			return k
		}
	}
	panic("ui: no watch kind")
}()

// describeFinding words a finding: detect's, replaced in render tests so their pictures don't
// follow detect's wording.
var describeFinding = detect.Describe

// wordFinding is f in words, with what a search finds it by.
func wordFinding(f *engine.Finding, c *engine.Capture, eps []engine.Endpoint, convs []engine.Conversation, flows []engine.Flow) findingRow {
	d := describeFinding(*f, c)
	r := findingRow{f: f, title: detect.KindTitle(f.Kind), subject: d.Subject, summary: d.Summary}
	switch {
	case f.Kind.Context() && (len(f.Spans) == 0 || f.Spans[0] == c.Span()):
		r.when = "whole capture"
	case len(f.Spans) > 0:
		r.when = formatOffset(f.Spans[0].Start, c.Span())
	}
	if r.when == r.subject { // a context finding about the whole capture says so once
		r.when = ""
	}
	add := func(id engine.EndpointID) {
		if int(id) < len(eps) {
			r.addrs = append(r.addrs, eps[id].Addr)
		}
	}
	for _, id := range f.Subject.Endpoints {
		add(id)
	}
	for _, id := range f.Subject.Conversations {
		if int(id) < len(convs) {
			add(convs[id].A)
			add(convs[id].B)
		}
	}
	for _, id := range f.Subject.Flows {
		if int(id) < len(flows) {
			add(flows[id].A)
			add(flows[id].B)
		}
	}
	if t := c.MACs(); t != nil { // a MAC finding's address, which may have no endpoint
		for _, i := range f.MACEntries {
			if int(i) < len(t.Entries) && !slices.Contains(r.addrs, t.Entries[i].Addr) {
				r.addrs = append(r.addrs, t.Entries[i].Addr)
			}
		}
	}
	var b strings.Builder
	for _, s := range []string{r.title, f.Kind.String(), f.Kind.Family(), detect.FamilyTitle(f.Kind.Family()), r.subject, r.summary} {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, a := range r.addrs {
		b.WriteString(a.String())
		b.WriteByte('\n')
	}
	r.search = strings.ToLower(b.String())
	return r
}

// matches reports whether every word of the search finds r: a subnet by the subject's
// addresses, any other word (an address, a kind, a family) anywhere in its words.
func (r *findingRow) matches(words []string) bool {
	for _, w := range words {
		if pf, err := netip.ParsePrefix(w); err == nil {
			if !slices.ContainsFunc(r.addrs, pf.Contains) {
				return false
			}
			continue
		}
		if !strings.Contains(r.search, w) {
			return false
		}
	}
	return true
}

// cursorFinding is the finding the cursor is on, or the one it was on before the rows it was among
// went, unless it has moved since; nil if none.
func (p *Findings) cursorFinding() *engine.Finding {
	if p.t.cursor < len(p.shown) && (p.keep == nil || p.t.cursor != 0) {
		return p.row(p.t.cursor).f
	}
	return p.keep
}

// choose picks and orders the rows shown, again only when what they depend on changed.
func (p *Findings) choose(marks []bool) {
	k := shownKey{rows: p.rows, query: strings.ToLower(strings.TrimSpace(p.search.Text())), choice: p.s.choice.gen,
		inWindow: p.inWindow.Value, matching: p.matching.Value && p.s.filter != nil, sortBy: p.sortBy}
	if k.inWindow {
		k.win = p.s.window()
	}
	if k == p.shownKey && (!k.matching || slices.Equal(marks, p.shownMark)) {
		return
	}
	keep := p.cursorFinding()
	p.keep = nil
	if k.matching { // marks are all false until worked out: the finding may be back in a moment
		p.keep = keep
	}
	p.shownKey, p.shownMark = k, slices.Clone(marks)
	words := strings.Fields(k.query)
	p.shown = p.shown[:0]
	for i := range p.rows.rows {
		r := &p.rows.rows[i]
		f := r.f
		switch {
		case !p.s.choice.shows(f):
			continue
		case k.inWindow && !inWindow(f.Spans, k.win):
			continue
		case k.matching && !f.Kind.Context() && (i >= len(marks) || !marks[i]):
			continue
		case !r.matches(words):
			continue
		}
		p.shown = append(p.shown, i)
	}
	rows := p.rows.rows
	start := func(i int) int64 {
		if len(rows[i].f.Spans) == 0 {
			return 0
		}
		return int64(rows[i].f.Spans[0].Start)
	}
	ctx := func(i int) int {
		if rows[i].f.Kind.Context() {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(p.shown, func(a, b int) int {
		switch k.sortBy {
		case sortTime:
			return cmp.Compare(start(a), start(b))
		case sortKind:
			return cmp.Or(cmp.Compare(rows[a].title, rows[b].title), cmp.Compare(rows[b].f.Grade, rows[a].f.Grade), cmp.Compare(start(a), start(b)))
		}
		return cmp.Or(cmp.Compare(ctx(a), ctx(b)), cmp.Compare(rows[b].f.Grade, rows[a].f.Grade), cmp.Compare(start(a), start(b)))
	})
	p.t.cursor, p.t.anchor = 0, 0
	for r, i := range p.shown {
		if keep != nil && sameFinding(rows[i].f, keep) {
			p.t.cursor, p.t.anchor, p.keep = r, r, nil
		}
	}
	p.t.n = len(p.shown)
	p.t.scrollTo(p.t.cursor)
}

// inWindow reports whether any span meets w.
func inWindow(spans []engine.Window, w engine.Window) bool {
	for _, s := range spans {
		if s.Start <= w.End && s.End >= w.Start {
			return true
		}
	}
	return false
}

func (p *Findings) row(r int) *findingRow { return &p.rows.rows[p.shown[r]] }

func (p *Findings) strength(r int) strength {
	if f := p.s.selectedFinding(); f != nil && p.row(r).f == f {
		return selected
	}
	return notSelected
}

// pick selects row r's finding: its subject, and the playhead to its start if seek.
func (p *Findings) pick(r int, seek bool) {
	f := p.row(r).f
	p.s.selectFinding(f)
	if seek && len(f.Spans) > 0 {
		p.s.seek(f.Spans[0].Start)
		p.s.followPlayhead()
	}
	p.t.cursor, p.t.anchor, p.keep = r, r, nil
}

func (p *Findings) click(r int, _ key.Modifiers) { p.pick(r, true) }

// stateText says where detection stands when there is no list to show.
func (p *Findings) stateText(gtx layout.Context, th *Theme, c *engine.Capture, st engine.FindingsState, described bool) {
	a, b, bar := stateWords(st, c.Progress(), described)
	size := gtx.Constraints.Max
	y := size.Y/2 - gtx.Dp(20)
	y += centred(gtx, th, a, y, 13, th.Text) + gtx.Dp(4) // each line below the last, however they wrap
	if bar >= 0 {
		w := min(gtx.Dp(220), size.X-gtx.Dp(16))
		x := (size.X - w) / 2
		fillRect(gtx.Ops, image.Rect(x, y, x+w, y+gtx.Dp(6)), th.Divider)
		fillRect(gtx.Ops, image.Rect(x, y, x+int(float64(w)*bar), y+gtx.Dp(6)), th.NodeStroke)
		y += gtx.Dp(12)
	}
	centred(gtx, th, b, y, 12, th.TextMuted)
}

// stateWords is what the pane says with no list to show: two lines, and how far a bar is
// filled (−1: no bar).
func stateWords(st engine.FindingsState, pr engine.Progress, described bool) (a, b string, bar float64) {
	bar = -1
	switch st.Phase {
	case engine.FindingsNone:
		a = "Detection hasn't run on this capture."
	case engine.FindingsExpected, engine.FindingsRunning:
		if !pr.Done {
			a = fmt.Sprintf("Waiting for indexing to end (%d %%).", pr.BytesRead*100/max(pr.TotalBytes, 1))
			b = "Findings come once the whole capture is read."
			break
		}
		a = "Detecting…"
		if st.Total > 0 {
			bar = float64(st.Done) / float64(st.Total)
			a = fmt.Sprintf("Detecting… %d %%", st.Done*100/st.Total)
			b = fmt.Sprintf("%d of %d steps done", st.Done, st.Total)
		}
	case engine.FindingsDone:
		if !described {
			a = "Wording the findings…"
			break
		}
		a = "Nothing stood out."
		b = "Every detector that is on ran over the whole capture."
		if st.Partial {
			b = "Every detector that is on ran over what was read before indexing was cancelled."
		}
		if len(st.Unread) > 0 {
			b = unreadWords(st.Unread)
		}
	case engine.FindingsFailed:
		a = "Detection failed."
		if st.Err != nil {
			b = st.Err.Error()
		}
	case engine.FindingsStopped:
		a = "Detection was stopped."
	}
	return a, b, bar
}

// toolbar draws the search field, the strength and kind menus' buttons and the two toggles, and
// acts on their clicks.
func (p *Findings) toolbar(gtx layout.Context, th *Theme) {
	size := gtx.Constraints.Max
	dp := func(v unit.Dp) int { return gtx.Dp(v) }
	if p.strengthBtn.Clicked(gtx) {
		p.strengthMenu()
	}
	if p.kindsBtn.Clicked(gtx) {
		p.kindsMenu()
	}

	if p.focusSearch {
		gtx.Execute(key.FocusCmd{Tag: &p.search})
		p.focusSearch = false
	}
	for {
		ev, ok := gtx.Event(key.Filter{Focus: &p.search, Name: key.NameEscape})
		if !ok {
			break
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			gtx.Execute(key.FocusCmd{}) // leave the field: the pane has the keys again
		}
	}
	for {
		ev, ok := p.search.Update(gtx)
		if !ok {
			break
		}
		if _, ok := ev.(widget.SubmitEvent); ok && len(p.shown) > 0 {
			p.pick(0, true)
		}
	}
	pad := dp(8)
	// The controls below the field, wrapping onto more rows in a narrow pane.
	type control struct {
		w    int
		draw func(x, y int)
	}
	strength := "Strength: " + findingStrengths[p.s.choice.minGrade]
	kinds := p.kindsLabel()
	controls := []control{
		{toolButtonWidth(gtx, th, strength), func(x, y int) {
			p.strAt = image.Pt(x, y+dp(26))
			toolButton(gtx, th, &p.strengthBtn, strength, x, y)
		}},
		{toolButtonWidth(gtx, th, kinds), func(x, y int) {
			p.kindsAt = image.Pt(x, y+dp(26))
			toolButton(gtx, th, &p.kindsBtn, kinds, x, y)
		}},
		{toggleWidth(gtx, th, "In window"), func(x, y int) { toggle(gtx, th, &p.inWindow, "In window", x, y) }},
		{toggleWidth(gtx, th, "Matching filter"), func(x, y int) { toggle(gtx, th, &p.matching, "Matching filter", x, y) }},
	}
	ws := make([]int, len(controls))
	for i, c := range controls {
		ws[i] = c.w
	}
	at, h := wrapControls(gtx, ws, size.X)
	copy(p.controlAt[:], at)
	p.toolH = h
	fillRect(gtx.Ops, image.Rect(0, 0, size.X, h), th.Surface)
	fillRect(gtx.Ops, image.Rect(0, h-1, size.X, h), th.Divider)

	field := image.Rect(pad, pad, size.X-pad, pad+dp(26))
	p.searchAt = field
	fillRect(gtx.Ops, field, th.Background)
	border := th.Divider
	if p.typing(gtx) {
		border = th.NodeStroke
	}
	frame(gtx.Ops, field, max(dp(1), 1), border)
	e := material.Editor(th.M, &p.search, "Search: an address, a subnet, a kind, any word")
	e.TextSize, e.Color, e.HintColor, e.SelectionColor = unit.Sp(12), th.Text, th.TextMuted, th.Selection
	st := op.Offset(field.Min.Add(image.Pt(dp(8), dp(5)))).Push(gtx.Ops)
	g := gtx
	g.Constraints = layout.Exact(image.Pt(max(field.Dx()-dp(16), 0), max(field.Dy()-dp(8), 0)))
	e.Layout(g)
	st.Pop()

	for i, c := range controls {
		c.draw(at[i].X, at[i].Y)
	}
	if f := p.later; f != nil { // the anchors are this frame's now
		p.later = nil
		f()
	}
}

// wrapControls places controls ws wide in rows under the search field of a toolbar width wide:
// where each goes, and the toolbar's height.
func wrapControls(gtx layout.Context, ws []int, width int) ([]image.Point, int) {
	pad := gtx.Dp(8)
	at := make([]image.Point, len(ws))
	x, y := pad, pad+gtx.Dp(32)
	for i, w := range ws {
		if x > pad && x+w > width-pad {
			x, y = pad, y+gtx.Dp(28)
		}
		at[i] = image.Pt(x, y)
		x += w + gtx.Dp(8)
	}
	return at, y + gtx.Dp(30)
}

// tooSmall reports whether size can't hold the toolbar's widest control, or the toolbar, n
// banners, the footer and two rows: then the pane says so rather than draw over itself (#36).
func (p *Findings) tooSmall(gtx layout.Context, th *Theme, size image.Point, n int) bool {
	ws := []int{
		toolButtonWidth(gtx, th, "Strength: "+findingStrengths[p.s.choice.minGrade]),
		toolButtonWidth(gtx, th, p.kindsLabel()),
		toggleWidth(gtx, th, "In window"),
		toggleWidth(gtx, th, "Matching filter"),
	}
	_, h := wrapControls(gtx, ws, size.X)
	return slices.Max(ws) > size.X-2*gtx.Dp(8) || h+n*gtx.Dp(findingBanner)+gtx.Dp(findingFootH)+2*gtx.Dp(findingRowH) > size.Y
}

// banners are the notes above the list: indexing was cancelled; kinds weren't looked for.
func banners(st engine.FindingsState) []string {
	var out []string
	if st.Partial {
		out = append(out, "Partly read: indexing was cancelled, so these cover only what was read.")
	}
	if len(st.Unread) > 0 {
		out = append(out, unreadWords(st.Unread))
	}
	return out
}

// unreadWords names the kinds a failed record scan left unlooked for; the log has why.
func unreadWords(ks []engine.FindingKind) string {
	titles := make([]string, len(ks))
	for i, k := range ks {
		titles[i] = detect.KindTitle(k)
	}
	return "Partly read: not looked for, as their packets couldn't be read (the log says why): " + strings.Join(titles, ", ") + "."
}

// kindsLabel is the kind button's text: "Kinds: all 7" or "Kinds: 5 of 7".
func (p *Findings) kindsLabel() string {
	kinds, shown := p.kinds()
	if shown == len(kinds) {
		return fmt.Sprintf("Kinds: all %d", len(kinds))
	}
	return fmt.Sprintf("Kinds: %d of %d", shown, len(kinds))
}

// kinds lists the kinds the list holds, in the kind table's order, and how many are ticked.
func (p *Findings) kinds() (kinds []engine.FindingKind, shown int) {
	have := map[engine.FindingKind]bool{}
	for i := range p.rows.list {
		have[p.rows.list[i].Kind] = true
	}
	for _, k := range engine.Kinds() {
		if have[k] {
			kinds = append(kinds, k)
			if !p.s.choice.hidden[k] {
				shown++
			}
		}
	}
	return kinds, shown
}

func (p *Findings) strengthMenu() {
	var entries []menuEntry
	for g := engine.GradeLow; g <= engine.GradeHigh; g++ {
		entries = append(entries, menuEntry{title: findingStrengths[g], mark: choiceMark(p.s.choice.minGrade == g), enabled: true,
			run: func() { p.s.choice.minGrade = g; p.s.choice.gen++ }})
	}
	p.menu(p.strAt, entries)
}

// kindsMenu is the kind checklist: a click ticks or unticks a kind and leaves the menu open.
func (p *Findings) kindsMenu() {
	kinds, shown := p.kinds()
	n := map[engine.FindingKind]int{}
	for i := range p.rows.list {
		n[p.rows.list[i].Kind]++
	}
	again := func(f func()) func() {
		return func() { f(); p.s.choice.gen++; p.kindsMenu() }
	}
	entries := []menuEntry{
		{title: "Show every kind", enabled: shown < len(kinds), run: again(func() { clear(p.s.choice.hidden) })},
	}
	for _, k := range kinds {
		entries = append(entries, menuEntry{title: detect.KindTitle(k), mark: boxMark(!p.s.choice.hidden[k]), keys: fmt.Sprint(n[k]), enabled: true,
			run: again(func() { p.s.choice.hidden[k] = !p.s.choice.hidden[k] })})
	}
	// Which kinds are shown here; which run, and their thresholds, are the settings' (D172).
	entries = append(entries, menuEntry{title: "Detection settings…", enabled: true, run: p.settings})
	p.menu(p.kindsAt, entries)
}

func (p *Findings) sortMenu() {
	var entries []menuEntry
	for i, s := range findingSorts {
		entries = append(entries, menuEntry{title: "Sort by " + s, mark: choiceMark(p.sortBy == i), enabled: true, run: func() { p.sortBy = i }})
	}
	p.menu(p.sortAt, entries)
}

// choiceMark ticks the one choice taken; boxMark is a checklist item's box, ticked when on.
func choiceMark(on bool) menuMark {
	if on {
		return markTick
	}
	return markBlank
}

func boxMark(on bool) menuMark {
	if on {
		return markBoxOn
	}
	return markBoxOff
}

// footNote is what the footer says: how many findings show, of what, and how the list stands.
func (p *Findings) footNote(st engine.FindingsState) string {
	ctx := 0
	for _, i := range p.shown {
		if p.rows.rows[i].f.Kind.Context() {
			ctx++
		}
	}
	note := counted(len(p.shown), "finding", "findings")
	if len(p.shown) != len(p.rows.rows) {
		note = fmt.Sprintf("%d of %d findings", len(p.shown), len(p.rows.rows))
	}
	if ctx > 0 {
		note += fmt.Sprintf(" · %d context", ctx)
	}
	var omitted int64
	for _, n := range st.Omitted {
		omitted += int64(n)
	}
	if omitted > 0 {
		note += fmt.Sprintf(" · %d more not kept", omitted)
	}
	switch st.Phase {
	case engine.FindingsExpected, engine.FindingsRunning:
		note += " · updating…" // a rerun: the list shown is the previous one (D197(1))
	case engine.FindingsFailed:
		note += " · the last run failed"
	case engine.FindingsStopped:
		note += " · the last run was stopped"
	case engine.FindingsDone:
		// Not in the index cache though the cache is in use (an uncached open says so in the
		// bar): the next open runs detection again (C8).
		if st.NotKept && p.cached() {
			note += " · not saved: detection runs again next time"
		}
	}
	return note
}

// footer says how many findings show, and holds the sort menu.
func (p *Findings) footer(gtx layout.Context, th *Theme, st engine.FindingsState, size image.Point, foot int) {
	if p.sortBtn.Clicked(gtx) {
		p.sortMenu()
	}
	dp := func(v unit.Dp) int { return gtx.Dp(v) }
	y := size.Y - foot
	fillRect(gtx.Ops, image.Rect(0, y, size.X, size.Y), th.Surface)
	note := p.footNote(st)
	s := "Sort: " + findingSorts[p.sortBy]
	w := textWidth(gtx, th, s) + dp(22)
	x := size.X - w - dp(4)
	if note = p.small.fit(note, x-dp(16)); note != "…" { // left of Sort, or not at all
		label(gtx, th, note, dp(8), y+dp(2), 12, th.TextMuted, false)
	}
	p.sortAt = image.Pt(x, y)
	st0 := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	p.sortBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		label(gtx, th, s, dp(4), dp(2), 12, th.Text, false)
		chevron(gtx.Ops, f32.Pt(float32(w-dp(10)), float32(foot/2)), float32(dp(4)), th.TextMuted)
		return layout.Dimensions{Size: image.Pt(w, foot)}
	})
	st0.Pop()
}

// drawRow draws row r in the box at y, w wide and h high.
func (p *Findings) drawRow(gtx layout.Context, th *Theme, r, y, w, h int) {
	row := p.row(r)
	f := row.f
	dp := func(v unit.Dp) int { return gtx.Dp(v) }
	fillRect(gtx.Ops, image.Rect(dp(8), y+h-1, w, y+h), withAlpha(th.Divider, 0xa0))
	x := dp(10)
	line := dp(18)
	if f.Kind.Context() { // context qualifies the others: an "i" in a muted circle, not a strength
		c := f32.Pt(float32(x+dp(7)), float32(y+dp(13)))
		dots(gtx.Ops, []f32.Point{c}, []float32{float32(dp(7))}, th.TextMuted)
		dots(gtx.Ops, []f32.Point{c}, []float32{float32(dp(6))}, th.Background)
		iw := p.bold.width("i")
		p.bold.paint(gtx, "i", x+dp(7)-iw/2, y+dp(4), iw, line, false, th.TextMuted)
	} else {
		for i := range 3 { // the strength meter (D198(3))
			bh := dp(unit.Dp(5 + 3*i))
			c := th.Divider
			if i < int(f.Grade) {
				c = th.Finding
			}
			bx := x + i*dp(5)
			fillRect(gtx.Ops, image.Rect(bx, y+dp(19)-bh, bx+dp(3), y+dp(19)), c)
		}
	}
	tx := dp(34)
	sc := th.TextMuted // muted text reads too faintly on the selected row's fill
	if p.strength(r) == selected {
		sc = th.Text
	}
	tc := th.Text
	if f.Kind.Context() {
		tc = th.TextMuted
	}
	// The first line is the title and the subject, which a reader scans for: the title gives way
	// first, the subject only once the title is gone (#48).
	right := max(w-dp(10), tx)
	title := shorten(row.title, right-tx-dp(8)-p.small.width(row.subject), p.bold.width)
	sx := tx
	if title != "" {
		sx += p.bold.width(title) + dp(8)
	}
	subject := shorten(row.subject, right-sx, p.small.width)
	cl := clip.Rect(image.Rect(tx, y, right, y+dp(22))).Push(gtx.Ops)
	p.bold.paint(gtx, title, tx, y+dp(4), 0, line, false, tc)
	p.small.paint(gtx, subject, sx, y+dp(4), 0, line, false, th.Text)
	cl.Pop()
	sr := image.Rect(sx, y+dp(4), sx+p.small.width(subject), y+dp(4)+line)
	logText(subject, row.subject, sr, image.Rect(sx, y, right, y+dp(22)))
	// The second line is the summary with the time at its right end: the summary gives way
	// first, the time only when the summary would have under 60 dp.
	when := row.when
	tw := p.small.width(when)
	if right-tw-dp(8)-tx < dp(60) {
		when, tw = "", 0
	}
	p.small.paint(gtx, when, right-tw, y+dp(21), tw, line, false, sc)
	sumR := right
	if tw > 0 {
		sumR = right - tw - dp(8)
	}
	cl = clip.Rect(image.Rect(tx, y+dp(20), sumR, y+h)).Push(gtx.Ops)
	p.small.paint(gtx, p.small.fit(row.summary, sumR-tx), tx, y+dp(21), 0, line, false, sc)
	cl.Pop()
}

// text is a finding as Copy writes it: kind, subject and time, then the summary.
func (r *findingRow) text() string {
	head := r.title
	for _, s := range []string{r.subject, r.when} {
		if s != "" {
			head += " · " + s
		}
	}
	return head + "\n" + r.summary
}

func (p *Findings) commands() []command {
	ctrl := key.ModShortcut
	has := func() bool { return len(p.shown) > 0 }
	move := func(title string, k key.Name, mods key.Modifiers, delta func() int) command {
		return command{title: title + " (Findings)", keys: []key.Filter{{Name: k, Required: mods}}, ok: has, focused: true,
			run: func() { p.t.move(delta(), false); p.keep = nil }}
	}
	cmds := []command{
		move("Previous row", key.NameUpArrow, 0, func() int { return -1 }),
		move("Next row", key.NameDownArrow, 0, func() int { return 1 }),
		move("Page up", key.NamePageUp, 0, func() int { return -p.t.page() }),
		move("Page down", key.NamePageDown, 0, func() int { return p.t.page() }),
		move("First row", key.NameHome, ctrl, func() int { return -p.t.n }),
		move("Last row", key.NameEnd, ctrl, func() int { return p.t.n }),
		{title: "Select finding (Findings)", keys: []key.Filter{{Name: key.NameReturn}, {Name: key.NameEnter}}, ok: has, focused: true,
			run: func() { p.pick(p.t.cursor, true) }},
		{title: "Copy finding (Findings)", keys: []key.Filter{{Name: "C", Required: ctrl}}, ok: has, focused: true,
			run: func() { s := p.row(p.t.cursor).text(); p.copy = &s }},
	}
	listed := func() bool { return p.rows != nil && len(p.rows.list) > 0 }
	for i, s := range findingSorts {
		cmds = append(cmds, command{title: "Sort findings by " + s, ok: listed, run: func() { p.sortBy = i }})
	}
	cmds = append(cmds,
		// The picked finding's (D191): on a row's menu and in the command list.
		command{title: "Filter to this finding", pane: PaneFindings, onSelection: true,
			ok: func() bool {
				f := p.s.selectedFinding()
				return f != nil && findingFilter(p.s.capture, f, p.rules()) != ""
			},
			run: func() { p.filterTo(findingFilter(p.s.capture, p.s.selectedFinding(), p.rules())) }},
		command{title: "Copy Wireshark filter", pane: PaneFindings, onSelection: true,
			ok:  func() bool { f := p.s.selectedFinding(); return f != nil && len(f.Frames) > 0 },
			run: func() { p.toClipboard(wiresharkFrames(p.s.selectedFinding().Frames)) }},
		command{title: "Search findings", keys: []key.Filter{{Name: "F", Required: ctrl | key.ModShift}}, ok: listed,
			run: func() { p.front(); p.focusSearch = true }},
		command{title: "Findings strength…", ok: listed, run: func() { p.front(); p.later = p.strengthMenu }},
		command{title: "Findings kinds…", ok: listed, run: func() { p.front(); p.later = p.kindsMenu }},
		command{title: "Findings in window only (on or off)", ok: listed, run: func() { p.inWindow.Value = !p.inWindow.Value }},
		command{title: "Findings matching filter only (on or off)", ok: listed, run: func() { p.matching.Value = !p.matching.Value }},
	)
	return cmds
}

// menuAt is the finding at pt for a right-click menu: it is picked, without moving the playhead,
// so the menu acts on it.
func (p *Findings) menuAt(pt image.Point) (menuItem, bool) {
	return p.menuRow(p.t.rowAt(pt.Sub(image.Pt(0, p.bodyTop))))
}

// menuFocused is the cursor row's finding, with the menu below the row.
func (p *Findings) menuFocused() (menuItem, image.Point, bool) {
	t := &p.t
	if t.cursor < t.top || t.cursor >= t.top+t.shown {
		return menuItem{}, image.Point{}, false
	}
	it, ok := p.menuRow(t.cursor)
	return it, image.Pt(0, p.bodyTop+(t.cursor-t.top+1)*t.rh), ok
}

func (p *Findings) menuRow(r int) (menuItem, bool) {
	if r < 0 || r >= len(p.shown) {
		return menuItem{}, false
	}
	p.pick(r, false)
	row := p.row(r)
	it := menuItem{text: row.text(), frames: len(row.f.Frames) > 0}
	switch sub := row.f.Subject; {
	case len(sub.Endpoints) > 0:
		it.kind, it.ids = selEndpoints, ids32(sub.Endpoints)
	case len(sub.Conversations) > 0:
		it.kind, it.ids = selConversations, ids32(sub.Conversations)
	case len(sub.Flows) > 0:
		it.kind, it.ids = selFlows, ids32(sub.Flows)
	}
	return it, true
}

// label draws s at (x, y), one line, and returns its width.
func label(gtx layout.Context, th *Theme, s string, x, y int, sp unit.Sp, c color.NRGBA, bold bool) int {
	l := material.Label(th.M, sp, s)
	l.Color, l.MaxLines = c, 1
	if bold {
		l.Font.Weight = font.Bold
	}
	g := gtx
	g.Constraints = layout.Constraints{Max: image.Pt(max(gtx.Constraints.Max.X-x, 0), gtx.Dp(30))}
	st := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	d := l.Layout(g)
	st.Pop()
	return d.Size.X
}

// centred draws s centred across the pane at y, on up to two lines.
func centred(gtx layout.Context, th *Theme, s string, y int, sp unit.Sp, c color.NRGBA) int {
	if s == "" {
		return 0
	}
	l := material.Label(th.M, sp, s)
	l.Color, l.MaxLines, l.Alignment = c, 2, text.Middle
	st := op.Offset(image.Pt(gtx.Dp(8), y)).Push(gtx.Ops)
	defer st.Pop()
	g := gtx
	w := max(gtx.Constraints.Max.X-gtx.Dp(16), 0)
	g.Constraints = layout.Constraints{Min: image.Pt(w, 0), Max: image.Pt(w, gtx.Dp(40))}
	return l.Layout(g).Size.Y
}

func toolButtonWidth(gtx layout.Context, th *Theme, s string) int {
	return textWidth(gtx, th, s) + gtx.Dp(28)
}

func toggleWidth(gtx layout.Context, th *Theme, s string) int {
	return gtx.Dp(18) + textWidth(gtx, th, s)
}

// toolButton draws a button with a chevron at (x, y) and returns its width.
func toolButton(gtx layout.Context, th *Theme, c *widget.Clickable, s string, x, y int) int {
	w := toolButtonWidth(gtx, th, s)
	h := gtx.Dp(24)
	st := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	c.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		bg := th.Divider
		if c.Hovered() {
			bg = th.Bars
		}
		fillRect(gtx.Ops, image.Rect(0, 0, w, h), bg)
		label(gtx, th, s, gtx.Dp(8), gtx.Dp(4), 12, th.Text, false)
		chevron(gtx.Ops, f32.Pt(float32(w-gtx.Dp(11)), float32(h/2)), float32(gtx.Dp(4)), th.TextMuted)
		return layout.Dimensions{Size: image.Pt(w, h)}
	})
	st.Pop()
	return w
}

// toggle draws a check box and its label at (x, y) and returns their width.
func toggle(gtx layout.Context, th *Theme, b *widget.Bool, s string, x, y int) int {
	b.Update(gtx)
	box := gtx.Dp(12)
	w := toggleWidth(gtx, th, s)
	st := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	b.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		r := image.Rect(0, gtx.Dp(6), box, gtx.Dp(6)+box)
		frame(gtx.Ops, r, max(gtx.Dp(1), 1), th.TextMuted)
		if b.Value {
			fillRect(gtx.Ops, r.Inset(gtx.Dp(3)), th.NodeStroke)
		}
		label(gtx, th, s, box+gtx.Dp(6), gtx.Dp(4), 12, th.Text, false)
		return layout.Dimensions{Size: image.Pt(w, gtx.Dp(24))}
	})
	st.Pop()
	return w
}

// chevron draws a small downward triangle centred at c.
func chevron(ops *op.Ops, c f32.Point, s float32, col color.NRGBA) {
	var p clip.Path
	p.Begin(ops)
	p.MoveTo(f32.Pt(c.X-s, c.Y-s*0.6))
	p.LineTo(f32.Pt(c.X+s, c.Y-s*0.6))
	p.LineTo(f32.Pt(c.X, c.Y+s*0.6))
	p.Close()
	paint.FillShape(ops, col, clip.Outline{Path: p.End()}.Op())
}

// findingFilterHosts is the most subject addresses findingFilter names: with `finding`, a
// filter's 32 terms (D38). With more, it names the kind alone, wider rather than missing some.
const findingFilterHosts = 31

// findingFilter is the filter "Filter to this finding" applies (D191(8)): the flows of findings of
// f's kind on its subject's hosts, so other findings of that kind there show too; a watch rule's
// finding, the rule's own filter (rules are those served); or "" for a finding with no flows to
// match (a context finding, an ARP-only MAC finding). One conversation or flow names both its
// ends (`and host A and host B`), several or endpoints any of them (`and (host A or host B)`).
func findingFilter(c *engine.Capture, f *engine.Finding, rules []detect.WatchRule) string {
	if c == nil || f.Kind.Context() || len(f.Flows) == 0 && f.More == 0 {
		return ""
	}
	if f.Kind.Family() == "watch" {
		if int(f.Rule) < len(rules) {
			return rules[f.Rule].Filter
		}
		return ""
	}
	sub := f.Subject
	eps := slices.Clone(sub.Endpoints)
	for _, id := range sub.Conversations {
		eps = append(eps, c.Conversations()[id].A, c.Conversations()[id].B)
	}
	for _, id := range sub.Flows {
		eps = append(eps, c.Flows()[id].A, c.Flows()[id].B)
	}
	var hosts []string
	for _, e := range eps {
		if h := "host " + c.Endpoints()[e].Addr.String(); !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	expr := "finding " + f.Kind.String()
	pair := len(sub.Conversations)+len(sub.Flows) == 1 && len(sub.Endpoints) == 0
	switch {
	case len(hosts) == 0:
	case len(hosts) == 1 || pair:
		expr += " and " + strings.Join(hosts, " and ")
	case len(hosts) <= findingFilterHosts:
		expr += " and (" + strings.Join(hosts, " or ") + ")"
	}
	return expr
}

// wiresharkFrames is a Wireshark display filter for the frames: an ARP finding's, which
// PulseMap's own filter can't name (D12, D191(1)).
func wiresharkFrames(frames []uint64) string {
	var b strings.Builder
	b.WriteString("frame.number in {")
	for i, n := range frames {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprint(&b, n)
	}
	b.WriteByte('}')
	return b.String()
}

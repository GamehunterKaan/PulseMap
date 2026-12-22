package ui

import (
	"image"
	"image/color"
	"math"
	"strings"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"golang.org/x/image/math/fixed"
)

// table is a scrolling text table that draws only the rows in view (D89(6)): a header to sort
// by, a row cursor for the keyboard, a scroll bar, and two highlight strengths (D89(3)). It
// keeps the first row shown as an index, not a pixel offset, so millions of rows scroll exactly.
// Columns wider than the pane scroll sideways, header and cells together (D206).
type table struct {
	cols   []column
	top    int    // the first row shown
	cursor int    // the keyboard's row
	anchor int    // where a Shift range starts
	n      int    // rows, as last drawn
	shown  int    // rows that fit, as last drawn
	hh, rh int    // the header's and a row's height, as last drawn
	named  []bool // per column, whether its header was drawn in the last frame
	colsW  int    // the columns' width, as last drawn
	left   int    // how far the columns are scrolled sideways, in pixels
	viewW  int    // the width the columns show in, as last drawn

	thumb   image.Rectangle // the scroll bar's thumb, as last drawn
	track   image.Rectangle
	drag    bool
	dragOff float32

	hthumb   image.Rectangle // the sideways scroll bar's, as last drawn
	htrack   image.Rectangle
	hdrag    bool
	hdragOff float32

	wheel, hwheel wheelSteps

	text cellText

	// What a click asks for; the pane acts on it.
	onRow    func(row int, mods key.Modifiers)
	onEmpty  func()
	onHeader func(col int)
}

type column struct {
	title string
	width unit.Dp
	right bool // numbers line up on the right
}

const (
	tableRowH  = unit.Dp(20)
	tableHeadH = unit.Dp(24)
	tableBarW  = unit.Dp(10)
	tablePad   = unit.Dp(6)
	tableWheel = 3           // rows per wheel notch
	tableSide  = unit.Dp(48) // sideways per wheel notch
)

// wheelSteps turns wheel deltas into whole steps, keeping what is left over: a touchpad sends
// many events of a small part of a notch each (#76).
type wheelSteps struct{ rest float32 }

// add is the steps to take for a scroll of d, 120 a notch as Gio gives it, at perNotch steps a
// notch. Turning round drops what was left over the other way.
func (w *wheelSteps) add(d float32, perNotch int) int {
	if d*w.rest < 0 {
		w.rest = 0
	}
	w.rest += d * float32(perNotch)
	n := int(w.rest / 120)
	w.rest -= float32(n * 120)
	return n
}

// tableView is what the pane gives the table for one frame.
type tableView struct {
	n    int
	cell func(row, col int) string
	// draw, if set, draws row r itself in the box at y, w wide and rowH high, in place of cells
	// and with no header (the Findings pane's two-line rows).
	draw     func(gtx layout.Context, r, y, w, h int)
	rowH     unit.Dp // 0: tableRowH
	strength func(row int) strength
	sortCol  int
	desc     bool
	focused  bool
}

// scrollTo moves the view as little as it takes to show row.
func (t *table) scrollTo(row int) {
	if row < t.top {
		t.top = row
	} else if t.shown > 0 && row >= t.top+t.shown {
		t.top = row - t.shown + 1
	}
	t.clamp()
}

func (t *table) clamp() {
	t.top = max(min(t.top, t.n-t.shown), 0)
	t.cursor = max(min(t.cursor, t.n-1), 0)
	t.anchor = max(min(t.anchor, t.n-1), 0)
}

// move puts the cursor delta rows away (clamped) and shows it; extend keeps the anchor for a
// Shift range.
func (t *table) move(delta int, extend bool) {
	t.cursor = max(min(t.cursor+delta, t.n-1), 0)
	if !extend {
		t.anchor = t.cursor
	}
	t.scrollTo(t.cursor)
}

// page is a screenful of rows, less one so a row stays in view.
func (t *table) page() int { return max(t.shown-1, 1) }

func (t *table) layout(gtx layout.Context, th *Theme, tv tableView) {
	t.n = tv.n
	size := gtx.Constraints.Max
	rh, hh, bw := gtx.Dp(tableRowH), gtx.Dp(tableHeadH), gtx.Dp(tableBarW)
	if tv.rowH != 0 {
		rh = gtx.Dp(tv.rowH)
	}
	if tv.draw != nil {
		hh = 0
	}
	t.hh, t.rh, t.colsW = hh, rh, 0
	for _, c := range t.cols {
		t.colsW += gtx.Dp(c.width)
	}
	if tv.draw != nil {
		t.colsW = size.X - bw
	}
	t.viewW = max(size.X-bw, 0)
	bottom := size.Y // the rows' lower edge: above the sideways scroll bar when there is one
	if t.colsW > t.viewW {
		bottom = max(size.Y-bw, hh)
	}
	t.shown = max((bottom-hh)/rh, 0)
	t.clamp()

	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, t)
	area.Pop()
	t.events(gtx, size, hh, rh)
	t.left = max(min(t.left, t.colsW-t.viewW), 0)
	pad := gtx.Dp(tablePad)
	// room is column x..x+w's part in view, less the padding; cells shorten to it (#39).
	room := func(x, w int) (lo, hi int) {
		return max(x, 0) + pad, min(x+w, t.viewW) - pad
	}

	// Header.
	t.text.prepare(th, gtx.Sp(12))
	fillRect(gtx.Ops, image.Rect(0, 0, size.X, hh), th.Surface)
	fillRect(gtx.Ops, image.Rect(0, hh-gtx.Dp(1), size.X, hh), th.Divider)
	x := -t.left
	named := t.named[:0] // the columns whose header is drawn: only they draw cells (#48)
	for i, c := range t.cols {
		if tv.draw != nil {
			break
		}
		w := gtx.Dp(c.width)
		title := c.title
		if i == tv.sortCol {
			if tv.desc {
				title += " ↓"
			} else {
				title += " ↑"
			}
		}
		lo, hi := room(x, w)
		named = append(named, hi > lo && shorten(title, hi-lo, t.text.width) != "")
		if named[i] {
			t.text.fitPaint(gtx, title, lo, 0, hi-lo, hh, c.right, th.TextMuted)
		}
		x += w
	}
	t.named = named

	// Rows: highlights first, then the text.
	body := clip.Rect(image.Rect(0, hh, t.viewW, bottom)).Push(gtx.Ops)
	last := min(t.top+t.shown+1, t.n) // one more, cut by the pane's edge
	warm := th.Playhead
	for r := t.top; r < last; r++ {
		y := hh + (r-t.top)*rh
		row := image.Rect(0, y, size.X-bw, y+rh)
		switch tv.strength(r) {
		case selected:
			fillRect(gtx.Ops, row, th.TintStrong)
			fillRect(gtx.Ops, image.Rect(0, y, gtx.Dp(3), y+rh), warm)
		case carriesSelected:
			fillRect(gtx.Ops, row, th.Tint)
		}
		if tv.focused && r == t.cursor {
			frame(gtx.Ops, row, max(gtx.Dp(1), 1), th.TextMuted)
		}
	}
	for r := t.top; r < last; r++ {
		y := hh + (r-t.top)*rh
		if tv.draw != nil {
			tv.draw(gtx, r, y, size.X-bw, rh)
			continue
		}
		x := -t.left
		for c, col := range t.cols {
			w := gtx.Dp(col.width)
			if lo, hi := room(x, w); hi > lo && named[c] {
				cl := clip.Rect(image.Rect(lo-pad, y, hi+pad, y+rh)).Push(gtx.Ops)
				t.text.fitPaint(gtx, tv.cell(r, c), lo, y, hi-lo, rh, col.right, th.Text)
				cl.Pop()
			}
			x += w
		}
	}
	body.Pop()

	// Scroll bar, when the rows don't all fit.
	t.track, t.thumb = image.Rectangle{}, image.Rectangle{}
	if t.n > t.shown && t.shown > 0 {
		t.track = image.Rect(size.X-bw, hh, size.X, bottom)
		h := t.track.Dy()
		thumbH := max(h*t.shown/t.n, gtx.Dp(24))
		y := hh + int(float64(h-thumbH)*float64(t.top)/float64(t.n-t.shown))
		t.thumb = image.Rect(size.X-bw+gtx.Dp(2), y, size.X-gtx.Dp(2), y+thumbH)
		fillRect(gtx.Ops, t.track, th.Surface)
		fillRect(gtx.Ops, t.thumb, th.Bars)
	}

	// Sideways scroll bar, when the columns don't all fit.
	t.htrack, t.hthumb = image.Rectangle{}, image.Rectangle{}
	if t.colsW > t.viewW && t.viewW > 0 && bottom < size.Y {
		t.htrack = image.Rect(0, bottom, t.viewW, size.Y)
		w := t.htrack.Dx()
		thumbW := min(max(w*t.viewW/t.colsW, gtx.Dp(24)), w)
		x := int(float64(w-thumbW) * float64(t.left) / float64(t.colsW-t.viewW))
		t.hthumb = image.Rect(x, bottom+gtx.Dp(2), x+thumbW, size.Y-gtx.Dp(2))
		fillRect(gtx.Ops, t.htrack, th.Surface)
		fillRect(gtx.Ops, t.hthumb, th.Bars)
	}
}

func (t *table) events(gtx layout.Context, size image.Point, hh, rh int) {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  t,
			Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Scroll,
			ScrollX: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32},
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32},
		})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		p := image.Pt(int(e.Position.X), int(e.Position.Y))
		switch e.Kind {
		case pointer.Scroll:
			if e.Scroll.X != 0 { // Shift+wheel, or a sideways wheel: Gio gives both as X
				t.left = max(min(t.left+t.hwheel.add(e.Scroll.X, gtx.Dp(tableSide)), t.colsW-t.viewW), 0)
				continue
			}
			t.top += t.wheel.add(e.Scroll.Y, tableWheel)
			t.clamp()
		case pointer.Press:
			if !e.Buttons.Contain(pointer.ButtonPrimary) {
				continue
			}
			switch {
			case p.In(t.hthumb):
				t.hdrag, t.hdragOff = true, e.Position.X-float32(t.hthumb.Min.X)
			case p.In(t.htrack):
				if p.X < t.hthumb.Min.X {
					t.left -= t.viewW
				} else {
					t.left += t.viewW
				}
				t.left = max(min(t.left, t.colsW-t.viewW), 0)
			case p.In(t.thumb):
				t.drag, t.dragOff = true, e.Position.Y-float32(t.thumb.Min.Y)
			case p.In(t.track):
				if p.Y < t.thumb.Min.Y {
					t.top -= t.page()
				} else {
					t.top += t.page()
				}
				t.clamp()
			case p.Y < hh:
				if c := t.colAt(gtx, p.X+t.left); c >= 0 && p.X < t.viewW && t.onHeader != nil {
					t.onHeader(c)
				}
			default:
				if r := t.rowAt(p); r >= 0 {
					if t.onRow != nil {
						t.onRow(r, e.Modifiers)
					}
				} else if t.onEmpty != nil {
					t.onEmpty()
				}
			}
		case pointer.Drag:
			if t.drag {
				t.dragThumb(e.Position)
			}
			if t.hdrag {
				free := t.htrack.Dx() - t.hthumb.Dx()
				if free > 0 {
					f := (e.Position.X - t.hdragOff - float32(t.htrack.Min.X)) / float32(free)
					t.left = max(min(int(math.Round(float64(f)*float64(t.colsW-t.viewW))), t.colsW-t.viewW), 0)
				}
			}
		case pointer.Release, pointer.Cancel:
			t.drag, t.hdrag = false, false
		}
	}
}

func (t *table) dragThumb(p f32.Point) {
	free := t.track.Dy() - t.thumb.Dy()
	if free <= 0 {
		return
	}
	f := (p.Y - t.dragOff - float32(t.track.Min.Y)) / float32(free)
	t.top = int(math.Round(float64(f) * float64(t.n-t.shown)))
	t.clamp()
}

// colAt is the column under x, or −1 past the last.
func (t *table) colAt(gtx layout.Context, x int) int {
	for i, c := range t.cols {
		x -= gtx.Dp(c.width)
		if x < 0 {
			return i
		}
	}
	return -1
}

// cellText draws cell strings from glyphs shaped once per character and kept, then turned into
// one path per cell. A table's text is digits, addresses and a few words, and paging shows new
// strings every frame, which full shaping makes slow (spike S21, D110). No kerning, which
// digits and addresses don't need.
type cellText struct {
	sh     *text.Shaper
	ppem   fixed.Int26_6
	font   font.Font // the face to draw in; set before prepare
	shaped font.Font // the face the kept glyphs are of
	glyphs map[rune]text.Glyph
	asc    int
	buf    []text.Glyph
}

// prepare starts a frame at text size px; a new size or shaper drops the kept glyphs.
func (c *cellText) prepare(th *Theme, px int) {
	if ppem := fixed.I(px); c.sh != th.M.Shaper || c.ppem != ppem || c.shaped != c.font {
		c.sh, c.ppem, c.shaped, c.glyphs = th.M.Shaper, ppem, c.font, map[rune]text.Glyph{}
		c.asc = c.glyph('0').Ascent.Ceil()
	}
}

// glyph shapes r alone the first time it is asked for.
func (c *cellText) glyph(r rune) text.Glyph {
	if g, ok := c.glyphs[r]; ok {
		return g
	}
	c.sh.LayoutString(text.Parameters{Font: c.font, PxPerEm: c.ppem, MaxWidth: math.MaxInt32}, string(r))
	g, _ := c.sh.NextGlyph()
	for {
		if _, ok := c.sh.NextGlyph(); !ok {
			break
		}
	}
	g.X, g.Y = 0, 0
	c.glyphs[r] = g
	return g
}

// draw writes s in the box at (x, y), w wide and h high, against its right edge if right.
func (c *cellText) draw(gtx layout.Context, th *Theme, s string, x, y, w, h int, right bool) {
	c.paint(gtx, s, x, y, w, h, right, th.Text)
}

// width is how wide s draws.
func (c *cellText) width(s string) int {
	var adv fixed.Int26_6
	for _, r := range s {
		adv += c.glyph(r).Advance
	}
	return adv.Ceil()
}

// fit is s cut to draw at most w wide, ending in "…" where it was cut.
func (c *cellText) fit(s string, w int) string {
	if c.width(s) <= w {
		return s
	}
	limit := fixed.I(w) - c.glyph('…').Advance
	var adv fixed.Int26_6
	for i, r := range s {
		adv += c.glyph(r).Advance
		if adv > limit {
			return strings.TrimRight(s[:i], " ") + "…"
		}
	}
	return s
}

// fitPaint is paint of s shortened to w with "…", or nothing when not even that fits; it
// records what it drew (texts.go). The last row, cut by the pane's edge, isn't recorded.
func (c *cellText) fitPaint(gtx layout.Context, s string, x, y, w, h int, right bool, col color.NRGBA) {
	t := shorten(s, w, c.width)
	if t == "" {
		return
	}
	c.paint(gtx, t, x, y, w, h, right, col)
	tw := c.width(t)
	at := x
	if right {
		at += w - tw
	}
	if y+h <= gtx.Constraints.Max.Y {
		logText(t, s, image.Rect(at, y, at+tw, y+h), image.Rect(x, y, x+w, y+h))
	}
}

// paint is draw in colour col.
func (c *cellText) paint(gtx layout.Context, s string, x, y, w, h int, right bool, col color.NRGBA) {
	if s == "" {
		return
	}
	c.buf = c.buf[:0]
	var adv fixed.Int26_6
	for _, r := range s {
		g := c.glyph(r)
		g.X = adv
		adv += g.Advance
		c.buf = append(c.buf, g)
	}
	if right {
		x += w - adv.Ceil()
	}
	base := y + (h-c.asc)/2 + c.asc - gtx.Dp(1)
	st := op.Offset(image.Pt(x, base)).Push(gtx.Ops)
	cl := clip.Outline{Path: c.sh.Shape(c.buf)}.Op().Push(gtx.Ops)
	paint.ColorOp{Color: col}.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	cl.Pop()
	st.Pop()
}

// rowAt is the row under p, as last drawn; −1 over the header or a scroll bar, below the last
// row or right of the last column.
func (t *table) rowAt(p image.Point) int {
	if t.rh == 0 || p.Y < t.hh || p.X < 0 || p.X >= t.colsW-t.left || p.X >= t.viewW || p.In(t.track) || p.In(t.htrack) {
		return -1
	}
	if r := t.top + (p.Y-t.hh)/t.rh; r < t.n {
		return r
	}
	return -1
}

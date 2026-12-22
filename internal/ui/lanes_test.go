package ui

import (
	"context"
	"image"
	"image/color"
	"slices"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// openLanes opens small.pcap with the Lanes pane in front.
func openLanes(t *testing.T, pal Palette, size image.Point) (*harness, *Lanes) {
	t.Helper()
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock.Show(PaneLanes)
	h.frame()
	h.frame()
	p := h.v.panes[PaneLanes].(*Lanes)
	if p.data == nil || p.shownN < 8 {
		t.Fatalf("lanes not drawn or too few fit (%d)", p.shownN)
	}
	return h, p
}

// lanePoint is the middle of the lane shown at row i, over its bars or its label, in window
// coordinates.
func lanePoint(t *testing.T, h *harness, p *Lanes, i int, label bool) f32.Point {
	t.Helper()
	r := paneArea(t, h, PaneLanes)
	x := p.plot.Min.X + p.plot.Dx()/3
	if label {
		x = 12
	}
	return f32.Pt(float32(r.Min.X+x), float32(r.Min.Y+p.plot.Min.Y+i*p.laneH+p.laneH/2))
}

// checkLanes checks the lanes are the busiest conversations in the window, busiest first, and
// that each way's packets add up to what the window's flows sent that way: A→B is what the
// conversation's A sent.
func checkLanes(t *testing.T, h *harness, p *Lanes) {
	t.Helper()
	d, tot := p.data, h.v.totals()
	if d.window != h.v.window() || d.totals != tot {
		t.Fatal("the lanes are not of the window's count")
	}
	flows, convs := h.v.capture.Flows(), h.v.capture.Conversations()
	want := map[engine.ConversationID][2]int64{}
	for _, fa := range tot.flows {
		f := flows[fa.Flow]
		s := want[f.Conv]
		if f.A == convs[f.Conv].A {
			s[0], s[1] = s[0]+fa.FromA.Packets, s[1]+fa.FromB.Packets
		} else {
			s[0], s[1] = s[0]+fa.FromB.Packets, s[1]+fa.FromA.Packets
		}
		want[f.Conv] = s
	}
	lopsided := false
	for i, l := range d.lanes {
		if d.sums[i] != want[l.Conv] {
			t.Fatalf("lane %d: A→B, B→A %v, flows say %v", i, d.sums[i], want[l.Conv])
		}
		lopsided = lopsided || d.sums[i][0] != d.sums[i][1]
		if i > 0 {
			prev, _ := tot.conv(d.lanes[i-1].Conv)
			c, _ := tot.conv(l.Conv)
			if prev.Packets < c.Packets {
				t.Fatal("lanes not busiest first")
			}
		}
	}
	if !lopsided {
		t.Fatal("no lopsided lane: swapped directions would pass")
	}
	if len(d.lanes) != min(len(tot.convs), lanesMost) || d.all != len(tot.convs) {
		t.Fatalf("%d lanes of %d conversations", len(d.lanes), len(tot.convs))
	}
}

// Lanes shows the busiest conversations, A→B above and B→A below, over the window (D126(4)).
// TestLanesNamesFirstFrame: the first frame that draws the lanes draws their names too. A paused
// window draws no second frame until an event, so names measured a frame late stay missing
// (#48).
func TestLanesNamesFirstFrame(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	h.v.dock.Show(PaneLanes)
	p := h.v.panes[PaneLanes].(*Lanes)
	h.frame()
	if p.data == nil || p.small {
		t.Fatal("no lanes drawn")
	}
	if p.names == 0 || p.plot.Min.X <= p.names {
		t.Fatalf("names column %d px, plot from %d", p.names, p.plot.Min.X)
	}
}

func TestLanesCounts(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 900))
	checkLanes(t, h, p)
	if want := p.plot.Dx() / laneBucketDp; p.data.n != want {
		t.Fatalf("%d buckets, want %d for the pane's width", p.data.n, want)
	}
	span := h.v.capture.Span()
	h.v.setWindow(engine.Window{Start: span.Start, End: span.Start + (span.End-span.Start)/2})
	h.frame()
	h.frame()
	checkLanes(t, h, p)
}

// Lanes follows the filter (D120).
func TestLanesFollowsFilter(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 900))
	f, err := engine.ParseFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	h.v.setFilter(f)
	h.waitFilter()
	h.frame()
	if p.data.filter != f {
		t.Fatal("the lanes are not the filter's")
	}
	checkLanes(t, h, p)
}

// The scale is chosen on the caption line or by command, and kept when another capture opens.
// The busiest bucket of the scale's reach is half a lane high; one packet is at least 1 px.
func TestLanesScale(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 900))
	if *p.scale != lanesLinear {
		t.Fatalf("default scale %q", *p.scale)
	}
	r := paneArea(t, h, PaneLanes)
	chip := p.chips[1].Add(r.Min)
	h.click(f32.Pt(float32(chip.Min.X+chip.Dx()/2), float32(chip.Min.Y+chip.Dy()/2)), 0)
	if *p.scale != lanesLane {
		t.Fatalf("after a click on the second chip: %q", *p.scale)
	}
	h.run("Lanes scale: one log scale for all lanes")
	if *p.scale != lanesLog || h.v.prefs.settings.LanesScale != lanesLog {
		t.Fatalf("after the command: %q, setting %q", *p.scale, h.v.prefs.settings.LanesScale)
	}
	p.reset()
	if *p.scale != lanesLog {
		t.Fatal("another capture forgot the scale")
	}
	// Settings load after the panes are made: the pane reads the setting as it is.
	h.v.prefs.settings.LanesScale = lanesLane
	if *p.scale != lanesLane {
		t.Fatalf("a loaded setting: %q", *p.scale)
	}
	h.frame()
	d, half := p.data, 14
	last := len(d.lanes) - 1
	for _, c := range []struct {
		scale     string
		lane      int
		v         int64
		want, min int
	}{
		{lanesLinear, 0, d.peak, half, 0},
		{lanesLane, last, d.peaks[last], half, 0},
		{lanesLog, last, d.peaks[last], 0, 1},
		{lanesLinear, last, 1, 0, 1},
		{lanesLane, last, 1, 0, 1},
		{lanesLog, last, 1, 0, 1},
	} {
		*p.scale = c.scale
		got := p.height(d, c.lane, c.v, half)
		if c.want > 0 && got != c.want || got < c.min {
			t.Fatalf("%s, lane %d, %d packets: %d px", c.scale, c.lane, c.v, got)
		}
	}
	if p.height(d, last, d.peaks[last], half) > p.height(d, 0, d.peak, half) {
		t.Fatal("the log scale isn't shared")
	}
}

// A click selects the lane's conversation; Ctrl adds or removes. With focus ↑ ↓ move the lane
// cursor, Page Down scrolls, Enter selects; the wheel scrolls three lanes a notch.
func TestLanesSelect(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 900))
	conv := func(i int) uint32 { return uint32(p.data.lanes[p.top+i].Conv) }
	h.click(lanePoint(t, h, p, 1, false), 0)
	if h.v.sel.kind != selConversations || h.v.sel.count() != 1 || !h.v.sel.has(selConversations, conv(1)) {
		t.Fatalf("click on a lane: %+v", h.v.sel)
	}
	h.click(lanePoint(t, h, p, 3, true), key.ModShortcut)
	if h.v.sel.count() != 2 || !h.v.sel.has(selConversations, conv(3)) {
		t.Fatalf("Ctrl+click on a lane's label: %+v", h.v.sel)
	}
	h.click(lanePoint(t, h, p, 3, false), key.ModShortcut)
	if h.v.sel.count() != 1 {
		t.Fatal("Ctrl+click didn't take the lane out")
	}
	h.v.focus = PaneLanes
	h.press(key.NamePageDown, 0)
	if p.top == 0 || p.cur < p.shownN-1 {
		t.Fatalf("Page Down: top %d cursor %d", p.top, p.cur)
	}
	h.press(key.NameUpArrow, 0)
	h.press(key.NameReturn, 0)
	if !h.v.sel.has(selConversations, uint32(p.data.lanes[p.cur].Conv)) || h.v.sel.count() != 1 {
		t.Fatalf("Enter: %+v", h.v.sel)
	}
	top := p.top
	h.r.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: lanePoint(t, h, p, 2, false), Scroll: f32.Pt(0, -120)})
	h.frame()
	if p.top != top-3 {
		t.Fatalf("the wheel moved the lanes from %d to %d, want three up", top, p.top)
	}
}

// While the capture grows, the window over all of it grows too: that neither cancels the count
// running nor takes the lanes drawn away. Zoomed, another window does both, and so does going back
// to the whole capture (#74, SPEC section 6).
func TestLanesGrownCapture(t *testing.T) {
	var texts []shownText
	textLog = &texts
	t.Cleanup(func() { textLog = nil })
	for _, c := range []struct {
		name            string
		whole, zoomed   bool // the running count's window, and the window now
		wantCancel      bool
		wantLanesHidden bool
	}{
		{"grown", true, false, false, false},
		{"zoomed in", true, true, true, true},
		{"moved", false, true, true, true},
		{"back to the whole", false, false, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, p := openLanes(t, DarkPalette, image.Pt(1000, 640))
			h.v.scan.still = false
			h.v.zoomed, p.data.whole = c.zoomed, c.whole
			cancelled := false
			tot := h.v.totals()
			p.job = &lanesJob{window: tot.window, filter: tot.filter, whole: c.whole, cancel: func() { cancelled = true }}
			now := *tot
			now.window.End += time.Second
			h.v.derived = &derived{totals: &now, selGen: h.v.sel.gen}
			gtx := h.gtx()
			gtx.Constraints.Max = image.Pt(800, 500)
			texts = texts[:0]
			p.layout(gtx, h.v.th)
			hidden := slices.ContainsFunc(texts, func(s shownText) bool { return s.whole == "Counting the lanes…" })
			if cancelled != c.wantCancel || hidden != c.wantLanesHidden {
				t.Fatalf("cancelled %v, lanes hidden %v; want %v, %v", cancelled, hidden, c.wantCancel, c.wantLanesHidden)
			}
		})
	}
}

// The hovered bucket's time in a window of 50 years, as one packet stamped 1970 gives (#96).
func TestLanesBucketStartLongWindow(t *testing.T) {
	const year = 365 * 24 * time.Hour
	d := &lanesData{window: engine.Window{Start: -50 * year}, n: 600}
	for b := range d.n {
		want := -50*year + time.Duration(b)*(50*year/600)
		if got := d.bucketStart(b); (got - want).Abs() > time.Millisecond {
			t.Fatalf("bucket %d starts at %v, want %v", b, got, want)
		}
	}
}

// A cancelled count is dropped: the lanes shown, their scroll and the lane cursor stay (#74).
func TestLanesCancelledCountDropped(t *testing.T) {
	h, p := openLanes(t, DarkPalette, image.Pt(1000, 640))
	p.top, p.cur = 3, 5
	old := p.data
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := countLanes(ctx, h.v.view(), h.v.totals(), old.n)
	if d.lanes != nil {
		t.Fatal("the count ran to its end")
	}
	p.job = &lanesJob{cancel: cancel}
	p.results <- d
	p.receive()
	if p.data != old || p.top != 3 || p.cur != 5 || p.job != nil {
		t.Fatalf("after a cancelled count: its data taken %v, top %d, cursor %d", p.data != old, p.top, p.cur)
	}
}

// Headless render check, dark and light: Lanes, then with its busiest endpoint selected and a
// bucket hovered (D126(4), D89(3), D121(1)).
func TestRenderLanes(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			utcClock(t)
			h, p := openLanes(t, pal, image.Pt(1000, 640))
			checkRender(t, "lanes", pal, h.screenshot())
			busiest := h.v.totals().endpoints[0]
			for _, a := range h.v.totals().endpoints {
				if a.Packets > busiest.Packets {
					busiest = a
				}
			}
			h.v.selectOnly(selEndpoints, uint32(busiest.Endpoint))
			h.r.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: lanePoint(t, h, p, 2, false)})
			h.frame()
			h.frame()
			checkRender(t, "lanes_selected", pal, h.screenshot())
		})
	}
}

// TestLanesBarsOpaque: a lane's bars are drawn in its colour blended over the lane in linear
// light, as Gio blends the shapes around them, so they read the same under every GPU backend;
// a see-through bars image had drawn #7b9fc8 here against #86acda (#50).
func TestLanesBarsOpaque(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, p := openLanes(t, pal, image.Pt(1000, 640))
			img := h.screenshot()
			want := linearOver(pal.EdgeActive, pal.Background)
			r := paneArea(t, h, PaneLanes)
			y := r.Min.Y + p.plot.Min.Y + p.laneH/2 - 1 // the row just above lane 0's middle: its A→B bars
			near := func(a, b color.Color) bool {
				ar, ag, ab, _ := a.RGBA()
				br, bg, bb, _ := b.RGBA()
				d := func(x, y uint32) bool { return max(x, y)-min(x, y) <= 2<<8 }
				return d(ar, br) && d(ag, bg) && d(ab, bb)
			}
			bars, other := 0, map[color.Color]int{}
			for x := r.Min.X + p.plot.Min.X; x < r.Min.X+p.plot.Max.X; x++ {
				switch c := img.At(x, y); {
				case near(c, want):
					bars++
				case !near(c, pal.Background):
					other[c]++
				}
			}
			if bars < 10 || len(other) > 2 {
				t.Errorf("lane 0: %d pixels of the bar colour %v; others: %v", bars, want, other)
			}
		})
	}
}

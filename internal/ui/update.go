package ui

import (
	"context"
	"image"
	"log"
	"strings"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/widget"

	updates "github.com/GamehunterKaan/PulseMap/internal/update"
)

// updateStrip is the update check's place in the window (D19, D210): a strip under the toolbar
// that asks once whether to check, and later says a newer release is out. internal/update keeps
// the state and makes the only network call; this decides when, and draws.
type updateStrip struct {
	dir, version string // update.json's folder ("" until UseUpdates: no question, no check)
	state        updates.State
	frames       int                // frames drawn since UseUpdates: the check starts after the first
	started      bool               // the check ran, or is running, this launch
	cancel       context.CancelFunc // stops a running check at Close
	done         chan updateAnswer
	taken        bool            // the check's answer has come
	rel          updates.Release // a newer release to tell of; Version "" for none

	yes, no, open, dismiss widget.Clickable
	at                     map[*widget.Clickable]image.Rectangle // the buttons drawn, in the window
}

type updateAnswer struct {
	rel   updates.Release
	newer bool
	err   error
}

// UseUpdates gives the update check its folder, %APPDATA%\PulseMap, and this build's version.
// Without a call, as in tests, or for a development build, nothing is asked or checked.
func (v *View) UseUpdates(dir, version string) {
	if !updates.Checks(version) {
		return
	}
	v.upd.dir, v.upd.version, v.upd.frames = dir, version, 0 // main calls it before any frame
	v.upd.state = updates.Load(dir)
}

// The strip's height and its buttons' words.
const (
	updateStripH  = 36
	updateAsk     = "Check GitHub once a day for a newer PulseMap? It sends nothing about you or your captures."
	updateYes     = "Check daily"
	updateNo      = "No thanks"
	updateOpen    = "Open release page"
	updateDismiss = "Dismiss"
)

// updateOut is the notice for rel.
func updateOut(rel updates.Release) string { return "PulseMap " + rel.Version + " is out." }

// updateFrame handles the strip's buttons and the check's answer, starts the check after the
// first frame, and draws the strip at y, returning its height (0 when there is nothing to say).
func (v *View) updateFrame(gtx layout.Context, y int) int {
	u := &v.upd
	defer func() { u.frames++ }()
	select {
	case a := <-u.done:
		u.taken = true
		if a.err != nil {
			log.Println("pulsemap: update check:", a.err) // never shown (D19)
		}
		if a.newer && u.state.On { // Check offers nothing up to a dismissed version
			u.rel = a.rel
		}
	default:
	}
	if u.yes.Clicked(gtx) {
		v.setUpdateChoice(true)
	}
	if u.no.Clicked(gtx) {
		v.setUpdateChoice(false)
	}
	if u.open.Clicked(gtx) {
		if !releaseLink(u.rel.URL) { // only a link internal/update built (D210(3))
			log.Printf("pulsemap: update notice: not a release page: %q", u.rel.URL)
		} else if err := v.hooks.openURL(u.rel.URL); err != nil {
			v.notify("Couldn't open the release page: "+err.Error(), roleWarning)
		}
	}
	if u.dismiss.Clicked(gtx) {
		if err := v.hooks.dismissUpdate(u.dir, u.rel.Version); err != nil {
			log.Println("pulsemap: update notice:", err)
		}
		u.rel = updates.Release{}
	}
	switch {
	case u.dir == "" || u.started || !u.state.On:
	case u.frames == 0:
		gtx.Execute(op.InvalidateCmd{}) // a second frame, to start it from
	default:
		v.startUpdateCheck()
	}

	var text string
	var btns []*widget.Clickable
	var words []string
	switch {
	case u.dir != "" && !u.state.Asked:
		text, btns, words = updateAsk, []*widget.Clickable{&u.yes, &u.no}, []string{updateYes, updateNo}
	case u.rel.Version != "":
		text, btns, words = updateOut(u.rel), []*widget.Clickable{&u.open, &u.dismiss}, []string{updateOpen, updateDismiss}
	default:
		u.at = nil
		return 0
	}
	th, w, h := v.th, gtx.Constraints.Max.X, gtx.Dp(updateStripH)
	u.at = map[*widget.Clickable]image.Rectangle{}
	st := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
	defer st.Pop()
	fillRect(gtx.Ops, image.Rect(0, 0, w, h), th.Surface)
	fillRect(gtx.Ops, image.Rect(0, h-max(gtx.Dp(1), 1), w, h), th.Divider)
	pad, by := gtx.Dp(12), (h-gtx.Dp(24))/2
	x := w - pad
	for i := len(btns) - 1; i >= 0; i-- {
		bw := plainButtonWidth(gtx, th, words[i])
		x -= bw
		plainButton(gtx, th, btns[i], words[i], x, by, true)
		u.at[btns[i]] = image.Rect(x, y+by, x+bw, y+by+gtx.Dp(24))
		if gtx.Focused(btns[i]) { // reached by Tab (D43)
			frame(gtx.Ops, image.Rect(x, by, x+bw, by+gtx.Dp(24)), gtx.Dp(2), th.NodeStroke)
		}
		x -= gtx.Dp(8)
	}
	room := x - gtx.Dp(8) - pad
	t := shorten(text, room, func(s string) int { return textWidth(gtx, th, s) })
	label(gtx, th, t, pad, (h-gtx.Dp(17))/2, 13, th.Text, false)
	at := image.Pt(pad, y+(h-gtx.Dp(17))/2)
	logText(t, text, image.Rectangle{Min: at, Max: at.Add(image.Pt(textWidth(gtx, th, t), gtx.Dp(17)))},
		image.Rectangle{Min: at, Max: at.Add(image.Pt(room, gtx.Dp(17)))})
	return h
}

// setUpdateChoice records the user's answer, from the strip or the command (D210(2)).
func (v *View) setUpdateChoice(on bool) {
	u := &v.upd
	if err := updates.SetChoice(u.dir, on); err != nil {
		v.notify("Couldn't save the update choice: "+err.Error(), roleWarning)
		return
	}
	u.state = updates.Load(u.dir)
	if !on {
		u.rel = updates.Release{}
	}
}

// startUpdateCheck runs the check off the frame; its answer comes back through done.
func (v *View) startUpdateCheck() {
	u := &v.upd
	ctx, cancel := context.WithCancel(context.Background())
	u.started, u.cancel, u.done = true, cancel, make(chan updateAnswer, 1)
	check, dir, version, done := v.hooks.checkUpdate, u.dir, u.version, u.done
	go func() {
		rel, newer, err := check(ctx, dir, version)
		done <- updateAnswer{rel, newer, err}
		v.redraw()
	}()
}

// stopUpdateCheck stops a running check (at Close).
func (v *View) stopUpdateCheck() {
	if v.upd.cancel != nil {
		v.upd.cancel()
	}
}

// updateCommands is "Check for updates daily", ticked when on (D210(2)).
func (v *View) updateCommands() []command {
	return []command{{
		title:  "Check for updates daily",
		ok:     func() bool { return v.upd.dir != "" },
		ticked: func() bool { return v.upd.state.On },
		run:    func() { v.setUpdateChoice(!v.upd.state.On) },
	}}
}

// releaseLink reports whether url is a release page internal/update built: only that is opened.
func releaseLink(url string) bool {
	const page = "https://github.com/GamehunterKaan/PulseMap/releases/tag/"
	rest, ok := strings.CutPrefix(url, page)
	rest = strings.TrimPrefix(rest, "v")
	return ok && rest != "" && strings.Trim(rest, "0123456789.") == "" && !strings.ContainsAny(rest, " ")
}

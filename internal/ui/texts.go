package ui

import (
	"fmt"
	"image"
	"image/color"
	"strings"

	"gioui.org/layout"
)

// shownText is a text as drawn, for tests (#36, #39): s, shortened from whole, measured at r,
// inside the room it was given, in the pane at pane; all in dock coordinates.
type shownText struct {
	s, whole      string
	r, room, pane image.Rectangle
}

// textLog, when a test sets it, gathers the texts the panes and the tab strip draw. textPane is
// the pane being drawn, in dock coordinates (zero for the tab strip). Nil in the app: nothing is
// recorded.
var (
	textLog  *[]shownText
	textPane image.Rectangle
)

// logText records s, shortened from whole, drawn at r inside room, both in the drawing pane's
// coordinates.
func logText(s, whole string, r, room image.Rectangle) {
	if textLog == nil {
		return
	}
	o := textPane.Min
	*textLog = append(*textLog, shownText{s, whole, r.Add(o), room.Add(o), textPane})
}

// counted is n and the word for it: "1 flow", "3 flows".
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprint(n, " ", many)
}

// wrap breaks s into lines at most w wide with width, between words, and inside a word only
// when the word alone is wider: a warning is never cut, however narrow (#39).
func wrap(s string, w int, width func(string) int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		if t := strings.TrimSpace(line + " " + word); width(t) <= w || line == "" && width(word) <= w {
			line = t
			continue
		}
		if line != "" {
			lines = append(lines, line)
			line = ""
		}
		for width(word) > w { // a word wider than the line: as much as fits, at least a rune
			r := []rune(word)
			n := len(r) - 1
			for n > 1 && width(string(r[:n])) > w {
				n--
			}
			lines = append(lines, string(r[:n]))
			word = string(r[n:])
		}
		line = word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// shorten is s cut with "…" to measure at most w wide with width, or "" when only "…" would be
// left: a lone ellipsis says nothing.
func shorten(s string, w int, width func(string) int) string {
	if width(s) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 {
		r = r[:len(r)-1]
		t := strings.TrimRight(string(r), " ,;·(") + "…"
		if t != "…" && width(t) <= w {
			return t
		}
	}
	return ""
}

// fitText draws s at at in textAt's style, shortened to w with "…" (or not at all), records it,
// and returns its size.
func fitText(gtx layout.Context, th *Theme, at image.Point, s string, w int, c color.NRGBA) image.Point {
	t := shorten(s, w, func(s string) int { return measure(gtx, th, s).X })
	if t == "" {
		return image.Point{}
	}
	sz := textAt(gtx, th, at, t, c)
	logText(t, s, image.Rectangle{Min: at, Max: at.Add(sz)}, image.Rectangle{Min: at, Max: at.Add(image.Pt(w, sz.Y))})
	return sz
}

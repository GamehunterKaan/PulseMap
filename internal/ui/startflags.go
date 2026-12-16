package ui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The command line's --at and --filter (SPEC §8, D120, D123), applied to the first capture the
// window opens.

// atTime is a parsed --at: an offset since the first packet as the clock shows it, or a clock
// time.
type atTime struct {
	text   string
	offset time.Duration // when clock is zero
	clock  time.Time
}

// parseAt reads `90`, `1:30`, `1:02:03.5` (seconds, minutes:seconds, hours:minutes:seconds) or an
// RFC 3339 time; an RFC 3339 time without a zone is local.
func parseAt(s string) (atTime, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "T") || strings.Count(s, "-") >= 2 {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return atTime{text: s, clock: t}, nil
		}
		t, err := time.ParseInLocation("2006-01-02T15:04:05.999999999", s, time.Local)
		if err != nil {
			return atTime{}, fmt.Errorf("--at %q: not an RFC 3339 time such as 2026-01-01T12:00:05Z", s)
		}
		return atTime{text: s, clock: t}, nil
	}
	parts := strings.Split(s, ":")
	bad := fmt.Errorf("--at %q: want seconds (90), m:ss (1:30), h:mm:ss.s (1:02:03.5) or an RFC 3339 time", s)
	if len(parts) > 3 || s == "" {
		return atTime{}, bad
	}
	// Seconds are digits with at most one point: ParseFloat alone takes NaN, Inf and hex floats.
	last := parts[len(parts)-1]
	if strings.Trim(last, "0123456789.") != "" || strings.Count(last, ".") > 1 || strings.Trim(last, ".") == "" {
		return atTime{}, bad
	}
	sec, err := strconv.ParseFloat(last, 64)
	if err != nil || sec > 1e9 {
		return atTime{}, bad
	}
	d := time.Duration(sec * float64(time.Second))
	unit := time.Minute
	for i := len(parts) - 2; i >= 0; i-- {
		n, err := strconv.ParseUint(parts[i], 10, 32)
		if err != nil || n > maxAtField { // the sum stays far from overflowing
			return atTime{}, bad
		}
		d += time.Duration(n) * unit
		unit = time.Hour
	}
	return atTime{text: s, offset: d}, nil
}

// maxAtField bounds --at's hours and minutes: a million hours is over a century.
const maxAtField = 1_000_000

// StartAt places the playhead at s once the first capture has indexed that far (--at). A bad s is
// returned, and shown in the bar.
func (v *View) StartAt(s string) error {
	a, err := parseAt(s)
	if err != nil {
		v.atNote = err.Error()
		return err
	}
	v.pendingAt = &a
	return nil
}

// StartFilter applies expr to the first capture (--filter). An expression that doesn't parse is
// returned and left in the filter field with its error shown; nothing is filtered (D120).
func (v *View) StartFilter(expr string) error {
	v.pendingFilter = &expr
	_, err := engine.ParseFilter(expr)
	return err
}

// applyStart applies --filter once a capture has opened, and --at once indexing has reached it.
func (v *View) applyStart() {
	if v.capture == nil {
		return
	}
	if f := v.pendingFilter; f != nil {
		v.pendingFilter = nil
		v.filterBar.setText(*f)
		v.applyFilter()
	}
	a := v.pendingAt
	if a == nil || !v.started {
		return
	}
	span := v.capture.Span()
	t := span.Start + a.offset
	if !a.clock.IsZero() {
		t = a.clock.Sub(v.capture.Start())
	}
	done := v.capture.Progress().Done
	if t > span.End && !done {
		return // not indexed that far yet
	}
	v.pendingAt = nil
	switch {
	case t > span.End:
		v.atNote = "--at " + a.text + " is after the capture's end: the playhead is at the end"
	case t < span.Start:
		v.atNote = "--at " + a.text + " is before the capture's start: the playhead is at the start"
	}
	v.seek(t)
}

package ui

import (
	"errors"
	"image"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gioui.org/io/key"
)

// TestMakeDefault (D219(3), #52): "Make PulseMap the default for captures", from the command list
// and from Settings, hands Windows' Default apps link for PulseMap's registered name to the shell
// as a link, not a command line; where that link fails, the Default apps page; where both
// fail, a warning in the bar.
func TestMakeDefault(t *testing.T) {
	// The link to open goes to ShellExecute's "open" verb (shellOpen), never to a process.
	if got, want := reflect.ValueOf(defaultExportHooks().shellOpen).Pointer(), reflect.ValueOf(shellOpen).Pointer(); got != want {
		t.Fatal("the Default apps link isn't opened by shellOpen")
	}
	want := []string{"ms-settings:defaultapps?registeredAppMachine=PulseMap", "ms-settings:defaultapps"}
	if !slices.Equal(defaultAppsLinks, want) {
		t.Fatalf("links %q, want %q", defaultAppsLinks, want)
	}
	for _, l := range defaultAppsLinks { // a link, nothing a shell would read as a program and arguments
		if !strings.HasPrefix(l, "ms-settings:") || strings.ContainsAny(l, " \"'&|<>^%") {
			t.Fatalf("%q isn't a plain ms-settings link", l)
		}
	}

	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
	var opened []string
	failing := 0 // how many links fail, from the first
	h.v.hooks.shellOpen = func(u string) error {
		opened = append(opened, u)
		if len(opened) <= failing {
			return errors.New("no handler")
		}
		return nil
	}

	h.run(makeDefaultTitle)
	if !slices.Equal(opened, want[:1]) || h.v.notice.text != "" {
		t.Fatalf("the command opened %q, notice %q; want %q", opened, h.v.notice.text, want[:1])
	}

	opened, failing = nil, 1
	h.run(makeDefaultTitle)
	if !slices.Equal(opened, want) || h.v.notice.text != "" {
		t.Fatalf("with the first link failing: opened %q, notice %q; want %q", opened, h.v.notice.text, want)
	}

	opened, failing = nil, 2
	h.run(makeDefaultTitle)
	if !slices.Equal(opened, want) || h.v.notice.role != roleWarning || !strings.Contains(h.v.notice.text, "Default apps") {
		t.Fatalf("with both failing: opened %q, notice %q", opened, h.v.notice.text)
	}

	// From Settings: Tab reaches the button first when nothing is changed, Enter presses it.
	h.v.notice, opened, failing = notice{}, nil, 0
	h.v.dock = newDock()
	h.v.dock.Show(PaneSettings)
	h.v.focus = PaneSettings
	h.frame()
	h.frame()
	p := h.v.panes[PaneSettings].(*Settings)
	h.press(key.NameTab, 0)
	if !h.focusCtx().Focused(&p.makeDefault) {
		t.Fatal("Tab didn't reach the Settings button")
	}
	h.press(key.NameReturn, 0)
	if !slices.Equal(opened, want[:1]) {
		t.Fatalf("the Settings button opened %q, want %q", opened, want[:1])
	}
}

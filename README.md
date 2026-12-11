# PulseMap

A native Windows desktop app that shows how traffic moves in a packet capture: who talks to whom,
when, how much, and what stands out.

**Status:** being rebuilt from scratch in Go. Nothing is released yet. The design is in
[SPEC.md](SPEC.md); progress is tracked in the GitHub milestones. The earlier Python version is
preserved at the `python-final` tag.

## Accessibility in v1

- Protocol colours come from the Okabe–Ito palette, which stays distinct under the common kinds
  of colour blindness. Colour is never the only cue: each protocol's pulses also have their own
  shape (TCP circle, UDP square, ICMP diamond, other triangle), and the legend names them.
- Everything works from the keyboard. Ctrl+Shift+P lists every command with its shortcut; F6
  moves between panes, Ctrl+Tab between tabs, and the arrows go to the focused pane.
- Dark and light themes, with readable contrast, follow the Windows setting.
- Not in v1: screen readers get nothing from PulseMap's window, and Windows contrast themes are
  not followed. Contrast themes will be looked at again before v1.0 (D43).

Licence: [MIT](LICENSE).

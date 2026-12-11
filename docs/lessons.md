# Lessons

What this project taught us: choices that worked and should be kept, and gotchas that cost real
time. Add to this file whenever something surprises you; a gotcha recorded once saves the next
session the same afternoon.

## What worked: keep doing it

- **Spike before asking.** Every platform question in the interview was answered by a 5-minute
  measurement in `spikes/` (ignored by git), not by memory. Keep spikes there, never in shipped code.

## Gotchas

### Gio (UI)
- **Draw one batched path per style, not one shape at a time.** Filling 1,500 strokes and 1,500
  dots one by one ran at 36 fps (worst frame 29 ms); the same scene as one stroke path and one
  outline path ran at 95 fps (worst frame 13 ms) on this machine (spike S2).
- **Two `clip.Path`s can't be open on the same `op.Ops` at once.** Calling `Begin` on a second
  path while the first is still recording panics with "cannot mix multi ops with single ones".
  Build one path, `End` it and paint it, then start the next.
- **Gio's headless renderer works on Windows** (`gioui.org/gpu/headless`, exact pixels, spike S7):
  use it for render checks. Unknown whether it works on a GPU-less CI runner (SPEC Q-2).

### Packet libraries
- **`gopacket/pcap` loads `wpcap.dll` in `init()` and ignores the failure** (read in
  gopacket v1.8.1 `pcap/pcap_windows.go`, not measured). Importing it doesn't stop the app starting
  without Npcap, but v1 must not import it at all (D22): check with `go list -deps`.
- **`gopacket/pcap` needs cgo on Linux and macOS**; on Windows it builds without cgo (spike S1).
  File reading (`gopacket/pcapgo`) is pure Go everywhere.
- **Decode with the capture's link type, not `LayerTypeEthernet`.** Captures carry their own link
  type (loopback captures commonly use a null/loopback header, not Ethernet). Recalled, not
  measured: spike S1 counted 139 loopback packets in 5 s but never checked their link type.
- **Fyne needs cgo** (its GL driver), so it doesn't build on this machine without gcc (spike S3).
- **Gio needs cgo on Linux** (`gioui.org/internal/vk` is excluded without it, spike S8); only the
  engine is built for Linux (D5).

### Go tooling
- **`go get github.com/gopacket/gopacket` leaves `go.sum` without `golang.org/x/sys`**: the
  build then fails with "missing go.sum entry". Run `go mod tidy` after adding it.

### Measuring
- **A capture you just generated is in the OS file cache.** Spike S4's 0.38 s for 1.33 GB
  (3.3 GB/s) was CPU-bound, not disk-bound. Measure cold-cache reads separately (M0 box).

### This machine
- **Don't call `python` from Git Bash here.** A stray `python -` waited forever on stdin (the
  Windows Store alias) and blocked a command for 5 minutes. There is no Python in this project.
- **The shell is not elevated**, and Npcap on this machine lets ordinary users capture (spike S1):
  a capture that works here may still fail for a user whose Npcap is admin-only.

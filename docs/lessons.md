# Lessons

What this project taught us: choices that worked and should be kept, and gotchas that cost real
time. Add to this file whenever something surprises you; a gotcha recorded once saves the next
session the same afternoon.

## What worked: keep doing it

- **Spike before asking.** Every platform question in the interview was answered by a 5-minute
  measurement in `spikes/` (ignored by git), not by memory. Keep spikes there, never in shipped code.

## Gotchas

### Gio (UI)
- **A widget drawn after a pane's `event.Op` area is closed keeps the wheel from the pane.** Events go to
  the topmost area under the pointer and the areas it is nested in, not to a sibling behind it. The
  settings pane didn't scroll with the pointer over a detector's row (a `widget.Clickable`) until its
  rows were drawn inside its own area (#76).
- **Draw one batched path per style, not one shape at a time.** Filling 1,500 strokes and 1,500
  dots one by one ran at 36 fps (worst frame 29 ms); the same scene as one stroke path and one
  outline path ran at 95 fps (worst frame 13 ms) on this machine (spike S2).
- **The headless renderer is not bit-exact.** The same ops rendered twice, each in a new
  `headless.Window` (as `harness.screenshot` does), differ by 3–5 of 255 per channel, and a few
  pixels by up to 18, on the Intel UHD here. A render comparison stricter than that flakes:
  `TestGraphEdgePiecesLookSame` failed 3 runs in 100 with "at most 8". `compare` (more than 24 counts)
  absorbs it; a test that must be stricter counts pixels over a bound and allows a few.
- **Two `clip.Path`s can't be open on the same `op.Ops` at once.** Calling `Begin` on a second
  path while the first is still recording panics with "cannot mix multi ops with single ones".
  Build one path, `End` it and paint it, then start the next.
- **Don't stroke many open segments in one path (`clip.Stroke`)**: it leaves faint vertical
  streaks below them, down to the bottom of the clip. Seen in M0 with 169 edges and with stroked
  node rings. Draw edges as thin quads filled with `clip.Outline` (same winding for every quad, so
  crossings stay filled under Gio's non-zero rule) and rings as a disc under a smaller disc.
- **Unconnected groups drift apart under a fixed gravity**: IPv4 and IPv6 endpoints never share a
  conversation, and with gravity 0.1 they settled half a window apart. Gravity grows with
  √(endpoints) now.
- **Don't use two `struct{}` fields as Gio event tags.** Zero-size fields can share an address,
  so `&t.seek` and `&t.overview` were one tag: the overview's handler, which ran first, took every
  press meant for the histogram, while the wheel (only in the histogram's filter) still worked.
  Cost an hour in S27. Use a non-zero-size field (`byte`) or a typed tag, as the dock does.
- **Gio's headless renderer works on Windows** (`gioui.org/gpu/headless`, exact pixels, spike S7):
  use it for render checks. It also works on GitHub's GPU-less Windows runners (SPEC Q-2, first CI run).
- **Gio builds a path's vertices again every frame unless the same recorded op is replayed.**
  Its path cache is keyed by the op's place in an `op.Ops`, so paths recorded into the frame's ops
  (reset each frame) are decoded, split and uploaded anew: at 777 Graph nodes that was 11 of a
  22 ms frame, on the CPU. Record a still layer into an `op.Ops` of its own, kept while its inputs
  don't change, and add its `CallOp` each frame: Gio's share fell to 4 ms (#6, `spikes/s13b`).
  Measuring many strings each frame thrashes the shaper's 1,000-string cache in the same way: keep
  sizes by text. And the headless renderer's adapter can change (RTX 5070 on 2026-12-18, Intel
  UHD the day before): log it, and compare only runs of one sitting.
- **Shapes, not pixels, set the Graph's GPU cost.** At 1000×640 px, every 1,000 nodes (two disc
  paths) cost about 2 ms of GPU time and every 1,000 pulses with halos about 1.75 ms; edges and
  labels are cheap (spike S13). Budget pulses as well as endpoints.
- **Many dim edges are the Graph's GPU cost on a weak GPU.** Edges are cheap at a few hundred, but
  on the Intel UHD, 8,480 translucent edges among 498 nodes took 16 of the frame's 18 ms of GPU
  time (2–3 ms with them off; pulses, nodes, labels, subnet areas under 0.5 ms each; halos 1 ms).
  Gio fills each path piece over its bounding box, so the cost follows the edges' ink, not their
  number. Shorter pieces trade GPU for CPU (32 px: GPU 19 → 11 ms, but a moving frame's CPU 17 →
  32 ms), so they don't pay. Only fewer edge pixels would. The RTX 5070 draws the same in 1–2 ms,
  so measure on the weak GPU (S13b, 2026-12-18).
- **Copying and sorting the engine's tables is not frame-cheap**: 150 ms at 120k endpoints and
  488k conversations (spike S13). Count on another goroutine and hand the frame the result.
- **In a text table, new text is what costs the frame.** Gio shapes each string it hasn't cached
  (an LRU of 1,000) and builds a new path for it: a 40 × 8 table paging to new text took 6–16 ms
  of CPU a page, about half of it shaping, and the new paths added GPU time. Glyphs from a
  per-character cache passed to `Shaper.Shape` halve the CPU; one cached path per character,
  placed per glyph, removes the CPU but costs 40–100 ms of GPU in thousands of fills (spike S21).
- **A force layout's temperature caps how far a node can ever travel.** With displacement capped at
  the temperature and cooling ×0.97 a step, a component restarted at 0.5 moves each node at most
  about 17 units in all. Nodes kept from another graph (a filter, a grown capture) or seeded on a
  spiral by ID start further apart than that and settle stretched, looking fine in tests on small
  captures. Warm a component to its own reach, or shrink it first (Graph under udp, net-large).
- **Thousands of small rectangles cost GPU every frame, even unchanged.** Lanes' bars, about 6,700
  rectangles in one `clip.Outline` path per colour, took a whole window from about 6 ms to 15–16 ms
  a frame (worst 21), with 1.6 ms of CPU: Gio rasterises the path again each frame. Drawn into an
  `image.RGBA` when they change and shown as one `paint.ImageOp`, the same frame is back to 5–6 ms
  while playing (`spikes/s28-lanes-frame`). For many small static shapes, draw an image.
- **The Go fonts have no ✓ (U+2713), nor ⇞ ⌤ ⏎.** With `text.NoSystemFonts()` a missing rune draws
  as the font's empty box, so a ticked checklist read as unticked boxes and the unticked entry as
  blank (#28, auto-check 1's 05b). Draw marks as shapes; check a new symbol with
  `sfnt.Parse(goregular.TTF)` and `GlyphIndex` (0: missing) before using it. The Go fonts' hyphen
  is drawn wide, like an en dash: that is the font, not the text.
- **A walkthrough that never zooms, pans or clicks the Graph never leaves the fitted view** (#41):
  the view stays manual after any drag, even a click's few pixels of jitter, and no headless test
  filtered after one, so a filter leaving the endpoints off-pane went unseen until the owner's look.
  Put the user's earlier gestures into such tests. Also: `h.frame()` is dated one fixed time, so
  easing never moves under it; test easing with `h.frameAt(now)`, `now` only ever advancing. One
  `h.frame()` between them goes back in time and makes the easing step negative (the scale ran to
  NaN, and once the test hung): pick and click before the dated frames.
- **Gio loads ANGLE's DLLs by name from the exe's folder, and `SetDefaultDllDirectories` doesn't
  stop it** (#35). Its Windows OpenGL fallback (`internal/egl`, `internal/gl`) calls
  `LoadLibraryEx` for `libEGL.dll`, `libGLESv2.dll` and `d3dcompiler_47.dll` with
  `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`, which includes the application's folder. Explicit search
  flags win over `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, which only changes
  calls passing none: a spike loaded a `libEGL.dll` planted beside the exe with it set, while a
  flags-0 load was refused. Gio's `noopengl` build tag drops that path.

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

- **pcapgo's `NgReader` drops packets silently unless `WantMixedLinkType` is set**: with the
  default options, a packet from an interface whose link type differs from the first interface's
  never reaches the caller, so it can't be counted. Found in the M0 input review.
- **pcapgo's `NgReader` skips some damaged blocks itself and still returns an error** (block too
  short, unknown interface): reading can go on after it. Classic pcap can't resync.
- **`time.Time.Sub` saturates, and a pcapng Simple Packet Block has no timestamp** (`time.Time{}`):
  one such packet next to a 2020 one gives a saturated offset, and `off+1` wraps. Keep timestamps
  within 1970–2262 (what `UnixNano` holds) and duration arithmetic stays exact.
- **`offset × buckets` overflows int64 at modest spans**: 2^63 ns / 400 buckets is 267 days.
  Scale in float64. The fuzz targets must call the queries the UI makes, not only open the file:
  `FuzzOpen` missed this until it called `Activity`.
- **Check a claim against Wireshark before reporting it upstream.** gopacket/gopacket#187 said
  pcapgo's wrapped microsecond timestamp differed from other readers; tshark 4.6.10 wraps the same
  way, so the report was corrected in a comment and no PR was opened (D60). tshark is installed:
  `C:\Program Files\Wireshark\tshark.exe -r file -T fields -e frame.time_epoch`.

### Go tooling
- **`go get github.com/gopacket/gopacket` leaves `go.sum` without `golang.org/x/sys`**: the
  build then fails with "missing go.sum entry". Run `go mod tidy` after adding it.
- **`go test -race` needs cgo and a C compiler**, and this machine has none: the gate runs tests
  without `-race` here and CI runs them with it. Don't install a compiler just for this.
- **A spike folder without its own `go.mod` joins the main module**: `go list ./...` picks up its
  `.go` files, and the gate fails on them (gofmt, vet, test). Give every spike folder a `go.mod`.
- **Fuzzing on Windows shows bursts of `0/sec` for several seconds**, mostly right after "new
  interesting" inputs while they are minimised. It isn't a hang: a hang fails the run.
- **`go vet ./...` and `go test ./...` include Go files under `spikes/`**, though git ignores
  them. A spike built against newer engine code breaks the gate on an older checkout (a bridge
  commit on master): move its `.go` files aside, or keep spikes as `.go.txt` when not running.

- **`debug.SetCrashOutput` misses a fatal error's first line.** For a panic the crash output
  starts with `panic: …`; for a fatal runtime error (`fatal error: concurrent map writes`, an
  unlocked mutex) the runtime prints that line before it counts as crashing, so it goes to stderr
  only and the crash output starts at `goroutine 1 [running]:` (Go 1.27.3, `runtime.fatal`). The
  stack still names the cause (`sync.fatal`, `maps.fatal`); test for that, not the first line.

- **Gio's `app` package takes over the standard logger in a windowed build with no stderr.** Its
  `init` (gioui.org v0.10.3, `app/log_windows.go`) clears `log`'s date and time flags and sends
  output to `OutputDebugString` when `syscall.Stderr == 0`, which is every `-H=windowsgui` start
  from Explorer. Anything that redirects the log later must set the flags itself (D160's
  `startLog` does).
- **`go test -race` isn't supported on windows/arm64** ("-race is not supported on
  windows/arm64"), though the arm64 runner has a C compiler. The gate skips `-race` there.
- **A test that swaps a package hook races with a goroutine it abandoned.** A lookup left running
  past its deadline read the hook after the test had put the next fake in it; only CI's `-race`
  saw it. Read hooks once before starting the goroutine and hand them in.
- **WinHTTP caches a proxy script by URL despite the no-cache flags**
  (`WINHTTP_AUTOPROXY_NO_CACHE_CLIENT | _SVC`): a second script at the same loopback URL gave the
  first one's answer. Give each test script its own URL. Windows' auto-proxy service
  (`WinHttpAutoProxySvc`) can't be stopped even by a CI runner's administrator (error 5).

- **A "directory is not empty" from `t.TempDir` cleanup is a late writer, not Windows being slow.**
  `TestClearIndexCache` flaked once in about 50 (#38): detection, stopped without waiting, still
  renamed `findings.tmp` into the cache entry after `Close` returned. To find such a writer,
  register a cleanup before the one that closes, list the folder, sleep, list again, and log the
  difference; then make the closing call wait rather than retrying the removal.
- **Float results differ on arm64: the compiler fuses `x*y+z` there.** The icon test compared
  rasterized pixels exactly; `x/image/vector`'s float32 curve and line setup rounds differently on
  arm64, moving edge pixels by up to 2 of 255, so master's arm64 CI went red (#37). Compare
  generated images with a small tolerance. `GOAMD64=v3 go test` fuses on amd64 too and reproduces
  that edge rounding here, but not arm64's Graph layout: each architecture's compiler fuses
  different expressions, and the force layout's thousands of steps magnify the difference (#34,
  D231). Measure arm64 on arm64.

### PowerShell (the gate)
- **`$x = if (...) { @('a') } else { @('b') }` gives a string, not an array**: PowerShell unrolls
  a one-element array, and splatting the string (`go vet @x`) passes it one character at a time.
  Wrap the whole `if` in `@(...)`.
- **`$LASTEXITCODE` keeps the last native command's code across steps**: reset it to 0 before
  each step, or an earlier failing probe (`go list` on no packages) fails the next step.
- **Don't pipe the gate through `tail`**: the shell reports the pipe's exit code (0), so a
  gofmt failure looked like a pass. Write the output to a log, check the exit code, and look for
  the last line "gate: pass".
- **Chain the push to the gate with `&&`, never `;`**: `pwsh scripts/gate.ps1; git push` pushed
  after a failed gate and broke master's UI tests for one commit (track A, b56d380). Use
  `pwsh scripts/gate.ps1 && git pull --rebase && git push`.

- **`@(@('a', 'b'))` is `@('a', 'b')`, not an array holding one pair**: PowerShell flattens it, so
  a loop over "pairs" got single strings and `wix build -o $b[1]` got "." (track B's MSI). Write
  `@(, @('a', 'b'))` for a one-element array of arrays, and `+= , @(...)` to add a pair.
- **`[string]` of a function's empty output is `$null`, not `''`**: a function that outputs nothing
  gives `$got` AutomationNull, `[string]$got` stays `$null`, and `$null -ne ''` is true, so
  test-msi failed with "handler is '', want ''" (track B, D250). Compare `"$got"` instead.
- **A function named like a built-in alias never runs**: `function Del { }` loses to `del`
  (Remove-Item), and the call fails with "A positional parameter cannot be found" (track B's spike,
  #52). Name helpers Verb-Noun (`Remove-RegKey`).

### Windows Installer (the MSI)

- **Restart Manager's log lines don't say it closed anything.** "Successfully shut down all
  applications that held files in use" and "Previously shut down applications have been restarted"
  appear when it found no application at all. An upgrade with PulseMap open read as close, replace,
  restart, and so went into D163(5); a test of the process IDs showed the open copy untouched. The
  old exe had been moved into `C:\Config.Msi` ("Info 1903 … Must reboot", a `.rbf`). Check the
  processes, not the log. Also: `/l*v` buffers its log, so a check right after msiexec returns can
  read it short; use `/l*v!`. And `ARPPRODUCTICON` is published as the product's `ProductIcon`
  (`Installer.ProductInfo`), not as the Uninstall key's `DisplayIcon`.
- **A ProgID in an extension's `OpenWithProgids` takes its double-click from the existing
  handler.** With no user choice, Windows resolves the HKCR default only while it is the one
  handler it knows for the extension: it records the first default it resolves (HKCU
  `FileExts\<ext>\OpenWithProgids`), and a second handler arriving later, in `OpenWithProgids` or as
  a changed default, leaves the extension undecided (`AssocQueryString` says "Unknown"; the owner's
  shell opened PulseMap over Wireshark). Last-write times don't matter. `Capabilities` plus
  `RegisteredApplications` alone list an app among Open with's recommended ones, without that
  (#52, spike `spikes/assoc`). test-msi checked keys and passed; test what Windows resolves
  (`scripts/assoc-query.ps1`).
- **An uninstall may either move an open exe aside or leave it for the restart.** In every dry
  run Windows Installer moved the in-use `pulsemap.exe` to `C:\Config.Msi` ("Deleting file
  C:\Config.Msi\<n>.rbf") and exited 0; in the v1.0.0 run, twice on arm64, it left it in place
  ("Deleting file C:\Program Files\PulseMap\pulsemap.exe. Must reboot") and exited 3010 (D261). Same
  runner image, and `MsiSystemRebootPending = 1` at the uninstall in both, so a pending restart
  isn't the cause, nor is the version: a dry run with MSIs versioned 1.0.0/1.0.1 like the tag
  (50491839528) moved it aside and exited 0. Not reproduced; expect either outcome.

### Across tracks
- **An added field can break another track's tests.** Track B compared whole
  `ConversationActivity` structs, so new `FromA`/`FromB` fields failed its test though no call
  changed. Run the whole gate (all packages) before pushing an engine type change, and compare
  the fields a test means in tests.
- **A text check must say which pane the text is in.** D240's test called the selected endpoint
  labelled when its address was among the texts drawn. Once track C's 4f80f2e logged the
  Findings row's subject, "10.0.0.11" was always there, so the test passed while the Graph had
  no label (the RC visual pass caught it). It went red only because another assertion expected
  no label. Match `shownText.pane` to the pane (`paneAt`), or check the pane's own state. A test
  should also find its cases rather than assume a layout: every endpoint selected in turn,
  counting the ones with no room and the ones labelled across edges. bb6d8bc first blamed track
  C's bar change; that was wrong.
- **A percentage allowance hides a changed label.** 0.5 % of a 1000×640 picture is 3,200 pixels;
  a moved label is a few hundred. Three changes (a bar's status, labels moved off rings, D240's
  plate) passed the render checks without a redraw, and every graph_* reference drifted by 950–
  2,108 px until it looked like GPU noise. It wasn't: four renderers agreed within 3 px. Set the
  allowance from measured noise (D241: 100 px), log the count, and redraw references in the
  commit that moves them.

### Measuring
- **A capture you just generated is in the OS file cache.** Spike S4's 0.38 s for 1.33 GB
  (3.3 GB/s) was CPU-bound, not disk-bound. Measure cold-cache reads separately (M0 box).
- **Time frames with the performance counter, not `time.Now`, on Windows.** In a spike here,
  `time.Since` read 0 for most 1 ms frames and about 10 ms for one in a hundred, wherever in the
  frame the timer sat: #22's "worst frame 19.6 ms" was two such jumps, and the frames really took
  at most 5.4 ms. Call `QueryPerformanceCounter` (`spikes/fold/zz_qpc_test.go.txt`) for anything
  under a few tens of milliseconds, and print both clocks once to see which one you have.
- **Gio blends in linear light, so a light tint over a dark background reads stronger than its
  alpha.** The Timeline's #ffb547 at 0x22 over (11, 18, 32) gives (103, 73, 40), about three
  times what sRGB arithmetic predicts; it is one draw, not three. Pick tints by eye in both themes.
- **An image with partial alpha is blended however the backend chooses; shapes are not.** Lanes'
  bars, an RGBA image at alpha 220, drew #86acda when their reference was made (2026-12-16) and
  #7b9fc8 on the same commit two days later: the linear blend shapes get, then an sRGB one. Draw
  such images opaque, the colour already blended over what lies under it (`linearOver`) (#50).
- **Log the GPU adapter and power state with every frame time.** Gio makes its D3D11 device with
  no adapter, so it renders on DXGI's adapter 0, the one driving the display: on this laptop the
  Intel UHD, not the RTX 5070, for headless tests and the real window alike. The same Graph frame
  was 8.3 ms on 2026-12-11 and 26 ms on 2026-12-17, and nothing recorded which GPU either ran on.
  `spikes/gpu` logs the adapter (`IDXGIDevice.GetAdapter`), every adapter and the power state.
  The coarse clock is the test process's: in the app, with its window open, `time.Now` and Gio's
  frame time step by about 0.5 ms (test-results, 2026-12-17).
- **To time on a given GPU, build against a patched Gio, not an overlay.** Adapter 0 changes
  with the display (the RTX 5070 on 2026-12-18), and `go test -overlay` refuses files in the
  module cache. What works: copy gioui.org into the spike, make `d3d11.CreateDevice` take
  `EnumAdapters(n)` (driver type UNKNOWN once an adapter is given), and run with a copy of go.mod
  that adds `replace gioui.org => <copy>`, passed as `-modfile` (`spikes/s13b/uhd`, the patched file kept in `_patch` so `go vet ./...` skips it). No Windows
  setting changes. The weaker GPU tells a different story: the Intel UHD is GPU-bound where the
  RTX is CPU-bound (test-results, 2026-12-18).

### This machine
- **Use `python3`, not `python`, from Git Bash here.** A stray `python -` waited forever on stdin (the
  Windows Store alias) and blocked a command for 5 minutes. There is no Python in this project.
- **Python's `open()` reads and writes cp1252 here unless told `encoding='utf-8'`.** A script that
  added a row with an en dash wrote byte 0x96 into `docs/test-results.md`, invalid UTF-8, and a
  later script then failed to read `SPEC.md` at all. Pass `encoding='utf-8'` every time.
- **Text passed to a script as a shell argument loses non-ASCII here**, and a failed step doesn't stop
  the next. Ticking #45's boxes by passing its body to Python as an argument turned "–" into "�";
  the next try failed to print, wrote an empty file, and `gh issue edit --body-file` then emptied the
  issue (restored from its edit history, `userContentEdits` in the GraphQL API). Move text through
  files read and written as UTF-8, and chain an edit with `&&` after a check that the file holds
  what it should.
- **Python's text mode writes CRLF on Windows**, and gofmt then fails every line of a Go file.
  When a script edits files, open them with `newline=''`.
- **The shell is not elevated**, and Npcap on this machine lets ordinary users capture (spike S1):
  a capture that works here may still fail for a user whose Npcap is admin-only.

### Milestones
- **Tick an acceptance box on what the app does, not on a package's tests.** M1's cache box was
  ticked on `TestCache*` while the app never called `OpenCache`; the Advisor caught it after M1 was
  closed. For each box, find the call path from `cmd/pulsemap`, or a hand check that exercises it.

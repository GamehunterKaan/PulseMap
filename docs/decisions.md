# Decision log

Why PulseMap is built the way it is. SPEC.md says *what*; this file says *why*, so nobody
re-argues a settled choice without knowing its reason.

- Read the relevant entries before proposing to change a decision.
- Decisions are made with the product owner in numbered question rounds. Append the outcome here
  and update SPEC.md in the same commit.
- To reverse a decision, add an entry naming the one it supersedes; the old one stays.
- Numbers: D1–D27 the start-project interview; D30–D39 M1 track A (engine); D40–D49 M1 track B
  (UI); D50 and up the main session.

**D1. A from-scratch remake in Go; the Python version is tagged and replaced (the product owner, 2026-12-11).**
The repo held a Python version (Flask, SocketIO, scapy, a single 1,870-line D3 page) that listened
on `0.0.0.0` without authentication, read any server-side path a browser sent, loaded its scripts
from CDNs and kept whole captures in memory. *Decision:* (1) Remake it in Go. (2) Nothing of the
old design or UI is a reference: features and look are chosen fresh. (3) Tag the last Python
commit `python-final`, then replace the code in place on master. *The price:* no migration path or
feature parity for users of the Python version; the tag is the only way back to it.

**D2. "Professional" means one self-contained, offline, tested binary with real releases (the product owner, 2026-12-11).**
*Decision:* one Go binary that works offline; clean, tested packages; streaming rather than loading
whole captures; proper releases. No web UI, no plugin system, no config file beyond settings.
*The price:* no extension points; anything new is built into the binary.

**D3. Native UI with Gio (the product owner, 2026-12-11).**
Spikes: Gio builds and runs with `CGO_ENABLED=0` on Windows (9.5 MB binary) and drew 1,000 nodes,
1,500 edges and 1,500 moving dots at 95 fps when batched (S2); Fyne does not build without cgo
and gcc is not installed (S3); Wails draws its UI in HTML inside WebView2, which the product owner
ruled out ("no web UI"). *Decision:* the UI is a native Gio window. *The price:* tables, menus,
dialogs and docking are built from Gio's basic widgets: more UI code than Fyne or Wails; Linux
builds of Gio will need cgo.

**D4. A public open-source tool under MIT (the product owner, 2026-12-11).**
The repo is already public and had no licence. *Decision:* MIT, compatible with gopacket (BSD-3)
and Gio (MIT/Unlicense). README, versioning and releases matter from v1. *The price:* none
material; anyone may fork it closed.

**D5. Windows first: Windows 10 22H2 and 11, x64 and arm64; the engine also on Linux CI (the product owner, 2026-12-11).**
Spikes: no-cgo Windows builds work for gopacket's file readers and Gio; Gio cross-builds to
windows/arm64 (S6); gopacket's live-capture package fails without cgo on Linux and macOS (S1).
*Decision:* (1) Windows 10 22H2 and 11, x64 and arm64, built with the current Go (1.27).
(2) The engine builds and is tested on Linux in CI. (3) No packaged Linux or macOS app until a
later milestone decides it. *The price:* Linux and macOS users have no app in v1.

**D6. For engineers, analysts and learners: overview and navigation, handing off to Wireshark (the product owner, 2026-12-11).**
*Decision:* PulseMap answers "who talks to whom, when, how much, and what stands out" in a
capture. Packet-by-packet dissection is out of scope; a selection is handed to Wireshark.
*The price:* users switch tools for packet detail.

**D7. The central view is a multi-view layout the user arranges freely (the product owner, 2026-12-11).**
Shown three animated options (host graph, time-first swimlanes, multi-view). *Decision:* all panes
are equal and dockable; the user drags, splits, tabs and rearranges them. *The price:* Gio has no
docking widget, so we build and maintain one (M1 track B); the most UI work of the three options.

**D8. v1 reads files only: pcap and pcapng (the product owner, 2026-12-11).**
*Decision:* no live capture in v1; it comes in a later milestone (D22). *The price:* v1 can't
watch a network live.

**D9. No network listener; command-line arguments instead of an API (the product owner, 2026-12-11).**
A local API would let any local process, or a web page via the browser, talk to PulseMap.
*Decision:* (1) No listener. (2) Never self-elevate. (3) v1: `--at` and `--filter` arguments.
(4) Later: `stats --json` and a pcap stream on stdin. *The price:* no remote control of a running
window; automation is limited to launching it and to headless subcommands.

**D10. Distribution through GitHub Releases, MSI and winget; code signing later (the product owner, 2026-12-11).**
*Decision:* a zipped exe on GitHub Releases built by Actions on a version tag, plus an MSI, a
winget package and `go install`. Code signing is open (SPEC Q-3): SignPath Foundation's free OSS
signing is the candidate. *The price:* until signed, Windows SmartScreen warns on first run.

**D11. The glossary in SPEC §1 is the project's vocabulary (the product owner, 2026-12-11).**
*Decision:* capture, packet, endpoint, conversation, flow, pulse, timeline, playhead, window,
pane, layout, selection, filter (and index) are used with those meanings everywhere.
*The price:* none.

**D12. An endpoint is an IP address; non-IP frames are counted, not drawn (the product owner, 2026-12-11).**
*Decision:* IPv4 and IPv6 addresses are endpoints. ARP, LLDP and other non-IP frames appear in
statistics only in v1. *The price:* layer-2-only activity is invisible in the graph.

**D13. Filters are our own BPF-style language in Go; no runtime requirement is ever added (the product owner, 2026-12-11).**
Real BPF would need Npcap's `wpcap.dll` to compile filters. *Decision:* (1) Our own language:
host, net, port, tcp/udp/icmp, and/or/not, parentheses; errors point at the bad token.
(2) It is used for live capture too. (3) The product owner's rule: PulseMap never reintroduces a
required install at any stage. *The price:* no kernel-side filtering; users of tcpdump syntax
meet a subset, not the full BPF language.

**D14. v1 has six panes plus export and Wireshark hand-off (the product owner, 2026-12-11).**
*Decision:* Graph, Matrix, Lanes, Timeline, Flows, Details; export selection as pcap; open the
selection in Wireshark when it is installed. Later: live capture, protocol breakdown, DNS/GeoIP
names (opt-in), anomaly alerts, `stats --json`, stdin input. *The price:* names, protocols and
alerts wait for later milestones.

**D15. Unlimited capture size, using an on-disk index from v1 (the product owner, 2026-12-11).**
Spike S4: a warm-cache decode pass over a 1.33 GB, 2M-packet pcap took 0.38 s with 24 bytes per
packet in memory. Recommended was an in-memory index up to about 4 GB. *Decision:* the index is on
disk from v1, so size is unlimited. *The price:* the index format, its cache and its invalidation
are v1 work (M1 track A), and the first open of a capture writes to disk.

**D16. Dark and light themes following Windows; accessible; visual direction chosen from rendered mockups (the product owner, 2026-12-11).**
*Decision:* both themes, a colour-blind-safe palette, full keyboard control. In M0, two or three
directions are rendered in Gio and the product owner picks one. *The price:* two themes to keep
consistent in every pane.

**D17. The layout is auto-saved per user, with a reset command (the product owner, 2026-12-11).**
*Decision:* saved under `%APPDATA%\PulseMap`; "Reset layout" restores the default. Named layouts
are later. *The price:* one layout per user in v1.

**D18. Rotated logs, a crash dialog, no in-place upgrade logic; settings survive uninstall (the product owner, 2026-12-11).**
*Decision:* logs in `%LOCALAPPDATA%\PulseMap\logs`, rotated; a caught crash is logged and shown
with the log path; winget and Releases handle upgrades; the MSI leaves settings behind.
*The price:* uninstall leaves files in the profile.

**D19. An opt-in update check that only notifies (the product owner, 2026-12-11).**
*Decision:* asked once at first launch, off unless the user agrees, changeable in settings; at most
one GitHub Releases check a day; shows a notice with a link and never downloads. It is the only
network call in v1. *The price:* users who decline must find updates themselves.

**D20. Verification: race-checked tests, generated captures, headless render checks, CI, a manual pass per release (the product owner, 2026-12-11).**
Spike S7: Gio's headless renderer produced exact pixels on this machine. *Decision:* `go test
-race` on engine, filter and layout logic; captures generated by our own tool; a headless render
check per pane; GitHub Actions on every push (Windows full, Linux engine-only); a manual visual
pass before each release. *The price:* whether Actions' Windows runners can render without a GPU
is unknown (SPEC Q-2); if not, the render check is local only.

**D21. Working method: two tracks from M1, an advisor session, issues and frequent pushes (the product owner, 2026-12-11).**
*Decision:* (1) The user is the product owner. (2) M0 is built by the main session alone.
(3) From M1, two parallel tracks cut by directory: A engine, B UI. (4) An advisor session
recommends answers to each milestone's decisions before they reach the product owner. (5) GitHub
issues per milestone and track. (6) Shared notes in `D:\Projects\PulseMap-notes\`. (7) Sessions
commit and push to master often once the gate passes, may open, tick and close issues, and run
spikes in `spikes/`; they ask before releases, tags and anything outside the repo; nobody touches
the `python-final` tag. *The price:* two tracks meet at the engine–UI contract, so a contract
change costs both.

**D22. Live capture (later) uses Npcap only, and only if installed (the product owner, 2026-12-11).**
Offered: Windows' built-in ETW provider `Microsoft-Windows-NDIS-PacketCapture` (present on this
machine) captures whole frames with nothing installed but needs Administrator, sees nothing on
layer-3 tunnel adapters in another project's experience, and has no kernel-side filter.
*Decision:* (1) Live capture uses Npcap. (2) Npcap is never needed to install, start, open files,
filter or use any pane; without it the live-capture action explains why and links to npcap.com.
(3) v1 does not import `gopacket/pcap` at all. *The price:* live capture works only where the user
has installed Npcap themselves; ETW, which needs no install, was declined and is noted in SPEC Q-5.

**D23. The index lives in a capped per-user cache (the product owner, 2026-12-11).**
*Decision:* `%LOCALAPPDATA%\PulseMap\index`, keyed by path, size, modification time and a header
hash; 10 GB cap, oldest evicted first; a "Clear index cache" command. It never leaves the user's
profile. *The price:* indexes don't travel with the capture; a capture opened on another machine
is indexed again.

**D24. Captures open progressively (the product owner, 2026-12-11).**
*Decision:* panes fill in while indexing runs, with progress and cancel; a cached index opens at
once. *The price:* every pane must handle partial data.

**D25. Every capture is untrusted: fuzzing and skip-and-count (the product owner, 2026-12-11).**
*Decision:* Go fuzz tests on the pcap and pcapng readers, the decoders and the filter parser,
briefly in CI on every push and longer before each release; malformed packets are counted and
skipped, never fatal. *The price:* fuzz time in every CI run.

**D26. The roadmap: M0 walking skeleton here, M1 two tracks, M2 the v1 panes, M3 the v1.0 release (the product owner, 2026-12-11).**
*Decision:* (1) M0, built by the main session: generator, engine reading and decoding, the
engine–UI contract, Graph and Timeline panes with a splitter, the visual direction, the gate and
CI, index timing. (2) M1: track A engine (index, cache, progressive indexing, aggregates, filter,
queries) and track B UI (docking, layout saving, themes, keyboard, Graph pane) in parallel;
track A's query API lands before track B wires panes to it. (3) M2: Matrix, Lanes, Flows, Details,
shared selection, filter bar, export, Wireshark hand-off, `--at` and `--filter`. (4) M3: the v1.0
release work. (5) Everything else is later (SPEC §14). (6) The gate is `scripts/gate.ps1`, run
with PowerShell 7 locally and in CI (main session's choice; its contents stay SPEC Q-4).
*The price:* nothing usable for daily work until M2; the engine–UI contract written in M0 binds
both M1 tracks.

**D27. Milestones are GitHub milestones, not labels (the product owner, 2026-12-11).**
*Decision:* each roadmap milestone (M0–M3, more as planned) is a GitHub milestone, and every
issue is assigned to one; there are no `milestone:` labels. *The price:* none material.

**D50. The Python v1.0.0 release is deleted; the Go remake starts at v1.0.0 with the plain module path (the product owner, 2026-12-11).**
M0 found a v1.0.0 tag and GitHub release (no assets, notes "Initial Release") on the last Python
commit. Go would need a `/v2` module path for a v2 remake. *Decision:* (1) Delete the v1.0.0
release and tag. (2) Tag that commit `python-final` (D1). (3) The Go module is
`github.com/GamehunterKaan/PulseMap`; its first release is v1.0.0 (M3). *The price:* the published
v1.0.0 is gone; anyone holding a link to it gets a 404, and the Python code is reachable only
through `python-final` (whose tag message calls this decision D28, its number before the main-session block was applied).

**D51. The engine–UI contract is the exported API of `internal/engine`'s `Capture` (main session, 2026-12-11).**
SPEC Q-1 asked M0 to define it. *Decision:* the UI reads only `Open`, `Close`, `Wait`,
`Progress`, `Stats`, `Start`, `Span`, `Endpoints`, `Conversations`, `Packets`, `Activity` and
`ConversationActivity`, with the meanings and rules in SPEC §2.1. Times are offsets from the
first packet; IDs are dense and append-only; every call is safe during indexing. Flows, filters,
selection and export are added later as additions. *The price:* `Packets` takes a callback under
the read lock, so a slow or re-entrant UI callback would stall indexing; M0's in-memory index
answers window queries in time proportional to the window, which track A must remove for
unlimited sizes (D15).

**D52. Visual direction: Observatory, refined variant (the product owner, 2026-12-11).**
*Decision:* of three directions rendered in Gio (A Observatory, B Ink, C Signal;
`docs/design/m0-directions.png`), the product owner chose A and rejected B and C outright. Of three
ways of drawing A (`docs/design/m0-looks-a.png`), they chose A1: blue-black (dark) or pale
blue-grey (light) with cool blue structure and a warm playhead; straight edges whose brightness
and width grow with the conversation's traffic; ring nodes sized by traffic; pulses with a soft
halo; labels beside the 20 busiest endpoints; the played part of the timeline brighter. Protocol
colours are Okabe–Ito (TCP sky or blue, UDP orange or vermillion, ICMP reddish purple). *The
price:* edges and nodes share one hue, so protocol is told only by pulse colour; a legend or a
second cue is needed before D16's "colour never carries meaning alone" holds.

**D53. M1's scope is SPEC §14 as written, plus two Graph pane fixes for track B (the product owner, 2026-12-11).**
*Decision:* track A builds the on-disk index and cache, progressive indexing with cancel,
time-bucket aggregates, the filter language and flow and conversation queries; track B builds
docking, layout saving and reset, themes following Windows, the keyboard and the full Graph pane.
Track B also (1) adds a protocol legend and a second cue besides colour, such as pulse shape, so
D16's "colour never carries meaning alone" holds under D52; and (2) packs groups of endpoints that
never talk to each other side by side, instead of letting them drift apart. *The price:* more work
on track B, whose Graph pane was already the larger half.

**D54. The Advisor session starts at M1 planning (the product owner, 2026-12-11).**
*Decision:* a read-only session on the strongest model, named "Advisor" (D21). Its first job is
the decisions-ahead list for both M1 tracks, which comes to the product owner as rounds.
*The price:* one more session's usage, on the costliest model.

**D55. PulseMap may offer an explicit "Run as administrator" for live capture; it never elevates by itself (the product owner, 2026-12-11).**
Supersedes D9's point (2), "never self-elevate".
*Decision:* PulseMap never elevates at start or behind the user's back. When live capture comes
(D22) and needs it, PulseMap may offer a command that relaunches it elevated, through the
Windows consent prompt, only when the user chooses it. Everything else runs unelevated.
*The price:* an elevated process decodes hostile packets with administrator rights, so a decoder
bug costs more (D25's fuzzing matters more); an elevated window can't receive drag and drop from
an unelevated Explorer. The details are SPEC Q-5.

**D56. The gate's contents (the product owner, 2026-12-11).**
Answers SPEC Q-4.
*Decision:* `scripts/gate.ps1` runs, in order: gofmt; `go vet`; `go test` (with `-race` where a C
compiler exists); a 5-second fuzz smoke per fuzz target; the check that `cmd/pulsemap` doesn't
depend on `gopacket/pcap` (D22); `CGO_ENABLED=0` builds for windows/amd64 and windows/arm64 and a
linux/amd64 build of the engine. `-Scope engine` runs the engine's subset. Later milestones add
their own steps in the commit that needs them. *The price:* about 1.5 minutes before every push
on this machine.

**D57. M0 is done (2026-12-11).** Every acceptance box in #1 holds.
*What M0 covered:* the Python version tagged `python-final` and replaced (D50); `cmd/pmgen` and
three committed test captures; the engine reading pcap and pcapng with a zero-allocation decoder
and skip-and-count (D25); the engine–UI contract (D51); `pulsemap file.pcapng` opening a Gio
window with the Graph pane above the Timeline pane, a splitter, play, pause, speed and seek; the
Observatory look in dark and light (D52); the gate (D56) and GitHub Actions.
*Where it was checked:* LOCAL: the gate on every push, fuzzing (FuzzDecode 60 s, FuzzOpen 60 s
after the review fixes), the 2M-packet index timing (0.69–0.77 s, counts matching). CI: Windows
full gate with `-race` and the headless render check, Linux engine gate (SPEC Q-2 answered). HW:
the product owner chose the look in two rounds and checked the window by hand.
*Reviews:* untrusted-input handling, by a separate reviewer: four bugs fixed with regression tests
in 254c91e (timeline overflow panic, out-of-range timestamps, silently dropped mixed-link-type
packets, indexing stopping at one damaged pcapng block); six deferred to M1 track A in #2. The
test-plan audit fixed three rows that promised more than ran (f9ae78b).
*Left out, with where it went:* the six review findings → #2 (M1); themes following Windows,
keyboard beyond playback, the protocol legend and packing of unconnected groups → M1 track B
(D53); the on-disk index → M1 track A (D15).

**D58. M1's tracks, file ownership and landing (the product owner, 2026-12-11).**
*Decision:* (1) Two tracks split by directory: A owns `internal/engine/...`, `cmd/pmgen` and
`testdata/`; B owns `internal/ui/...` and `cmd/pulsemap`. (2) The main session owns `go.mod`,
`go.sum`, `.github/`, `scripts/`, `docs/decisions.md` and the status paragraph; SPEC §3–5 belong to
track A and §6–7 to track B; a change to the engine–UI contract (SPEC §2.1) is proposed by track A
and agreed with track B through the main session. (3) The critical path is track A's query API
(aggregates, flows, filter application); track B wires panes to it once it lands and until then
builds docking, themes, the keyboard and the Graph pane on the M0 contract. (4) Each track works
in its own worktree, rebases onto master and pushes straight to master after the gate passes, in
small commits; no pull requests. (5) The tracks start once the product owner has answered the
Advisor's blocking questions; the rest are asked while they run. *The price:* direct pushes from
two sessions mean a broken master is possible between a push and CI; the gate before every push
is the guard. A dependency either track needs goes through the main session.


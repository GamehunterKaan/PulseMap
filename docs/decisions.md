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

Round M1-1: the decisions that block M1's tracks, from the Advisor's list
(`PulseMap-notes/M1-decisions-ahead.md`). Track A's are D30–D34, track B's D40–D43; cross-track
items take main-session numbers.

**D30. The engine reads pcap and pcapng with its own readers (the product owner, 2026-12-11).**
*Decision:* the engine gets its own readers for both formats that read only each frame's headers;
`gopacket/pcapgo` stays in `cmd/pmgen` and the tests as an independent writer, so the shipped app
contains no gopacket at all (D22 then holds by construction). Timestamps are computed in 64 bits;
a classic pcap's link type is its lower 16 bits, the upper bits are ignored, not refused (D25).
*The price:* about 400–600 lines and two more fuzz targets; pcapng details (byte order per
section, `if_tsresol`, several sections) are ours to get right. Amends SPEC §3.

**D31. What a flow is (the product owner, 2026-12-11).**
*Decision:* a flow is keyed by IP protocol number and two endpoint:port pairs (ports 0 where the
protocol has none; ICMP is one flow per endpoint pair and protocol). Side A is the sender of the
first packet seen. One flow per 5-tuple for the whole capture. Later IP fragments, which carry no
ports, go to a port-less flow of the same protocol and pair. *The price:* a capture starting
mid-flow may show the server as initiator; a reused port merges two sessions; a fragmented
datagram's bytes are split over two flows. Splitting on idle time or FIN/RST can come later.

**D32. The index keeps 24 bytes per packet (the product owner, 2026-12-11).**
*Decision:* time offset (int64 ns), frame number (uint64: the 1-based count of packet records
read, non-IP and malformed included, skipped blocks not, meant to match Wireshark's), wire size
(uint32) and flow ID with the direction in its top bit (uint32, so 2³¹ flows). Conversation and
protocol come from the flow table. *The price:* 24 B × packets: an index can reach about a third
of a capture of small frames, and 10 GB at about 417M packets, beyond the cache cap (D23).

**D33. The index is our own chunked files, read with `ReadAt`; chunks are sorted on their own (the product owner, 2026-12-11).**
*Decision:* versioned files of fixed records in chunks, small tables and block summaries, read
with `ReadAt` through a bounded chunk cache; standard library only. Each chunk is sorted by time
on its own; a directory keeps each chunk's time range and queries merge the chunks that overlap a
window. No global sort (removes #2 item 1). *The price:* a heavily shuffled capture has many
overlapping chunks and slower window queries; spike S10 prices it against memory mapping, which
was declined because a failed read of a mapped page is a crash, not an error.

**D34. Distinct endpoints, conversations and flows are capped (the product owner, 2026-12-11).**
*Decision:* each table has a cap, its default sized by measurement (spike S17) to fit a fixed
memory budget; packets beyond it are counted in `Stats` as untracked and not drawn. Tables are
returned as shared read-only views, not copies. Amends D15 (packets and bytes are unlimited,
distinct endpoints and flows are not) and D51 ("copies"). *The price:* a scan capture larger than
the cap loses its tail from every pane, counted as D25 counts malformed packets.

**D40. Docking: a split tree with tab stacks, inside the main window (the product owner, 2026-12-11).**
*Decision:* a tree of splits with a tab stack at each leaf; dragging a tab shows five drop zones
(left, right, top, bottom, centre for a tab) on every stack; splitters between. Inside the main
window only; one pane of each kind; panes can be closed and reopened from the command list; an
empty window shows a hint. Until M2, placeholder panes stand in for Matrix, Lanes, Flows and
Details so docking can be judged by hand. Spike S15 (a tab dragged between stacks in Gio) is
track B's first task; if it fails, this comes back. *The price:* the most code of the in-window
options; no floating windows and no two Graph panes side by side in v1.

**D41. Playback and indexing controls live in a window-wide bar (the product owner, 2026-12-11).**
*Decision:* one fixed bar holds play, speed, the clock, capture status, indexing progress and
cancel (D24); the Timeline pane keeps the histogram and the playhead. *The price:* one strip that
isn't a pane; the reference images change.

**D42. Every action is reached through a command list (the product owner, 2026-12-11).**
*Decision:* a searchable command list (Ctrl+Shift+P) lists every action with its shortcut; a
button opens it for the mouse. A menu bar may be added later over the same command table.
*The price:* less familiar on Windows than a menu bar.

**D43. What "accessible" covers in v1 (the product owner, 2026-12-11).**
Narrows D16's "accessible".
*Decision:* a colour-blind-safe palette, a second cue besides colour, full keyboard control and
readable contrast. Screen readers are not supported in v1 (Gio gives Windows screen readers
nothing; a UI Automation provider would be COM without cgo) and Windows contrast themes are not
followed; the README says so, and M3 looks at contrast themes again. *The price:* blind users
can't use v1.

**D59. "Open capture" comes in M1 (the product owner, 2026-12-11).**
*Decision:* track B adds "Open capture" (Ctrl+O) with the Windows file dialog, called through the
standard library's `syscall` (spike S18); no new module. Drag and drop from Explorer is later (Gio
v0.10.3 has no file drop on Windows). *The price:* scope beyond D53.

**D60. Report pcapgo's timestamp overflow upstream (the product owner, 2026-12-11).**
*Decision:* the main session files a short issue on `gopacket/gopacket`: in v1.8.1 `read.go`
multiplies the sub-second field in uint32, so values of 4,294,968 µs or more wrap. In-spec values
are unaffected. PulseMap's own readers (D30) compute in 64 bits regardless.
*Outcome:* filed as gopacket/gopacket#187. Its claim that other readers differ was wrong:
tshark 4.6.10 wraps identically, so a comment corrected it and offered the fix; no PR is open.

**D61. The contract's M1 additions (main session, 2026-12-11).**
*Decision:* (1) tables as read-only views (D34); `Flow` and `Flows()`; `Packet` gains its flow.
(2) Whole-capture totals precomputed, so whole-capture queries are cheap. (3) `Pulses(w, slices)`:
packets per conversation, direction, protocol and time slice, bounded by conversations × slices,
replacing the UI's per-frame walk of `Packets`. (4) `ParseFilter(expr)` returning the error's
position; `(*Capture).Filter(f)` returning a view with the same queries and its own progress.
(5) A change counter, so panes ask again only when the index grew. (6) `Packets` stays for M2;
no pane calls it per frame. Exact signatures are track A's, agreed with track B through the main
session and recorded in SPEC §2.1. *The price:* pulses drawn at high rates show aggregated
packets, where M0 already sampled.

**D62. Opening doesn't block, and the cache is the caller's (main session, 2026-12-11).**
*Decision:* the engine takes its cache from the caller (`OpenCache(dir, cap)`, then
`cache.Open(path)`); plain `engine.Open(path)` stays uncached, so no test or Linux CI run writes
to a user profile. `Open` reads only the magic and fixed header before returning; pcapng
interface blocks are read by the indexing goroutine, and a pcapng with no interface block ends as
damaged, not a hang (#2 item 4). The UI calls `Open` off its frame.

**D63. M1 landing order (main session, 2026-12-11).**
*Decision:* track A first lands D61's and D62's signatures on the M0 in-memory index; track B
wires to them; the on-disk index lands behind unchanged signatures. Track A's order: readers,
flows and record, storage, cache, aggregates, filter. Track B's: docking, transport bar and
command list, files, keyboard, themes, Graph (which needs D61's totals and pulses).

**D64. Shared files in M1 (main session, 2026-12-11).**
*Decision:* no new module is expected (D30, D59 and themes use the standard library); a track
that needs one asks the main session. The three committed captures in `testdata/` are never
regenerated: new `pmgen` behaviour (such as flow-shaped traffic) goes behind new flags into new
files. Tracks send decision-log entries to the main session, which appends them; `docs/test-plan.md`
gets one "M1 track A" and one "M1 track B" table. Track A edits SPEC §3–§5, track B §6–§7 and §9;
§2.1 goes through the main session. Each new fuzz target adds 5 s to the gate.

Round M1-2: the decisions the tracks reach later, from the Advisor's list. Numbered from the main
session's block so the tracks keep theirs (D35–D39, D44–D49) for what they find.

**D65. Window queries are exact at any size (the product owner, 2026-12-11).**
*Decision:* the index keeps a summary per block of packets; a query adds the summaries inside the
window and scans the partial blocks at its two edges. Spike S10 sets the cost target (candidate:
no per-frame query over one frame, 16 ms, at 2M and 100M packets). *The price:* a few percent more
index. Rounding to bucket edges was declined: counts would differ from Wireshark's.

**D66. The index cache's lifecycle (the product owner, 2026-12-11).**
Clarifies D23.
*Decision:* (1) the least recently opened entry is evicted first, from a time kept in the entry;
(2) an index larger than the whole cap is kept for the session, deleted at close, with a visible
note; (3) a cancelled or closed index is discarded; (4) a full disk stops indexing, what is
indexed stays queryable and `Progress().Err` reports it; (5) a corrupt or truncated entry is
deleted and the capture indexed again, and the index reader has its own fuzz target; (6) two
windows may index at once, each into a temporary folder renamed when done, and eviction skips an
entry in use. The key is D23's, its header hash SHA-256 of the first 64 KiB, the folder named by a
hash of the key, so no capture path shows. *The price:* reopening a capture larger than the cap,
or one cancelled at 90 %, indexes it again.

**D67. The filter language's v1 grammar and how a filter is applied (the product owner, 2026-12-11).**
*Decision:* D13's primitives plus `src`/`dst` qualifiers, `ip`, `ip6`, `portrange a-b`, the
`tcp port N` form and `&&`, `||`, `!` as aliases. Addresses are literals and CIDR only, ports
numbers only; no service names, no host names (D19), no byte offsets, no `len`, no inherited
qualifiers (`port 80 or 443` is an error pointing at `443`). The parser bounds length and nesting
and is fuzzed. One evaluator over a packet's addresses, ports and protocol, so it serves live
capture later (D13); against the index it runs once per flow and direction, giving a flow set, and
one background pass builds the filtered summaries, progressive and cancellable. Filters see
indexed IP packets only; `Stats` is never filtered. *The price:* applying a filter to a huge
capture takes time proportional to its index (spike S12).

**D68. Layout and settings are two versioned JSON files (the product owner, 2026-12-11).**
*Decision:* `layout.json` and `settings.json` in `%APPDATA%\PulseMap`, written to a temporary file
and renamed, shortly after a change and at exit. The layout holds the tree, split fractions, tab
order, closed panes, window size and maximised state (not position). An unreadable file or
unknown version gives the default, keeps the bad file beside it and logs one line; a pane kind the
file doesn't know opens at its default place; "Reset layout" leaves settings alone. *The price:*
two files to version.

**D69. Keyboard focus and keys (the product owner, 2026-12-11).**
*Decision:* one pane has focus, shown by a ring; F6 and Shift+F6 move between panes, Ctrl+Tab
between tabs of a stack. Space, +, −, Home and End work everywhere; the arrows go to the focused
pane (in Timeline they seek). Docking moves are commands in the command list (D42). Shortcuts are
not configurable in v1. *The price:* seeking with the arrows needs Timeline focused.

**D70. "The full Graph pane" in M1 (the product owner, 2026-12-11).**
*Decision:* pan, zoom and fit to view by mouse and keyboard; hovering shows an endpoint's or
conversation's address and totals; more labels as zoom allows; the protocol legend. Selecting,
pinning and actions on a node come in M2 with the shared selection. *The price:* no selection
until M2.

**D71. The Graph pane at scale (the product owner, 2026-12-11).**
*Decision:* a Barnes–Hut layout on its own goroutine, publishing positions per step; the busiest
N endpoints are drawn and the rest counted in a "+k more" note (N set by spike S13); groups that
never talk to each other are laid out alone and packed largest first into rows shaped to the pane,
single endpoints and pairs in a strip, and groups that merge during indexing move, animated.
*The price:* a layout goroutine to keep race-free; hidden endpoints until zoom or filters show them.

**D72. The second cue is pulse shape (the product owner, 2026-12-11).**
*Decision:* each protocol gets its own pulse shape, one batched path per protocol; the product
owner picks the shapes from rendered variants (spike S14), as for D52. The legend sits in a corner
of the Graph pane: shape, colour, name and packets in the current window; not clickable in M1.
*The price:* shapes at 3.5 dp may be hard to tell apart; the variants show it.

**D73. Themes follow Windows live (the product owner, 2026-12-11).**
*Decision:* read `AppsUseLightTheme` from the registry through the standard library's `syscall`,
follow changes through a registry change notification on a goroutine, and offer a setting
"Theme: Follow Windows / Dark / Light"; the title bar is set dark through the window handle in
dark mode (spike S16). *The price:* Windows-only code in the UI, behind a build tag.

**D74. Pulse shapes: circle, square, diamond, triangle at 3.5 dp with halo (the product owner, 2026-12-11).**
Settles D72's pick from spike S14 (`PulseMap-notes/s14-pulse-shapes.png`).
*Decision:* TCP a circle, UDP a square, ICMP a diamond, other a triangle, at today's 3.5 dp with
D52's halo (variant A). Variant B (4.5 dp, recommended by track B and the main session) and C
(4 dp, rimmed, no halo) were declined. *The price:* at 100 % scale the square and the diamond are
hard to tell apart; the legend and colour carry them there.

**D75. Default table caps: about 0.9 GiB at most (the product owner, 2026-12-11).**
Sets D34's memory budget from spike S17 (about 138 B per endpoint, 87 B per conversation, 213 B
per flow at peak while indexing).
*Decision:* the defaults are 1M endpoints, 1.5M conversations and 3M flows. A lower budget (about
256 MiB) was declined. *The price:* a crafted or scan-heavy capture can make PulseMap use about
0.9 GiB before its tail is counted as untracked.

**D35. Blocks keep totals only; keyed window queries scan the window (track A, 2026-12-11; confirmed in D85).**
Amends D65's "a summary per block" and its price. Measured: a summary keyed by flow or by
conversation, direction and protocol holds 0.91–1.0 entries per packet in 1024-record blocks and
0.32–0.99 in 64K-record chunks (two generated 2M-packet captures), so keyed summaries would grow
the index by 60–130% (20–65% at chunk level) and make no window query much cheaper. S10 at 100M
records: scans run at about 9M records/s; `Activity(span, 400)` takes 8 ms cold. *Decision:*
(1) each 1024-record block keeps its first time offset and packet and byte totals per protocol
(about 0.3% of the index); `Activity` and per-protocol window counts (⊕ a new
`ProtocolActivity(w)` for D72's legend) add the totals inside the window and scan the edge
blocks, exact. (2) Whole-capture `ConversationActivity` and `FlowActivity` come from per-flow,
per-direction totals (D61.2). (3) Windowed `ConversationActivity` and `FlowActivity` scan the
records in the window, exact; no pane calls them per frame. (4) `Pulses(width, first, n)` returns
slices on a fixed grid from `Start`, slice k holding offsets o with floor(o / width) = k (negative
before `Start` in an out-of-order capture); the engine caches nothing and the Graph pane keeps the slices
it has, asking only for new ones. (5) When the requested slices hold more than a record ceiling
(65,536 records, about 7 ms at S10's 9M records/s; known from block totals before scanning), `Pulses` scans one block in k, scales the
counts and returns k in its result. (6) A filter's pass (D67) builds filtered block totals and
per-flow totals; windowed keyed queries scan and mask. (7) No keyed summaries in M1. *The price:*
pulses are sampled, and flagged, after a seek or speed change into dense traffic and continuously
at high speed and rate (at 128×, from roughly 30K packets/s); ⊕ a filtered view's ceiling counts
the unfiltered records it must read, so a narrow filter over dense traffic is sampled as often as
no filter; a keyed query over a very large window (11 s per 100M records) needs a pass off the
frame, which M2 designs with Lanes and Matrix; `Pulses`' signature changes for track B. The
key-repeat measurements are of generated captures only.

Round M1-3: the Graph pane's look, after the product owner's hand check of a large capture
failed on looks (results log, 389d0b1).

**D76. The Graph is judged on network-shaped test traffic (the product owner, 2026-12-11).**
*Decision:* `pmgen` gets a network-shaped mode behind a new flag (D64): clients grouped in
subnets talk mostly to a few servers, with some host-to-host traffic, scans and noise. Small,
medium and large captures from it are what the Graph's look is judged on; random traffic, where
almost every host talks to every other, stays for engine tests. *The price:* a second generator
mode to keep; it is still generated traffic, not a real capture.

**D77. Drawn endpoints are limited by readability as well as speed (the product owner, 2026-12-11).**
Amends D71's "busiest N" (N was set by GPU cost alone in S13).
*Decision:* each drawn endpoint gets room in proportion to the pane, so the busiest
roughly 150–300 are drawn at the default size; the rest are counted in "+k more" and zooming in
draws more. Folding endpoints into subnet nodes that expand on zoom is M2 work (issue). *The
price:* most endpoints of a large capture are hidden until zoom, filters (D67) or M2's folding.

**D78. Nodes never overlap, and labels never collide (the product owner, 2026-12-11).**
*Decision:* the layout keeps nodes apart and their size shrinks with crowding; a label is drawn
only where it collides with nothing else drawn, busiest endpoints first; hover always shows the
address. *The price:* many endpoints show no label until zoom or hover.

**D79. Inactive edges fade with density (the product owner, 2026-12-11).**
*Decision:* edges not active at the playhead get fainter as the drawn graph gets denser; edges
active at the playhead stay bright. Edge bundling was declined as too much work for M1.
*The price:* in a dense graph the quiet structure is hard to see until the playhead reaches it.

**D80. The product owner picks the Graph's look from rendered variants before it is built (the product owner, 2026-12-11).**
*Decision:* track B renders variants of D77–D79 on D76's small, medium and large captures, dark
and light, zoomed out and in; the product owner picks, as for D52 and D74, and track B builds the
pick. *The price:* one round trip before the Graph work resumes.

**D44. The Graph pane draws at most 500 endpoints and 2,000 pulses (track B, 2026-12-11; confirmed in D85).**
Sets D71's N from spike S13 (results log, c94d28a). D77's readability limit (about 150–300 at the
default size) sits below it, so this is the GPU ceiling. The layout itself copes with 20k
endpoints (a step takes 20 ms); the GPU frame is the limit, and pulses cost as much as nodes.
Dense capture (2,638 endpoints, 21k conversations, D74 halos), CPU + GPU per frame at
1280×800 px (1 px/dp) / 1920×1200 px (1.5 px/dp): N = 1,000 with 2,000 pulses 20.0 / 23.4 ms;
N = 1,000 with 1,000 pulses 18.8 / 17.1 ms; N = 500 with 2,000 pulses 10.3 / 12.3 ms.
*Decision:* (1) the frame bar is CPU + GPU ≤ 16.7 ms, restated after measuring from the spike's
8 ms + 8 ms, since Gio builds and renders a frame on one goroutine. (2) Fallback order: the pulse
cap first, then N, never the halo; so N = 500 and a pulse cap of 2,000, with D74's halo kept.
*The price:* at most 500 endpoints and 2,000 pulses are drawn at once, even zoomed in, so D77's
"zooming in draws more" stops at 500 until #6 makes drawing cheaper. The figures are one
machine's GPU, measured headless on a busy machine; a slower GPU drops frames on dense captures.

**D45. Small Graph pane choices (track B, 2026-12-11; amended by D85).**
*Decision:* "busiest" means most bytes over the whole capture; the legend counts packets in the
pulse window, hidden endpoints included (from `ProtocolActivity`); while the Graph is open,
Ctrl+= and Ctrl+− zoom and Ctrl+0 fits to view, and with the Graph focused the arrows pan.
*The price:* none worth a round; recorded so later panes follow the same rules.

**D36. pmgen's network mode gives each host a few fixed partners (track A, 2026-12-11).**
*Decision:* in `pmgen -network` (D76) each host keeps to a few fixed partners: its subnet's DNS
and file server, two web servers, one or two neighbours; outside hosts 1–3 targets. Picking
partners per packet made the small capture nearly all-to-all (645 conversations among 48
endpoints), which is what D76 set out to avoid. *The price:* no host's partners change over a
capture, which real traffic does; the Graph's look is judged on steadier structure than reality.

**D81. The Graph's density is variant B (the product owner, 2026-12-11).**
Settles D80's pick (`PulseMap-notes/d80/`): of three densities, B, the middle one as built in
941fa45, which shows 161 endpoints of the large network-shaped capture zoomed out. A (sparser,
85) and C (denser, 287) were declined. *The price:* the numbers in SPEC §6 stop being
provisional; a large capture still shows a few percent of its endpoints until zoom or #7.

**D82. Edges are dim; pulses carry activity (the product owner, 2026-12-11).**
Amends D79, whose fade on inactive edges barely thinned a capture where nearly every edge is
active.
*Decision:* every edge is drawn dimly, more so as the drawn graph gets denser; only the edges with
the most traffic in the pulse window are drawn bright, and the pulses show the rest of the
activity. Fading active edges by their traffic was declined. *The price:* an edge with little
traffic is seen moving only through its pulses.

**D83. One more round of Graph variants, for structure (the product owner, 2026-12-11).**
*Decision:* track B renders variants in which node size follows traffic again, so servers read as
hubs (with spacing that makes room for larger nodes, keeping D78), and the layout pulls endpoints
of the same subnet together; the product owner picks, as in D80. *The price:* one more round trip
before the Graph pane is done.

**D84. Graph structure: variant 2, shaded subnets, quieter halos, a stable layout (the product owner, 2026-12-11).**
Settles D83's pick (`PulseMap-notes/d83/`) and amends D74.
*Decision:* (1) variant 2: node size by area of bytes with 3× room for hubs, a subnet pull of 1
with a push between subnets, and the pull along a hub's many edges softened (track B's addition:
without it shared servers drag every client to the middle). (2) Each subnet group (/24 for IPv4,
/64 for IPv6) gets a faint shaded area behind it, labelled with its prefix. (3) Pulse halos shrink
and fade as the drawn view gets denser (amends D74's fixed halo). (4) The layout keeps placing
every drawable endpoint (D44), not only those shown, so nodes don't move on zoom.
*The price:* a new visual element (the subnet shading) for the legend and themes to cover; the
pane looks emptier when zoomed out, since shown endpoints sit in groups spaced for 500.

**D85. M1's provisional decisions reviewed; "busiest" is packets in the window (the product owner, 2026-12-16).**
Round M1-4.
*Decision:* (1) D35 is confirmed: blocks keep per-protocol totals, keyed window queries scan the
window, Pulses sample past 65,536 records. (2) D44 is confirmed: at most 500 endpoints laid out
and 2,000 pulses drawn; spike S13 runs again on a quiet machine before either limit rises.
(3) D45 is confirmed except "busiest", which now means the most packets sent and received in the
window (the time range the panes show), not bytes over the whole capture; node size follows the
same measure. The legend and the keys stay as D45 set them.
*The price:* the drawn set and the layout change when the timeline's window changes (zooming or
scrolling the timeline), though not on a Graph zoom (D84) and not while playing; ranking costs a
window scan (D35's speed, about 9M records/s), so it runs off the frame, after the window settles.

**D37. A `net` prefix with host bits set is an error (track A, 2026-12-16; confirmed by the product owner in round M1-5).**
From M1's input review (#9, F2): `net 10.0.0.1/8` was masked silently to 10.0.0.0/8.
*Decision:* a CIDR with host bits set, after `net` or bare after `src`/`dst`, is refused at that
token with "has host bits set: did you mean 10.0.0.0/8?", as tcpdump refuses it. *The price:* a
user who meant the network retypes it; nothing is matched silently other than what was written.

**D38. A filter holds at most 32 terms (track A, 2026-12-16; confirmed by the product owner in round M1-5).**
From M1's input review (#9, F3): a filter is evaluated twice per flow, so its cost grows with
its length times the flows; a 4 KB chain of about 1,000 terms costs 20–28 µs per evaluation.
Measured (spikes/filter-terms): 1 term 5 ns, 2 terms 14 ns, 32 `host` terms 416 ns, 64 terms
0.9 µs per evaluation, so at the 3M-flow cap (D75) 30 ms, 84 ms, 2.5 s and 5.4 s.
*Decision:* at most 32 primitives per expression (on top of 4,096 bytes and nesting 64 deep); the
33rd is refused at its token. *The price:* the cap bounds the cost but doesn't make it cheap: until
#10 moves the evaluation off the caller, the first query on a new filtered view waits for it
(up to about 2.5 s at the flow cap with a 32-term filter, under 0.1 s for typical filters), and
indexing can't publish meanwhile. Longer lists (many hosts) need several filters or M2's
selections.

**D86. M2's scope (the product owner, 2026-12-16).**
Round M2-1.
*Decision:* M2 keeps the roadmap's list: the Matrix, Lanes, Flows and Details panes, a selection
shared by every pane, the filter bar, export of the selection as pcap, open in Wireshark, and
`--at` and `--filter`. It adds Timeline zoom and scroll, so the window (and D85's ranking) can be
narrower than the capture, and subnet folding in the Graph (#7). A filtered view's first query
moves off the caller (#10) before or with the filter bar. Cheaper Graph drawing past 500 endpoints
(#6) waits for M3 or later; live capture stays later (Q-5).
*The price:* M2 is large: five pieces of UI, the selection model across panes, and engine work for
the filter bar and export. Large captures show more than 500 endpoints only through folding.

**D87. M1 is done (2026-12-16).** Every acceptance box in #3 holds.
*What M1 covered:* track A (#4): the engine's own pcap and pcapng readers (D30), flows (D31),
chunked on-disk storage and the per-user index cache (D23, D32, D33, D66), table caps (D34), window
queries, per-protocol totals and Pulses on a fixed grid (D35, D65), the filter language and
filtered views (D67, D37, D38), the engine–UI contract recorded in SPEC §2.1 (D51, D61, D62), and
`pmgen -network` (D76, D36); the M0 review's findings (#2). Track B (#5): docking with five drop
zones (D40), the window-wide bar and Cancel (D41), the command list (D42), keyboard control and
focus (D43, D69), layout and settings files (D17, D68), themes following Windows (D16, D73),
Ctrl+O (D59), and the full Graph pane: pulse shapes and legend (D72, D74), the readable limit, no
overlaps, dim edges, hubs, shaded subnets and window ranking (D44, D45, D77–D85; #8).
*Where it was checked:* LOCAL: the gate on every push; each engine fuzz target 10 minutes
(about 179M inputs, no failures); spikes S10–S13 and S15–S18. CI: Windows full gate with `-race`
and the headless render checks in both themes, Linux engine gate, green through 7e63a73. HW: the
product owner checked docking, layout files, themes, keyboard-only use, the bar, Cancel, the
command list and Ctrl+O (67efed3), and the Graph on the large network-shaped capture after
failing it once on looks and three rounds on its look (5784dda).
*Reviews:* untrusted-input handling of the index files, cache and filter parser, by a separate
reviewer: no panics; six cache and index defects (races with Clear, damaged records never rebuilt
and silently wrong, crash leftovers, entries in use damaged, unbounded `meta`, wrapped totals) and
three filter issues, all fixed with regression tests in #9, the last race by a cross-process lock
(7e63a73) after CI caught it; the fuzzing gaps it found closed (11569d4). Provisional decisions
D35, D44, D45, D37 and D38 reviewed by the product owner (D85, round M1-5). The test-plan audit
found the weekly fuzz run missing; it ran at the close.
*Left out, with where it went:* a filtered view's first query off the caller → #10 (M2); subnet
folding → #7 (M2); cheaper Graph drawing past 500 endpoints → #6 (M3, D86); the upstream pcapgo
report → gopacket/gopacket#187, corrected (D60).
*Correction (2026-12-16):* acceptance box 1 was ticked on the engine's cache tests alone; the app
still opens captures with `engine.Open`, in memory, and never through the cache (found by the
Advisor). M1 is reopened until #11 lands and reopening is checked by hand. Resolved the same day: #11 (97bc342), checked by hand and in
the cache folder (results log); M1 closed again.

Round M2-2: M2's tracks and the decisions that block them (the Advisor's list,
`PulseMap-notes/M2-decisions-ahead.md`).

**D88. M2 runs as three tracks (the product owner, 2026-12-16).**
*Decision:* track A, engine: `internal/engine`, `cmd/pmgen`, `testdata` (#10 first, then the
contract additions, per-flow first and last seen, the lanes query, export). Track B, the window
and time: the UI's shared files (`view.go`, `commands.go`, `bar.go`, `dock*.go`, `focus.go`,
`prefs.go`, `theme*.go`, `draw.go`, `app*.go`, `timeline.go`, `filedialog*`), `cmd/pulsemap`, and
new shared state, filter bar and `details.go`. Track C, panes: new `flows.go`, `matrix.go`,
`lanes.go` and a table widget, plus `graph*.go`, `forces.go`, `pulsering.go`. B first lands a pane
seam (each pane registers its drawing and commands; Graph and Timeline moved onto it) and the
shared state's signatures, so C never edits B's files. Decision numbers: A D90–D99, B D100–D109,
C D110–D119; the main session continues from D88 and skips those blocks.
*The price:* B and C share one Go package, so a compile break by either stops the other's gate;
C's panes wait for B's seam and shared state.

**D89. The selection model and the Flows pane (the product owner, 2026-12-16).**
*Decision:* (1) a selection holds one kind at a time: endpoints, conversations or flows; Ctrl+click
adds or removes, Shift+click takes a range in a table, picking another kind replaces it; selecting
a subnet selects its endpoints. Escape or a click on empty space clears; it isn't saved between
runs; the engine takes selections as ID sets. (2) A selection has no time range of its own: the
window bounds it (the glossary's "or time range" goes). (3) Other panes show a selection in two
strengths: selected items with the warm accent and a thicker outline, items carrying selected
packets more lightly; the rest unchanged. (4) Counts, export and "open in Wireshark" act on packets
that are selected, match the filter and lie in the window; a selected item the filter hides stays
selected, and Details says how many are hidden. (5) "Filter to selection" writes an expression into
the filter bar when it fits D38's 32 terms (a subnet is one `net` term), and otherwise says why it
can't. (6) The Flows pane lists every flow with packets in the window and filter, in a table that
draws only visible rows; columns protocol, A address:port, B address:port, packets A→B, packets
B→A, bytes, first seen, duration; sorted by packets, a header click sorts, sorting off the frame;
full keyboard use; Ctrl+C copies rows. If a spike shows a table of every flow can't keep up at the
flow cap, track C falls back to the busiest 10,000 and records it provisional.
*The price:* two highlight states in every pane and both themes; exporting a stretch of time means
zooming the Timeline to it first.

Round M2-3: the filter bar, times, layout, Details, export, Wireshark and `--at` (the Advisor's
F1–F4, S5, P0, P2, X1–X3, W1, W2, C1, E3 in `PulseMap-notes/M2-decisions-ahead.md`).

**D120. The filter bar (the product owner, 2026-12-16).**
*Decision:* a field in the window-wide bar; Ctrl+F puts the caret in it. Each keystroke only
parses and shows an error (the token underlined, a mark and the message under the field, not
colour alone); Enter applies; Enter on an empty field, or the "Clear filter" command, clears.
Earlier filters are recalled with ↑ for this session only; nothing is written to disk. A bad
`--filter` opens the window with the text in the field and its error shown, nothing filtered, and
the error on stderr. *The price:* a filter isn't remembered between runs; nothing applies until
Enter.

**D121. Times, the default layout and Details (the product owner, 2026-12-16).**
*Decision:* (1) the bar and the Timeline's axis show offsets since the first packet; Details and
hover text show both the offset and the clock time in local time with its UTC offset; no setting.
(2) The default layout: Graph, Matrix, Lanes and Flows as tabs in the main stack, Details in a
column on the right (a quarter of the width), the Timeline alone along the bottom; saved layouts
are kept and "Reset layout" gives the new default. (3) Details shows summaries (the capture with
nothing selected; one endpoint, conversation or flow; several items' totals) whose items can be
selected, and lists no packets (D6); it ends with "Open in Wireshark". *The price:* the axis can't
be read against a log's clock times; packets are seen only in Wireshark.

**D122. Export and the hand-off to Wireshark (the product owner, 2026-12-16).**
*Decision:* (1) "Export" writes the packets PulseMap shows: selected, matching the filter, in the
window; with nothing selected it reads "Export shown packets…". The file is chosen in Windows'
Save dialog, never the open capture's own path. (2) The source's own format, records and blocks
copied byte for byte; a pcapng's section header (its length rewritten to unknown) and interface
blocks are copied, and so are name-resolution and decryption-secrets blocks, with "includes
decryption secrets" in the bar when there are any; statistics and custom blocks are dropped.
(3) One sequential pass with the indexer's own reader, stopping after the last wanted frame, with
progress and cancel; the capture's key is checked first and a changed file refused; written
under a temporary name and renamed. (4) "Open in Wireshark" exports to
`%LOCALAPPDATA%\PulseMap\handoff\` and opens that file; hand-off files are deleted at exit and
at the next start, skipping one Wireshark still holds. (5) Wireshark is looked for in App Paths
(HKLM, then HKCU), then `%ProgramFiles%\Wireshark`, then PATH; if it isn't found the command says
so and where it looked; nothing is downloaded and no link opened; it starts with `os/exec` and an
argument list, unelevated, only when the user runs the command.
*The price:* non-IP frames such as ARP are never exported (the bar says so); an export that
carries decryption secrets is as sensitive as the keys; exporting one flow of a 50 GB capture can
read up to 50 GB.

**D123. `--at`'s syntax (the product owner, 2026-12-16).**
*Decision:* an offset since the first packet as the clock shows it (`90`, `1:30`, `1:02:03.5`), or
an RFC 3339 time (`2026-01-01T12:00:05Z`; no zone means local). A time outside the capture is
clamped with a note in the bar; the playhead is placed once indexing reaches it, and the window
moves to contain it. Flags are accepted before or after the capture. *The price:* two syntaxes to
parse and document.

**D124. Flows keep their first and last seen (the product owner, 2026-12-16, unopposed).**
*Decision:* the flow table keeps each flow's first and last packet offset, 16 bytes per flow
(about 50 MB at the 3.1M-flow cap, on top of D75's 0.9 GiB); the index format version rises, so
every cached index is rebuilt once. *The price:* that memory and one rebuild.

**D125. Timeline zoom and scroll (the product owner, 2026-12-16).**
Round M2-4, after trying prototype S27 (branch `m2-s27-timeline-zoom`, 9d812c9). Amends D45's keys.
*Decision:* (1) the Timeline's activity shows the window; a thin strip above it (16 dp) shows the
whole capture with the window as a framed bar. (2) A click or drag on the activity seeks, as in
M1; the wheel zooms about the pointer, Shift+wheel scrolls a tenth of the window per notch; on the
strip, dragging the bar moves the window, dragging its edges resizes it, a press outside centres
it there, a double-click shows the whole capture; "Show whole capture" is a command. (3) Ctrl+=,
Ctrl+− and Ctrl+0 act on the focused pane, Timeline or Graph; with the Timeline focused ← and →
step a twentieth of the window, Home and End go to the capture's start and end. (4) Playing past
the window's end pages the window forward by its own width; the Graph ranks again once per page,
off the frame (D85). A seek outside the window moves the window to contain the playhead. While
the window is the whole capture it grows with indexing. (D310: a window the user moved off the
playhead stays put.)
*The price:* the zoom keys follow focus, so with the Timeline focused they no longer zoom the
Graph; the Graph's drawn set changes once per page while playing zoomed in.

**D110. The Flows table draws its cells from cached glyphs (track C, provisional (advisor); confirmed in D147, 2026-12-16).**
Spike S21 showed that a table paging to new text every frame misses the frame bar at any number
of rows, so D89(6)'s busiest-10,000 fallback would save nothing; this decides how the table copes.
*Decision:* (a) cell text is drawn from glyphs shaped once per character and kept (per shaper and
text size in pixels, so per px/dp), one path per cell; headers and the footer stay Labels; pages
are not coalesced while the scroll bar's thumb is dragged. Cached glyphs match the whole string's
shaping within half a pixel on the table's text, at 1 and 1.5 px/dp. Measured in the whole window
(S21b: 1920×1200 px at 1.5 px/dp, bar and Timeline drawn, Flows in the main stack: 23 rows, 5
columns), a new screen of rows every frame: 6.3–6.5 ms, worst 10.2 ms, on net-large (IPv4); on an
all-IPv6 capture first 9.5 ms, worst 16.3 ms, in the one undisturbed pass, then, rerun with D121's
layout (24 rows), 6.8–8.4 ms, worst 12.8 ms, in three undisturbed passes. While indexing, the rows
change only when a new count has been sorted, at most twice a second. The cache is bounded because
every cell is ASCII from addresses, ports, numbers and fixed names; a column showing text taken from
a capture (names, M3 or later) bounds it then.
*The price:* a bigger Flows pane drops frames while paging fast: S21's table of 40 rows × 8
columns of IPv6 took 16–17.5 ms a frame, worst 21 ms, so PageUp/PageDown held or a fast thumb
drag over IPv6 rows runs below 60 fps once the pane is that large. With E2's columns joined (nine
columns, 2026-12-16), S21b's paging in the default layout's 24 rows stays within the bar: median
7.6–8.1 ms, worst 10.6–13.8 ms on net-large and all-IPv6, one pass at 16.3 ms. *Re-timed
(2026-12-17, #22, #23):* those times came from `time.Now`, which jumps about 10 ms here. On the
performance counter, on the Intel UHD a window gets, with the GPU waited on rather than the image
read back, paging is 9.7–10.2 ms median, worst 13.0 ms (docs/test-results.md).
Cells lose kerning (none found on the table's text). Exceeding SPEC's 16.7 ms is the product
owner's to accept: for the next review round.

**D100. A reopened pane takes its default side and share (track B, provisional; confirmed in D147, 2026-12-16).** When "Show <pane>" reopens a pane and none of
its default stack-mates is open, it goes to the side of the layout its default stack sits on, at that stack's default share,
instead of always splitting the focused stack. Amends D40. Why: with D121's layout, reopening the Timeline or Details put it in
the wrong place.

**D101. The Timeline takes a quarter of the height by default (track B, provisional; confirmed in D147, 2026-12-16).** D121 placed it along the bottom without a
share; 0.25 shows the histogram and overview strip at 800 px without crowding the Graph.

**D102. Command-line misuse exits with code 2 (track B, provisional; confirmed in D147, 2026-12-16).** `--at` or `--filter` without a capture, two captures, or an
unknown flag print a message to stderr and exit 2, before any window opens. A bad `--at` value or filter with a capture does not
exit: the window opens and says what was wrong (D120, D123).

**D103. Escape's order (track B, provisional; confirmed in D147, 2026-12-16).** Escape first leaves the filter field, then cancels a dock drag, then clears the
selection; one press does one of these.

**D104. A newly opened capture starts unfiltered (track B, provisional; confirmed in D147, 2026-12-16).** Opening another capture clears the filter and the field;
the field's history is kept.

**D105. The keyboard zoom step (track B, provisional; confirmed in D147, 2026-12-16).** Ctrl+= and Ctrl+− on the Timeline zoom by 1.25² about the window's middle,
the same as two wheel notches. Ctrl+0 shows the whole capture.

**D106. Ctrl+0 and "Fit to view" act on the focused pane (track B, provisional; confirmed in D147, 2026-12-16).** Extends D125(3) from zoom in and out to the
whole-view command: "Show whole capture (Timeline)" and the Graph's "Fit to view" are each focus-scoped, so the keys never act on
a pane that doesn't have focus.

**D107. Details shows the window's traffic only, and no highlights (track B, provisional; confirmed in D147, 2026-12-16).** Details
gives each item's traffic in the window and filter, not also its whole-capture totals (P2 asked
for both; a second count of the whole capture would double the shared scan while zoomed). Its
items aren't drawn in the selection's two strengths, since everything it lists is the selection
or carries it; a click on an empty line in Details doesn't clear the selection.

**D108. Filter to selection is exact, at 8 terms a flow (track B, provisional; confirmed in D147, 2026-12-16).** A flow is written
as each end's address and port in both directions, so the filter matches that flow alone; a
shorter `host A and host B and tcp port X and tcp port Y` (4 terms) would also match the flow with
the ports swapped. *The price:* at most 4 flows fit D38's 32 terms. The reason it can't is shown
under the filter field for six seconds or until the field is edited.

**D126. The Matrix and Lanes (the product owner, 2026-12-16).**
Round M2-5, after S25's rendered variants (`PulseMap-notes/s25`, 263a207).
*Decision:* (1) the Matrix shows the busiest endpoints in the window that fit, ordered by subnet
then address so subnets form blocks, with "+k more"; (2) rows send, columns receive; (3) a cell is
a square sized by packets on a log scale in one colour ramp, exact numbers on hover; a cell needs
14 dp for readable labels. (4) Lanes' scale is the user's to change: one linear scale for all lanes
by default, or a scale per lane, or one log scale for all lanes. The choice is made in the pane
(a control on its caption line) and by command, and is kept in `settings.json` (the main session's
reading of "allow user to change it, a by default", confirmed by the product owner). A lane draws A→B above the midline and B→A
below, with ↑ ↓ packet counts; 500 lanes at most, scrolled.
*The price:* the Matrix shows 27 of net-medium's 501 endpoints, and uses about 40 % of the main
stack's width; under the default scale quiet lanes shrink to 1 px ticks; one more setting.

**D90. A filtered view's first answers don't wait for its flow set (track A, provisional; confirmed in D147,
2026-12-16).** *Decision:* the filtered view's pass evaluates the filter for new flows on its own
goroutine, in steps and without the index's lock; queries mask by the flows evaluated so far, so
neither the first query nor indexing waits (#10). A flow not yet evaluated matches nothing: until
the view's `Progress().Done` its answers may undercount, never overcount; once every flow is
evaluated they are exact, by scanning, then by block totals as chunks are passed. Amends D67's
"exact while it runs". *The price:* for up to about 2.5 s after a 32-term filter is applied at the
flow cap (D38), panes show partial counts that grow; the filter bar shows the pass as it shows
indexing.

**D91. Export checks for a change during its pass by size and modification time (track A,
provisional; changed in D147(4), 2026-12-16).** The untrusted-input review's finding 4 (#18). *Decision:* after the
copy, `Export` stats the capture again and refuses the export ("changed while it was exported") if
its size or modification time moved since the key check (a32e7da). *What it misses:* a write that keeps
the size and leaves or restores the modification time, such as an in-place edit by a program that
resets the time. This is D23's known limit, which also covers changes between opening and exporting
past the first 64 KiB. *The stronger fix, not taken:* on Windows, open the capture for the pass
without write sharing, so no other program can write it meanwhile. Its cost: the export is refused
whenever another program holds the capture open for writing, including a capture dumpcap or
Wireshark is still writing, which today exports fine up to what was indexed. It needs a
Windows-only open through `syscall.CreateFile` (no cgo, D5) with a fallback elsewhere, and it
still doesn't cover a change made before the pass. *The price:* in-place edits that keep size and
time go unnoticed; such an edit needs someone who can already write the user's files (the
review's attacker S).

**D127. The E2 engine contract for M2 (main session, 2026-12-16).** Track A's proposal
(`PulseMap-notes/M2-track-a-contract-proposal.md`), agreed by track C; track B didn't answer and
nothing in it conflicted with B's code, so the main session gave the go. Landed: directions and
first/last seen in `FlowActivity` (D124), selection views and `Release`, `Lanes`, per-chunk
locking, `Export` (D122), and cancellable `…Ctx` forms of the two activity queries, added beside
the old ones because the UI's tests had moved on. Plain `Open` now reads the first 64 KiB before
returning, for the capture's key; D62's "never blocks on the rest of the file" still holds.
Directions returned to `ConversationActivity` in 6b7e839, after track B's test summed them. *The price:* two
names for each activity query.

**D140. Subnet folding (the product owner, 2026-12-16).**
Round M2-6, after S24's rendered variants (`PulseMap-notes/s24`, 2073139). Settles #7.
*Decision:* (1) the word is "subnet": the endpoints sharing a prefix, drawn as a shaded area when
open and as one node named by its prefix and member count ("10.1.7.0/24 · 44") when folded.
(2) Folding is adaptive, on byte boundaries (/8, /16, /24; IPv6 /32, /48, /64): everything starts
folded and the busiest node unfolds a step at a time while all nodes fit D77's room, so zooming in
unfolds the busiest first. Every endpoint with traffic in the view is always inside a drawn node,
and "+k more" goes away. A folded node counts as one of D44's 500 and takes D77's room; its size
is its members' packets (D85); an edge between two nodes sums their conversations; traffic inside
a node is given on hover, not drawn; selecting a node selects its endpoints. A node that unfolds
places its members around where it was without moving the rest (D84.4). A node is named by the
narrowest byte boundary its endpoints share, so a /8 whose members all sit in one /24 shows as
that /24 and every unfold splits a node into two or more (track A, 87cc9f7). The rule is a pure
function in `internal/ui/fold.go` (track A, 87cc9f7); track C wires it into the Graph. No engine change.
*The price:* the largest UI item in M2; a /8 node of public addresses is a truthful but weak name.

**D113. How a folded subnet opens by hand (track C, provisional; confirmed in D147, 2026-12-16).**
D142 decided that a folded node opens by double-click or "Unfold", the quietest others folding to
stay within 500. *Decision:* (1) the user's opened subnets are kept by prefix, in the order
opened, through zooms, filters and recounts while the count still folds them; each is open with
everything above it, and while more than 500 nodes would be drawn, the subnets the room opened
fold again, quietest first. (2) A part inside a laid-out node (D111) is drawn on a sunflower
spiral around the node it opened from, its busiest part where the node was, so nothing else moves
(D84(4)); edges are summed from the conversations for each folding. (3) If the user's opened
subnets alone need more than 500 nodes (an IPv6 /64 can hold more), the last opened shows its
busiest parts that fit and one node for the rest, "· n more", and a note says which endpoints stay
folded: the working behaviour until the product owner decides (main session, 2026-12-16). (4)
"Unfold (Graph)" and "Fold (Graph)" act on the drawn nodes whose endpoints are all selected, so
they work from the command list and, with D141, from the menu. *The price:* a spiral of a /24's
endpoints can overlap its neighbours until zoomed in; an opened subnet stays open until folded.

**D111. How the Graph lays out and draws folding (track C, provisional (advisor); confirmed in D147, 2026-12-16).**
D140 lets the zoom fold and unfold at every notch; laying out each folding afresh would move every
node as the zoom changed, against D84(4). *Decision:* (1) one folding is laid out per count, the
one for D44's 500 nodes; a coarser folding draws each node at the centre of the laid-out nodes it
holds, and eases there, so an unfold spreads in place and nothing else moves. (2) The view fits the
folding for the fitted view's room, which depends only on the pane's size, and the room stays at
the fitted view's while the view follows the fit, so folds hold still while the layout settles. (3)
A node's radius is capped at 0.35 of the distance to the nearest drawn node, not by the laid-out
spacing, which is the 500-node layout's and would draw a folded /24 as a dot. (4) A click on an edge
that sums several conversations selects them all; on a folded node, its endpoints. Measured
(`spikes/fold`): no overlapping nodes on net-small or net-large, plain or under udp, fitted or
zoomed in; live on net-large, one folding through the settle, zoom frames 1.7–2.7 ms median and
8.5–13.1 ms worst (timed with `time.Now`; on the performance counter, zooming into every folded
subnet on net-large takes at most 5.4 ms of CPU a frame, #22). *The price:* a folded node sits where its parts would be, so two subnets whose
parts interleave can sit close together and draw small; laying out each folding afresh is the
fallback if the hand check finds that common.

**D109. No export or hand-off while indexing (track B, provisional; confirmed in D147, 2026-12-16).** An unzoomed window is the span indexed so far, so an export during indexing would cut off; the commands are absent and Details' "Open in Wireshark" says to wait. *The price:* nothing can be exported from a capture still indexing.

**D130. Export's commands (track B, provisional; confirmed in D147, 2026-12-16).** "Export shown packets…" and "Export selected packets…", one available at a time; "Open in Wireshark" as a command and as Details' last line; "Cancel export".

**D131. Export's result in the bar (track B, provisional; changed in D147(6), 2026-12-16).** The result shows in the bar for eight seconds in place of the capture's status.

**D132. Hand-off files' names and deletion (track B, provisional; confirmed in D147, 2026-12-16).** Hand-off files are named `pulsemap-handoff-<stem>-<random>.<ext>` (changed by the untrusted-input review, #18: a cleaned stem of at most 80 characters, the extension of the format read, and `os.CreateTemp`'s random part, so a new one never lands on a file Wireshark holds or another PulseMap's). At exit only files whose Wireshark has exited are deleted (Wireshark may not have opened the others yet); the next start deletes the rest it can, only its own names, a minute old, and nothing through a link or junction. Refines D122(4).

**D133. An export writes what was shown when it started (track B, provisional; confirmed in D147, 2026-12-16).** A filter or selection changed meanwhile doesn't change it; the old filter's view is released when it ends.

**D134. Wireshark is found with syscall's registry calls (track B, provisional; confirmed in D147, 2026-12-16).** No new module (D13, D22).

**D135. Filter text not yet applied says so (track B, provisional; confirmed in D147, 2026-12-16).** From the product owner's export hand check: `udp` sat in the field unapplied while Details said "Filter none", and the export was unfiltered. A text that parses but isn't the filter in effect shows "Enter to apply" (an emptied field "Enter to clear") muted inside the field, with the plain border instead of the applied one, caret or not. Enter still applies; nothing applies on its own. *The price:* the hint narrows the field while it shows.

**D136. The menu's entries and Copy (track B, provisional; confirmed in D147, 2026-12-16).** Commands take no argument, so a menu acts on the selection: a command marked as acting on it is listed when available, the pane's own first (Unfold, Fold), then the window's (Filter to selection, Exclude from filter, Export selected packets…, Open in Wireshark). Copy is the one entry not in the command list: it copies the right-clicked item's text (an address, a conversation's two, a flow's protocol and ends), which the command list has no item to name; the panes' own Copy commands stay there. Shift+F10 is a command, "Open menu". *The price:* D141(2)'s "every entry is also in the command list" holds for all but Copy.

**D137. Exclude from filter builds on the filter applied (track B, provisional; confirmed in D147, 2026-12-16).** It writes `(<filter in effect>) and not (<selection>)`, the selection as Filter to selection writes it, so exactly its packets leave; text pending in the field is ignored (D135). Past 32 terms together it leaves the filter and says "with the filter it needs more than 32 terms" (the engine doesn't count a filter's terms for us). *The price:* repeated exclusions nest parentheses and use up terms.

**D138. The Menu key through a window subclass (track B, provisional; confirmed in D147, 2026-12-16).** Gio 0.10 drops VK_APPS, so PulseMap subclasses its window procedure and takes WM_CONTEXTMENU with lParam −1 (the keyboard's form), handing every other message to Gio unchanged; Shift+F10 arrives through Gio as F10 with Shift. *The price:* a Windows-only hook beside Gio, checked by hand, until Gio maps the key.

**D141. Right-click menus (the product owner, 2026-12-16).**
Round M2-7, asked for by the product owner ("add right click options to pretty much everything
selectable"). *Decision:* (1) in M2, before it closes. (2) A menu lists the commands that apply
to the item under the pointer, plus Copy for its text (an address, a flow's 5-tuple, a row); every
entry is also in the command list (D42). (3) Right-clicking an item that isn't selected selects it
first, as Windows Explorer does. (4) Menus on everything selectable (Graph nodes, edges and subnet
names; Matrix cells and labels; lanes; Flows rows; Details items), plus Cut, Copy and Paste in the
filter field. (5) A new command, "Exclude from filter", appends `and not …` for the selection to
the filter in effect, beside "Filter to selection" (D89(5), D108's term limit applies). Shift+F10
and the Menu key open the menu for the focused item; Escape closes it; both themes. Track B builds
the menu, its keyboard access, the filter field's menu and "Exclude from filter"; track C wires the
panes. *The price:* M2 closes later; one more command and its term limit.

**D142. A folded subnet can be opened by hand (the product owner, 2026-12-16).**
Round M2-7, from the folding hand check: zooming unfolds only the busier subnets, and D44's
500-node cap can leave quiet ones closed at any zoom. *Decision:* double-clicking a folded node, or
"Unfold" on its right-click menu, opens it whatever its traffic; the quietest other nodes fold to
stay within 500; "Fold" closes it again. Amends D140's "only the user's zoom changes folds".
*The price:* folds now depend on the user's choices as well as the zoom.

**D143. Zooming in unfolds what is on screen (the product owner, 2026-12-16).**
Round M2-8, after the folding hand check (quiet subnets never opened: on net-large 147 of the
483 laid-out nodes stayed folded at any zoom). Amends D140(2)'s "busiest first" to the busiest on
screen. *Decision:* the room goes to the busiest nodes in view, so zooming into a quiet subnet
opens it; nodes that leave the view fold back so at most D44's 500 are drawn. An opened node's
members are placed around where it was without moving the rest (D84(4)), not laid out afresh; a
node opened by hand (D142) stays open while it is in view. Folds stay nested: zooming in never
folds a node in view. *The price:* panning folds and unfolds nodes at the view's edges; opened
members sit in a ring, not where the force layout would put them.

**D144. IPv6 folds in more steps (the product owner, 2026-12-16).**
Round M2-8: IPv6 folded from /64 straight to addresses, so a /64 with more than 500 active
addresses could never open, by zoom or by D142's Unfold. *Decision:* IPv6 folds byte by byte below /32 (/32, /40, /48, /56, /64, /72 … /120), then addresses, as
IPv4 folds byte by byte, so no step makes more than 256 nodes and any node can be opened a step at
a time. *Amended the same day (main session, within the decision's intent):* the round's wording listed
/80, /96 and /112, which track A found doesn't do it: a 16-bit step can make up to 65,536 nodes, so a
/64 of 600 random interface IDs still never opened. A node is named by the narrowest boundary its
endpoints share, which hides the empty steps. *The price:* deeper IPv6 trees; up to twelve steps from
a /32 to an address.

**D145. An opened subnet keeps only its on-screen parts (the product owner, 2026-12-17).**
Round M2-9, after D143 was built: on net-large 113 of the 116 subnets folded at the fitted view
still never opened when zoomed into, because an opened subnet's parts spread wider than the screen
and the parts off screen still took D44's room. *Decision:* an opened subnet draws only its parts on
screen; the rest fold into one "· n more" node where they sit, and panning brings them back.
Zooming in still never folds a node in view (D143). *The price:* a new kind of node, a remainder
rather than a subnet, with its own look, hover and selection (it selects the endpoints it holds).

**D146. Pulses finish their trip at the capture's end (the product owner, 2026-12-17).**
From #21 ("when the capture ends there are still packets flowing on the conversation lines").
A pulse's place on its edge is the time since it left divided by its crossing time, both measured
on the playhead; a pulse leaving near the last packet is mid-edge when the playhead stops there.
*Decision:* when playback reaches the capture's end, pulses in flight finish their trip and then
the edges go quiet; nothing new leaves. A pause anywhere else still freezes them with the playhead.
*The price:* for one crossing time after the end, the Graph moves while the playhead does not.

**D147. M2's provisional decisions reviewed (the product owner, 2026-12-17).**
Round M2-10: 28 items, the 24 provisional entries and four notes from the untrusted-input review
(#18); prepared by the advisor (PulseMap-notes\M2-review-round.md). *Decision:*
(1) D113 confirmed. (2) D110 confirmed: Flows paging measures 9.7–10.2 ms median, worst 13.0 ms on
the Intel UHD without readback (592418b); a much larger Flows pane may drop a frame while paging
fast, accepted. (3) D90 confirmed, amending D67's "exact while it runs".
(4) **D91 changed:** on Windows, an export opens the capture without write sharing for its pass,
so no other program can write it meanwhile; an export is refused while another program holds the
capture open for writing, with a message saying so. The size-and-time check stays (it is what other
systems get). D91 overstated this option's cost: a capture that grew since it was opened is
already refused before the pass.
(5) **New command, "Export without decryption secrets":** the same export with pcapng
decryption-secrets blocks left out; D122(2)'s export, which copies them, stays as it is. In M2.
(6) **D131 changed:** an export's result, and the "includes decryption secrets" warning, stays in
the bar at least eight seconds and until the next key press or click in the window.
(7) Wireshark is still looked for on PATH last (D122(5) stands).
(8) **Wireshark starts in its own folder**, not PulseMap's working folder.
(9–28) D100–D109, D111, D130, D132–D138 confirmed as built, and the note that a killed export
leaves its temporary file beside the target. D144's same-day amendment (byte-by-byte IPv6 steps)
was put to the product owner and stands.
*The price:* (4) a Windows-only open beside Go's own; (5) one more command and its tests; the file
it writes can't be decrypted by Wireshark.

**D148. Findings: anomaly detection in M3 (the product owner, 2026-12-17).**
Rounds M3-A1 to M3-A3, with the advisor's ground (PulseMap-notes\advisor-anomalies.md). The
Python version had four fixed rules (port scan, SYN flood, a pair over 500 pps, ICMP burst); the
product owner wants "a lot more detailed and advanced". Amends D14 (anomaly alerts were later),
D6 and D12 narrowly (below), and D32's and D75's figures. *Decision:*
(1) **A triage aid, not an IDS.** A *finding* is something that stands out in the capture, graded
low, medium or high, explained in numbers against the capture's own normal ("10.0.0.5 reached 412
ports on 3 hosts in 4.2 s; most hosts here reach 3"), and one click from its packets. No
signatures, no verdicts such as "malicious". *Watch rules*: filters the user saves, in the filter
grammar (§5); what one matches becomes a finding.
(2) **Detectors**, fixed rules and statistics from the capture itself: scans (port, host sweep,
slow, odd TCP flags, UDP); connection outcomes (SYN flood, half-open, failed, reset-heavy,
repeated short connections); outliers (fan-out, fan-in, rate spikes for the whole capture, per
protocol, per endpoint and per conversation; broadcast or multicast storms); ICMP (bursts, sweeps,
types); patterns (beaconing by connection, long-lived flows, amplification, DNS volume by port,
more than one DHCP server, odd addresses, unusual IP protocols, fragments, TTL changes, most
one-sided flows); TCP health per flow (retransmissions, zero windows, duplicate ACKs, resets,
also shown as columns in the Flows pane, as round M3-A3 put it);
ARP (an IP whose MAC changes, gratuitous floods, sweeps, two MACs for one IP); and context that
qualifies the others (table cap reached, gaps in time, a capture that saw one direction only).
(3) **How it runs:** the indexer keeps per-flow fields (kinds of TCP packet seen each way, SYN-only
and RST counts, TTL ranges, ICMP types), per-packet TCP flags, TCP-health counts per flow and each
IP endpoint's MACs; when indexing ends, detection makes one pass over the whole capture,
cancellable and off the frame, and its findings are cached beside the index under their own
version, so a changed threshold reruns detection without re-indexing. Every cached index is
rebuilt once (a new format version).
(4) **Detect once, on the whole capture, unfiltered;** the window and the filter choose which
findings show.
(5) **What the user sees:** a seventh pane, Findings: each finding's kind, strength, subject, time
and a one-line summary of its evidence; selecting one selects its endpoints or flows and moves the
playhead to it. A search field (an address, a subnet, a kind, any word), a strength menu, a kind
checklist, sorting, and "only in the window" and "only matching the filter" toggles. A `finding`
keyword in the filter (`finding scan and host 10.0.0.5`). Rings on flagged Graph nodes, marks on
the Timeline. A settings pane turns detectors on and off and changes thresholds, kept in
`settings.json`.
(6) **Thresholds** are relative to the capture's own normal where that makes sense, fixed defaults
elsewhere, all adjustable (5).
(7) **D6, narrowly:** TCP-health counts per flow, from headers, kept while indexing; the analysis
packet by packet stays Wireshark's. **D12, narrowly:** ARP frames are read and MACs kept per IP
endpoint, for findings only; no MAC endpoints in the panes; captures with no link layer get no ARP
findings.
(8) **Out of M3:** names from packet contents (DNS query names, TLS server names, HTTP hosts) go to
their own milestone after v1.0, with "DNS names" from Later; signature rules never.
(9) **False alarms** are measured on the product owner's own captures, kept on this machine and
never committed, and on public capture sets once each download is approved separately.
*The price:* v1.0 ships after the findings are proven; the index grows by about 28 bytes a flow
(16 for the per-flow fields, the rest the health counts; advisor, M3 decisions ahead H2) plus
TCP-health state while indexing and a bounded MAC table; every cached index is rebuilt once; a
seventh pane and a settings pane; thresholds that need real captures to tune.

**D149. M3 is Findings, M4 the v1.0 release, in four tracks (the product owner, 2026-12-17).**
Round M3-A4. *Decision:* (1) M3 "Findings" is D148; the old M3 scope (logs and crash dialog, the
update check, MSI and winget, the release workflow on a tag, arm64, README, a long fuzz run, a
visual pass, and #6 if time allows) becomes M4 "v1.0 release", whose work may start in parallel.
(2) Four tracks, by directory: **A, engine** (`internal/engine`, `cmd/pmgen`, `testdata`): the
per-flow and per-packet fields, TCP-health counts, ARP and MACs, the `finding` filter keyword, the
index version, generated captures with floods, beacons and ARP spoofing. **D, detection** (new
`internal/detect`): the detectors, the pass, the findings cache, thresholds, and bounds against
crafted captures. **C, the Findings window** (its own files in `internal/ui`): the Findings pane
and its search, the detector settings pane, Graph rings and Timeline marks. **B, release**
(`cmd/pulsemap`, `.github`, `scripts`): M4. The critical path is A, then D, then C; A and D first
agree the contract (what a finding is, how panes ask for findings) through the main session, in
SPEC §2.1, and C builds against a stand-in meanwhile. (3) Fresh sessions for every track.
Decision numbers: A D150–D159, B D160–D169, C D170–D179, D D180–D189; the main session continues
from D190. *The price:* v1.0 later; a fourth package and its session.

**D150. The contract's last three points are taken (track A, 2026-12-17; provisional; confirmed in D211).** The
advisor agreed M3-contract.md "with 12.1 to 12.3 taken", and D196 named only its §10 and §11.
*Decision:* (1) each packet's header byte has a bit saying it was read (`Packet.Header`), so a
0 from a later fragment or a cut ICMP header is no NULL scan or echo reply; (2) a repeat needs
more than a byte of data and the same IPv4 identification, so duplicate ACKs and keep-alives never
count; (3) `FindingsState.Gen` moves on `SetFindings` only, so a rerun with the list unchanged
restarts no `finding` view. *The price:* a doubled capture of pure ACKs gives no repeats.

**D151. `finding context` is an error; a waiting `finding` view matches nothing (track A,
2026-12-17; provisional; confirmed in D211).** M3-contract.md §4.3 lets NAME be any kind or family of §3.1, and the
`context` kinds have no flows. *Decision:* (1) `finding context` and `finding context.<kind>` are
errors at the name ("findings have no flows to match"), not filters that match nothing; (2) while
detection is Expected or Running and no list has been set, a view whose filter uses `finding`
evaluates no flow at all, so `not finding x` matches nothing too, and its pass is built for a
findings identity (the list's `Gen` and whether one is awaited) and starts again from nothing when
that moves. *Why:* a filter that can never match anything is a mistake worth naming at the
token, and a `not finding` view showing everything before the list comes would export everything
early (D90). *The price:* a watch-free capture's `not finding` view is empty for the length of a
first detection pass.

**D152. An uncached `Open` keeps its records in a temporary file (track A, 2026-12-17; the
fallback provisional; confirmed in D205).** An uncached `Open` (the app's when the index cache can't be used, #12)
kept its records in memory, 24 bytes a packet and unbounded: on CTU-13 #42 (71.8 M packets) the
heap peaked at 6,281 MiB and kept 2,110 MiB, against D15 and D201. The Advisor ruled it a technical
fix restoring both. *Decision:* (1) the records, and only they, go to a randomly named file in the
temp folder, not the cache folder; (2) it is opened delete-on-close on Windows and unlinked at once
elsewhere, so a crash or kill leaves nothing (a test kills a child process holding one); (3) read
back with the same block checks (D25); (4) a full disk stops indexing as D66(4) says, never copying
back into memory; (5) *provisional, for the product owner's review:* if the file can't be created
the records stay in memory as before and the bar warns "index kept in memory" and why. Measured
after: a 683 MiB peak, 206 MiB kept, on the same capture. *The price:* an uncached open writes as
much to the temp folder's disk as the cache would (1.7 GB for that capture), and the fallback
keeps the unbounded case when both folders are unusable.

**D160. Logs: one file per run; the crash dialog from a monitor process (track B, 2026-12-17; provisional (advisor); confirmed in D252, 2026-12-18).**
Provisional (advisor). *Decision:* (1) Each run logs to its own file in
`%LOCALAPPDATA%\PulseMap\logs`, `pulsemap-<YYYYMMDD-HHMMSS>-<pid>.log`; at launch all but the
nine newest are deleted, skipping any another instance holds open; a run writes at most 10 MB,
then one line saying so. The standard logger, which `internal/ui` already uses, writes to the file
and to stderr, so no package outside `cmd/pulsemap` changes; the first line names the version
(`main.version`, set at build time), OS, architecture, Go release and pid. Without a usable folder
the app logs to stderr and runs on. (2) At launch the app starts a second copy of its exe, marked
by `PULSEMAP_CRASH_MONITOR=<log path>`, reading a pipe that `runtime/debug.SetCrashOutput` points
the runtime's crash output at. On a crash it appends the output to the run's log under
`pulsemap: crashed:` and shows a `MessageBoxW` (stdlib `syscall`, no new dependency) with the log's
path; on EOF with nothing read (clean exit, killed app) it ends silently. (3) The hand check uses a
build with `-tags crashtest`, which panics on a goroutine 5 s in. *Why:* `recover` in `main` can't
catch a panic on a goroutine the engine or UI starts, and a dying process can't show a dialog; a
rename-based rotation fails on Windows while another instance holds the log open. *The price:* a
second, idle process of about 8 MB beside each running PulseMap, visible in Task Manager; a fatal
runtime error's first line ("fatal error: …") reaches stderr but not the log (lessons), though
its stack, which names it, does.

**D161. The release workflow and arm64 in CI (track B, 2026-12-17).**
*Decision:* (1) `.github/workflows/release.yml` runs on a `v*` tag: the full gate, then
`scripts/package.ps1` (also runnable locally) builds `pulsemap.exe` for amd64 and arm64 with
`-trimpath -ldflags "-s -w -H=windowsgui -X main.version=<tag without v>"` (windowed, D197(3)), zips each with `LICENSE` and
`README.md` as `PulseMap-<version>-windows-<arch>.zip`, and writes `SHA256SUMS.txt`. A second job,
the only one with write access, makes a **draft** release with them (`--verify-tag`,
`--generate-notes`, a prerelease when the tag has a `-`): the product owner reviews and publishes
it. (2) Run by hand on any branch, the workflow is a dry run: it builds and keeps the zips as the
run's artifact, version `0.0.0-dev.<short sha>`, and never releases. (3) CI's every-push run gains a
job that runs the full gate on GitHub's `windows-11-arm` runner, so the arm64 build is tested on
arm64, not only cross-built, without `-race`, which Go lacks on windows/arm64, and for now without
`internal/ui`'s tests, whose render references fail there (#34). *Why:* a draft keeps every published release a separate yes of the
product owner's, beyond the tag itself. *The price:* a tag doesn't publish by itself; a third CI
job per push. The MSI and winget join the workflow later.

**D162. How the update check works (track B, 2026-12-17; provisional (advisor); confirmed in D252, 2026-12-18).**
Provisional (advisor), on D199's outline. *Decision:* (1) `update.json` is versioned, written by a
temporary file and a rename under a process-wide lock; missing, damaged or of another version, it
reads as never asked and off. (2) `Load(dir) State` reads; `SetChoice(dir, on)` records the
answer; `Check(ctx, dir, version) (Release, bool, error)` is the only network call and decides
consent, the daily limit and the request together, so no caller can skip them: off, a development
build or a version that doesn't parse never asks; otherwise a request goes out when the last
attempt is 24 hours old or in the future (a wrong clock must not silence it for good). The attempt
is stamped before the request; the tag seen is stored after it, on the file as it is then, so a
choice made meanwhile stands. (3) The request: `GET` the latest release, headers `User-Agent:
PulseMap` and `Accept: application/vnd.github+json` only, 10 s, 1 MB, redirects only within
`https://api.github.com`; `tag_name` must be `v?` and three numbers of up to nine digits, and the
link is `https://github.com/GamehunterKaan/PulseMap/releases/tag/<tag>`. Facts checked in
GitHub's REST docs on 2026-12-17: `/releases/latest` is "the most recent non-prerelease,
non-draft release" and answers 404 otherwise; a User-Agent is required; 60 unauthenticated
requests an hour per address, then 403 or 429. (4) A build `1.0.0-rc.1` is offered `1.0.0`;
equal or older is never offered. (5) The gate fails if any non-standard package other than
`internal/update` imports `net/http`. *The price:* two instances starting together may both ask
once; the caller logs failures, the package doesn't.

**D163. The MSI (track B, 2026-12-17; provisional (advisor); confirmed in D252, 2026-12-18).**
Provisional (advisor), with D200 (WiX 5.0.2) and D202 (publisher, per machine). *Decision:*
(1) `scripts/pulsemap.wxs`, built by `scripts/package.ps1 -MsiVersion` with no WiX extension:
`pulsemap.exe` and `LICENSE.txt` in Program Files\PulseMap (`ProgramFiles6432Folder`), that
folder appended to the system PATH, a Start-menu shortcut, an Add/Remove Programs entry with the
GitHub URL and issues link; no file association; nothing names the profile folders, so settings,
layout, cache and logs stay (D18). (2) One UpgradeCode (`31031D53-3EFC-4DB7-8B6A-FF73A465698E`)
for both architectures, `MajorUpgrade`, downgrades refused ("A newer PulseMap is already
installed."): Windows Installer's own upgrade, which D18 allows (main session's reading). (3) The
MSI version is the release's three numbers; a prerelease tag publishes no MSI (its MSI would share
its release's version and install beside it); builds that aren't published (dry runs, prerelease
tags) are `0.0.<run number>`, so every release upgrades over them. (4) The release workflow
installs, upgrades to a build one patch newer, refuses the downgrade and uninstalls each MSI on
its own architecture (`scripts/test-msi.ps1`; the arm64 one on `windows-11-arm`), checking the
files, the system PATH in the registry, the shortcut, the entry's version, publisher and URL, the
exe's exit code by a waiting start, and that files placed in `%APPDATA%\PulseMap` and
`%LOCALAPPDATA%\PulseMap\logs` survive; msiexec's logs are kept when it fails. WiX 5.0.2, built
for .NET 6, runs on the runner as it is (dry run 50052096243). (5) Added 2026-12-18, at the main
session's request: the test upgrades and uninstalls with PulseMap open. Under `/qn` both finish
without a reboot (exit 0) and leave the open copy running until it is closed: Restart Manager
finds nothing to close, because Windows Installer moves the running exe aside into
`C:\Config.Msi` (deleted at the next restart) and installs the new one, or removes everything, around it.
The next start runs the new version. Seen on Windows Server 2025 (x64) and Windows 11 (arm64)
(dry run 50280280478's log); no Windows 10 runner exists. This is what Windows Installer does,
not something chosen: the test now proves it (the newer test MSI's exe is stamped `+next`, and
a second start logs it; no pending rename names PulseMap's folder), and the price below
includes it. *The price:* an admin prompt
naming an unknown publisher while unsigned (Q-3); release candidates are tested from the zip only;
a PulseMap left open through an upgrade runs the old version until it is closed.

**D164. The winget manifest (track B, 2026-12-17).**
*Decision:* `scripts/winget.ps1` writes `manifests/g/GamehunterKaan/PulseMap/<version>/` (schema
1.6.0: version, en-US locale, installer) from the release's `SHA256SUMS.txt`: `InstallerType: msi`,
`Scope: machine`, `UpgradeBehavior: install`, x64 and arm64 pointing at the release's MSIs,
`Commands: pulsemap`, licence MIT. The release workflow writes it on a release tag and keeps it as
the run's `winget` artifact; prereleases have none. Submitting it, a pull request to
microsoft/winget-pkgs, is the product owner's separate yes with the files' text (CLAUDE.md).
Checked with `winget validate` on a sample. *The price:* each release's submission is a hand step.

**D165. How the update check finds Windows' proxy (track B, 2026-12-17; provisional (advisor); confirmed in D252, 2026-12-18).**
Provisional (advisor), on D204 (#33). *Decision:* (1) Order: `HTTPS_PROXY` or `https_proxy` (Go's
`ProxyFromEnvironment`, so `NO_PROXY` holds); else the current user's Windows settings
(`WinHttpGetIEProxyConfigForCurrentUser`): a proxy script URL is run by `WinHttpGetProxyForUrl`
for the request's URL and its first proxy, or DIRECT, is used; if the script fails or there is
none, the fixed proxy unless the bypass list (`<local>`, wildcards) names the host; else direct.
"Automatically detect settings" is ignored (D204). (2) The script runs only in Windows' auto-proxy
service (`WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY`), never in PulseMap, and no Windows sign-in is
offered to it or to a proxy (`fAutoLogonIfChallenged` FALSE). (3) `winhttp.dll` is loaded from
System32 only (`LoadLibraryExW`, `LOAD_LIBRARY_SEARCH_SYSTEM32`), never from the exe's folder; no
cgo (D5). (4) Finding the proxy has 5 s (WinHTTP's timeouts, and a deadline over them; an
abandoned lookup ends on WinHTTP's own), then the request its 10 s: 15 s at most in all (amends
D162(3)). A lookup that errs, panics or faults means direct. (5) Proxy answers are read strictly:
`host:port` with an optional `http://`, port 1–65535; credentials, other schemes and paths are
refused; fuzzed. (6) The gate fails if a Go file outside `internal/update` names `winhttp`.
Spike, 2026-12-17: a proxy script served over loopback is fetched and run on this machine and on
both CI runners (x64, arm64); WinHTTP answered from a stale script at the same URL despite its
no-cache flags, so each test answer has its own URL; the auto-proxy service can't be stopped even
by the runner's administrator (`OpenService` error 5), so a machine without it is unmeasured (the
script lookup then fails and the fixed proxy is used). *The price:* a failing check may take 15 s
to give up; a proxy that needs a sign-in, or one found only by automatic detection, still fails the
check silently; an admin's edited script may be seen late, as with other WinHTTP programs.

**D166. The logo: a constellation with a ringed endpoint (the product owner, 2026-12-17).**
Rounds M4-B4 to M4-B6 (#37; pictures in `PulseMap-notes\logo\`). *Decision:* PulseMap's logo
and app icon is mark C5a: a filled hub and four endpoints sized by traffic, joined by edges
weighted by traffic, a warm pulse on the busiest edge, and the Graph's finding ring (D198) around
one endpoint. Below 32 px it is redrawn as three filled endpoints with the ring and the pulse, so
the small sizes stay sharp. It sits on the dark Observatory plate (D52) in both Windows themes,
and the README shows the same icon. All of it was drawn from scratch for PulseMap. *The price:* the small drawings are kept in step with the large one by hand.

**D167. How the icon is made and embedded (track B, 2026-12-17; provisional (advisor); confirmed in D252, 2026-12-18).**
Provisional (advisor), on D166 (#37). *Decision:* (1) `scripts/icon` (`go run ./scripts/icon`)
holds the mark as circles, lines and rounded rectangles and draws every size with
`golang.org/x/image/vector`. This makes `x/image`, already in the module graph through Gio, a direct
requirement in go.mod; no new module. It writes the SVGs, `pulsemap.ico` (16, 20 and 24 px from the
small drawing; 32, 40, 48, 64 and 256 px from the full one; 32-bit bitmaps with their mask below
256, PNG at 256), `pulsemap-256.png` for the README, `social-preview.png` (1280×640) and
`cmd/pulsemap/rsrc_windows_amd64.syso` and `_arm64.syso`. (2) The `.syso` files are COFF objects
written by the generator, not by an outside tool: one `.rsrc` section per architecture (Go's linker
refuses a second) with the images as RT_ICON 1..n and RT_GROUP_ICON 1, the data entries relocated
by `ADDR32NB`. They are committed, so every build, `go install` included (D10), has the icon and
needs no tool; no cgo (D5), nothing at run time (D13). (3) Gio's window loads icon resource 1
(gioui.org v0.10.3, `app/os_windows.go`), so the window and title bar use the same icon with no
change to `internal/ui`. (4) The MSI's Add/Remove Programs entry uses the `.ico`
(`ARPPRODUCTICON`). The shortcut gets no icon of its own: it shows the exe's. (5) Tests: the
committed files are what the generator makes (images by pixels within 4 of 255, as arm64's fused
multiply-adds move edge pixels by up to 2; SVGs and the objects by bytes), on amd64 and arm64; each
architecture's built exe carries exactly the `.ico`'s images, read back through its resource
directory; the MSI test checks the Add/Remove Programs icon. *The price:* about 500 lines of generator to keep; the small drawing is
kept in step with the large one by hand; uploading the social preview to the repository's settings
is the product owner's hand step.

**D168. The app is built without Gio's OpenGL fallback (track B, 2026-12-18).** Approved by the
main session, part of #35 (D213). *Why:* Gio's Windows OpenGL fallback (`gioui.org/internal/egl`,
`internal/gl`) loads `libEGL.dll`, `libGLESv2.dll` and `d3dcompiler_47.dll` by name with
`LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`, which includes the exe's folder: a zip unpacked into Downloads
beside a planted `libEGL.dll` would load it. `SetDefaultDllDirectories` doesn't help, as explicit
search flags win over it (spike, lessons "Gio"). *Decision:* (1) every build and test of the app
uses Gio's `noopengl` tag, which leaves out the EGL backend and with it the only way to the GLES
loader: `package.ps1` (so the release), the gate (`GOFLAGS`) and CI's render check; (2) the gate
fails if `go list -tags noopengl -deps ./cmd/pulsemap` holds `gioui.org/internal/egl`; (3) the
README's build-from-source commands give the tag. Nothing is lost: the fallback works only with
ANGLE's DLLs beside the exe, which PulseMap doesn't ship; Direct3D 11 draws everywhere else.
*The price:* a plain `go build` or `go install` still compiles the fallback, so such a build
isn't what ships; the tag is one more thing every build command must carry.

**D169. The release workflow runs CI's gate beside the build, not before it (track B, 2026-12-18).**
Asked for by the product owner through the main session; amends D161(1). *Why:* the build job ran
the full gate one step after another before packaging: on run 50292481544 it took 14 m 58 s, about
11 minutes of it the gate, while CI's gate, split into parallel jobs (D242), takes about 3.
*Decision:* (1) `ci.yml` can be called (`workflow_call`; its `paths-ignore` filters only pushes and
pull requests), and `release.yml`'s `gate` job calls it, so its jobs run at the same time as the
build, packaging and the x64 MSI test, and the arm64 MSI test after them. (2) The build job no
longer runs the gate. (3) The draft release needs the gate, the build and the arm64 MSI test, so a
red gate still blocks a release; a dry run shows the gate's result and publishes nothing. *The
price:* the run uses several runners at once, and a red gate no longer stops the packaging and MSI
tests from running. Dry run on master before: 14 m 58 s for the build job alone (about 15 minutes
in all); after: 3 m 21 s in all on run 50304877922 (3ab2ba7): build 137 s, the gate's jobs 86 to 197 s at the same time, the arm64 MSI test 33 s.

**D180. How detection reads a flow's facts (track D, 2026-12-17; confirmed in D211).**
Provisional (advisor), on D196's per-flow facts; to be tuned on real captures (D148(9)).
*Decision:* (1) A flow's opener is the side that alone sent a SYN without ACK; with no SYN either
way and data both ways, the side off a well-known port (under 1024) when exactly one is; else the
first sender (D31). Scans, repeated connections, beaconing and fan-out key on it. (2) A TCP probe
answered by RST alone, with no SYN-ACK and no data, is refused, and counts as unanswered in scans.
(3) A connection attempt is completed once its opener goes on after the SYN, SYN-ACK seen or not
(the return may take another path); it failed only if the opener sent nothing more and no SYN-ACK
came; it is half-open if a SYN-ACK came and the opener sent nothing more, its own RST excepted (a SYN
scan). (4) A SYN flood takes its service's failed and half-open connections. (5) `header.ttl` reads
TCP only: traceroute raises ICMP and UDP TTLs on purpose. (6) Health findings are left out, and
the Flows pane flags health, when `Backwards` reaches 1 % of IP packets or `Repeats` 30 % of TCP
packets (`detect.HealthReliable(c)`, taking the capture, since `Stats` has no TCP count). (7)
While a pass runs each kind holds at most 4,000 findings: past that the lightest are dropped and
counted, so a crafted capture can't make one finding a flow (D25). *The price:* (1) servers on
high ports seen mid-connection keep D31's guess; a probe without data is never turned round. (3)
a one-way capture's connections look completed, never failed, once data flows. (7) two findings
that would merge by identity can, past 4,000, be counted apart.

**D181. ICMP messages and fragments in the shared scan (track D, 2026-12-17; confirmed in D211).**
Provisional (advisor), on D196's header byte and `ScanPackets`. *Decision:* (1) The record scan
reads `ScanPackets` in batches: M3-E4 measured it no slower than `Packets` (2M packets, 50–65 ms
either way) and it keeps detection out of the block cache. (2) Burst, unreachable and
time-exceeded messages are counted per endpoint, as sender and as receiver, in slices of half the
window, the last three summed: 24 bytes an endpoint, no per-message state; a burst within the
window is always seen, one up to 1.5 windows long may be. A burst is the rate times the seconds
within the seconds. (3) ICMP types are read by the sender's address family (unreachable v4 3, v6
1; time exceeded 11, 3; redirect 5, 137). (4) `header.fragments` is many later fragments from one
source with a small mean size (50 and under 100 B on the wire by default), not either: full-size
fragments of large datagrams are ordinary. A later fragment is a TCP or ICMP packet without its
header byte, or a UDP packet on a flow without ports. (5) If the scan fails, its kinds find
nothing rather than counts over part of the capture. *The price:* (2) the window shown is 1.5
times the threshold's; (4) a flood of full-size fragments is not found.

**D182. Fragments' flows, repeats, and bounds before a finding (track D, 2026-12-17; confirmed in D211).**
Provisional (advisor). *Decision:* (1) TCP and UDP flows of later fragments only (no ports, the
later-fragment bit) are not connections: scans, repeated connections, beaconing, fan-out and the
one-way test leave them out. (2) `context.repeats` defaults to 10 % of TCP packets, not 30 %
(amends D180(6)): since D150 a repeat is a data segment equal to the one before it, IP
identification included, so a capture holding every packet twice gives a quarter to a half of
its TCP packets as repeats, and an ordinary one almost none. (3) The record scan's message and
spike counts become findings only for the heaviest 1,000 of a kind, the rest counted as omitted,
before any finding is built (D25). (4) The window counter's slice numbers are 64-bit: a capture's
timestamps may span centuries (D30). *The price:* (1) amplification and port-53 volume don't
count the bytes of later fragments; (2) a doubled capture of almost nothing but bare ACKs may
stay under 10 %.

**D183. The MAC kinds from the MAC table (track D, 2026-12-17; confirmed in D211, (4) changed in D185).**
Provisional (advisor). The table keeps per address up to four MACs with their first and last
message, and per sender whole-capture counts, so: (1) **Two MACs** is two of an address's MACs
both seen over at least 10 s (the later first message to the earlier last one); the threshold
"Within" becomes "Both seen over at least". (2) **A change** is a MAC first seen after the one
before it stopped, or overlapping it by less than (1)'s stretch: a handover is a change, never two
MACs; more MACs than the four kept count as a change, graded high (three MACs medium, two low).
(3) **Gratuitous** sums a MAC's gratuitous messages over every address it claimed (the total);
the rate uses the sender's busiest second, which counts every message, so it holds only when the
gratuitous ones reach it too and are at least half the MAC's messages. (4) **A sweep** holds the
distinct addresses asked for on average over the sender's first to last message, or the window if
that is shorter. (5) Each finding names its table rows and up to 16 of their frames; it selects
the address's IP endpoint when there is one, else nothing, its rows then telling findings apart
(a finding's identity gains the rows); from neighbour discovery it also has the ICMPv6 flows its
endpoints sent those messages in (D191(7)), one endpoint's list shared by every finding naming it,
several endpoints' gathered up to 4,096 and the rest counted in `More` (D25). `Version` 3. *The
price:* (1) a failover and failback (A, then B, then A again) reads as two MACs; (3) a short
gratuitous burst inside a busy MAC's traffic can pass unseen; (4) a sweep by a host present for
more than about five minutes of ARP is missed (a /24 in 10 s averages under 50 a minute once its
first and last messages are 5 minutes apart): the table has no per-window count, asked of track A;
a sweep past the table's 262,144 (sender, address) pairs is undercounted.

**D184. Defaults tuned on the public captures (track D, 2026-12-17; confirmed in D205).**
Provisional (advisor), from the false-alarm runs on CTU-13 scenarios 1 and 42, IoT-23 34-1 and MAWI
2010-06-01 (test-results). *Decision:* (1) **`header.ttl`** fires only when one way's TTLs start
from one initial TTL (64, 128 or 255) and spread by the threshold, a path change, or when its RSTs
all start from 255 and its other packets don't, RSTs sent by a firewall or router. A way mixing
initial TTLs otherwise is left out: on MAWI 16,000 of 25,035 flagged flows mixed 64 and 128
without RSTs, two hosts behind one NAT reusing a port pair, which a flow that never expires joins
into one. (2) **`header.ip-proto`** counts IPv6 in IPv4 (41), GRE (47), ESP (50) and AH (51) as
usual: 6to4 alone gave 9,057 findings on MAWI. (3) **`pattern.long-lived`** has no fixed "over an
hour" clause (it flagged 751 flows of Neris, many a port pair reused hours apart with 4 packets);
its minimum rises from 600 s to an hour, so a 15-minute capture's whole-length flows aren't
findings. (4) Shares are worked out in floating point: hours in nanoseconds times a million
overflow int64, and long flows showed negative shares. `Version` 4. *The price:* (1) RSTs injected
with another starting TTL than 255, and injected packets other than RSTs, are missed; (2) a tunnel
used to slip past a filter is no longer a finding; (3) a persistent connection in a capture under
an hour is never long-lived. Left as they are, to judge on the product owner's captures: the
health kinds on a lossy backbone (MAWI: 4,400 flows with duplicate ACKs, 5,099 resent), beaconing
pollers (642 on MAWI), and long-lived flows on a 6-hour campus trace (38,031 on CTU-13 scenario
42, graded low).

**D185. Watch rules, message spans, a sweep's addresses, resent needs an answer (track D, 2026-12-17; confirmed in D205).**
Provisional (Advisor, for the product owner's return). *Decision:* (1) **A watch rule's finding**
is one per rule and conversation it matches, the conversation its subject, the matched flows its
flows, its numbers the packets sent the ways the rule matched (`MatchFlows` gives each direction),
at least the rule's `MinPackets` (1 if unset); graded as the rule says; `Rule` is its index in
`Config.Watch`. All rules run in one pass. A rule that doesn't parse or uses `finding` is left out
and logged; `CheckWatch` says why, at the token, as the settings pane types it. The `Describe`
summary gives the packets and flows; the pane names the rule from its index. (2) **A sweep finding**
also names its sender's own addresses as MAC entry rows (up to 16), so one without IP traffic is
named by address. (3) **ICMP message, fragment and redirect findings span their messages**: the
counting window (or, for fragments and redirects, the capture) cut to the first and last packets
of the flows that carried them, and a windowed finding's `nWindow` is that span. (4)
**`health.resent` needs an answer**: a way's resent segments count only if the other way sent a
SYN-ACK, an ACK or data. Since the engine counts a SYN sent again with the same ISN as resent
(4f8bfd9), an unanswered SYN flood from one port read as 100 % resent (IoT-23: 4 → 12, now 2;
Neris 75 → 86, now 80); those are `conn.failed`'s and `conn.syn-flood`'s. (5) **A sweep is
counted per minute**: `mac.sweep` holds the engine's `PeakNewTargets` (the most addresses first
asked for within any 60 s) against its threshold, and its "within" seconds threshold is gone: an
average over the sender's first to last message missed a host that swept a /24 in a minute
during 10 minutes of ARP. `Version` 7.
*The price:* (1) a rule matching thousands of conversations gives thousands of findings, of which
1,000 are kept (D25), and a rule whose filter matches only part of a flow's packets counts the
whole direction (filters are per flow, D191(6)); (3) a flow that also carried other ICMP widens
the span, within the window. All rules share the `watch` kind's 1,000 findings, so a broad rule
can push a narrow rule's findings of the same grade out; and a broad rule at the flow cap offers up
to one candidate a conversation, trimmed as they come (D25).

**D190. M3's file ownership and the findings cache (main session, 2026-12-17).**
From the advisor's M3 decisions ahead (PulseMap-notes\advisor-m3-decisions-ahead.md, section 0),
refining D149. *Decision:* (1) Track C owns all of `internal/ui` in M3, the shared files included
(`view.go`, `prefs.go`, the filter bar, the Graph, the Timeline, Flows): track B works outside it.
Track C starts the detection pass where a capture is opened. (2) The engine owns the `Finding`
type, the kind names, the findings store and its cache file in the capture's entry; track D owns
the detectors, the pass, the thresholds and each finding's wording. SPEC §13 follows. (3) `pmgen`'s
manifest lists the findings a generated capture must produce (kind, subject, time); track D says
what it needs, track A writes it. (4) D148(3)'s "detection while indexing" in round M3-A1 means
what D148 records: one pass when indexing ends. *The price:* track C touches files the M2 tracks
shared; the cache file is the engine's, so track D asks track A for a format change.

**D191. Details for findings (the product owner, 2026-12-17).**
Round M3-A5, the owner's calls O1–O8 in the advisor's M3 decisions ahead. *Decision:*
(1) **ARP findings** select the IP endpoint when there is one; the engine also keeps a bounded
list of each ARP finding's frame numbers, so "Export" and "Open in Wireshark" from that finding
include its ARP frames. ARP frames are still never drawn in the panes or counted as records
(D12 stands), and a "Copy Wireshark filter" entry finds them in the capture.
(2) Watch rules save filter text, addresses included, in the roaming settings; the settings pane
says so (amends D120's "a filter isn't kept").
(3) TCP health is one count, "resent or out of order", named for what it counts, so its numbers
differ from Wireshark's; the Flows columns show it for the whole capture only.
(4) Memory while indexing may rise from about 0.9 to about 1.1 GiB at the caps, once the spike
confirms it (amends D75's figure).
(5) Track D proposes the kind names; the product owner sees the list once before they are fixed.
(6) No TCP-flag terms in the filter or watch rules in M3: a filter stays per flow.
(7) **IPv6 neighbour discovery is read too:** the link-layer address options of neighbour
solicitations and advertisements fill the same MAC table and feed the same detectors; those are
IP packets, so their findings select and export their own packets.
(8) "Filter to this finding" also shows other findings of that kind on that host; selecting the
finding stays exact (D108 stands for selections).
*The price:* (1) a capped frame list per ARP finding and a change to export; (7) an ICMPv6 option
parser, fuzzed; more memory at the caps.

**D192. The finding kinds' names, and Graph rings (the product owner, 2026-12-17).**
Round M3-A6. *Decision:* (1) The 46 kind names in 12 families proposed by track D
(PulseMap-notes\M3-contract.md §3.1) are fixed: `scan` (port, sweep, ping, slow, odd-flags, udp),
`conn` (syn-flood, half-open, failed, resets, repeated), `outlier` (fan-out, fan-in), `spike`
(capture, protocol, endpoint, conversation, broadcast), `icmp-msg` (burst, unreachable, redirect,
time-exceeded, router-adv), `beacon` (connection), `pattern` (long-lived, amplification,
dns-volume, dhcp-servers, asymmetric), `header` (odd-address, ip-proto, fragments, ttl), `health`
(resent, zero-window, dup-ack), `mac` (change, two-macs, gratuitous, sweep), `context`
(table-full, gap, one-way, out-of-order, repeats), `watch`. Written `family.kind`; never renamed
once released. (2) The Graph rings a finding's subject only; selecting the finding highlights
everything its flows touch through the selection (D89).

**D193. The update check's window parts (main session, 2026-12-17).**
Track B (M4) builds the update check outside `internal/ui`: the opt-in state, the request and its
answer, as a package with a small API. Track C adds the first-launch question and the notice in
`internal/ui` (D190), after the Findings pane's first version. *The price:* the update check lands
in two steps.

**D194. Frame budgets are checked in a real window (main session, 2026-12-17).**
From #22 and #23: headless frame timings include the image readback and vary up to 2× between
runs on the Intel UHD, so they are a relative measure, used to compare changes. D44's 16.7 ms
budget is checked in a real window in front, by frame interval (#23: net-large 154–162 fps,
net-medium 165 fps on a 165 Hz display, 272548d). The M2 Graph row that fails headless (C22,
"Fail, improved") is accepted on that basis. Frame timings use the high-resolution counter and log
the GPU adapter and power source (docs/lessons.md). *The price:* the budget check needs a window in
front, which a background session can't get (one click by the product owner).

**D195. M2 is done (2026-12-17).** Every acceptance box in #13 holds. *What M2 covered:* the
Matrix, Lanes, Flows and Details panes, each usable from the keyboard, in both themes (#16); one
selection shared by every pane (D89); the filter bar applied off the frame (#10, D90, D135);
export and "Open in Wireshark" (D122, D130–D134, D147); `--at` and `--filter`; Timeline zoom
(D125); subnet folding in the Graph, zooming into what is on screen, opening by hand, IPv6 byte by
byte (#7, D140, D142–D145); right-click menus everywhere and "Exclude from filter" (#19, D141,
D136–D138); pulses finishing their trip at the end (#21, D146); the untrusted-input review (#18,
13 findings fixed and verified; #20). *Where it was checked:* LOCAL and CI on every push (the
gate; CI green on dda50a9 and later); the product owner's hand checks for every pane, the filter,
export, Wireshark, folding, menus, pulses and the export changes (test-results rows, 2026-12-16 and
17); a real window's frame rate (#23, D194). *Reviews:* the untrusted-input review (#18, all fixed,
verified by the advisor); the provisional decisions (round M2-10, D147: 24 confirmed, 4 changes
built in #24); the test-plan audit (PulseMap-notes\M2-test-plan-audit.md: 98 rows, 96 passed, 7
of them with a caveat; C22 accepted by D194; C30 recorded at close by reference). *Caveats kept:*
a few hand checks ran on net-medium where the row says net-large (B34, C19, C42), and the "while
it indexes" parts of B41 and C42 rest on tests, since indexing net-large takes about a second.
*Left out, with where it went:* #31 (a test that can skip in CI) → M3; #6 (drawing past 500
endpoints) → M4.

**D196. The engine–detect contract is agreed (main session, 2026-12-17).**
Tracks A and D agreed PulseMap-notes\M3-contract.md (A's draft, D's changes D1–D7 taken in its
§10, the advisor's review answered in §11), within D148 and D190–D192. Track A records it in SPEC
§2.1 as it lands each step. Points worth naming: an earlier findings list stays served while
detection reruns; a filtered view's `Progress().Done` can turn false again while a `finding` view
waits for findings (amends §2.1's Order rule); `Findings()` returns the list, per-view marks and
state in one call; export doesn't wait for detection; ARP and neighbour-discovery frame lists are
capped at 1,048,576 frames. *The price:* the UI must allow `Done` to go back to false.

**D197. Findings during a rerun, ARP export bounds, no console window, memory at the caps (the
product owner, 2026-12-17).** Round M3-A7. *Decision:* (1) While detection reruns, a `finding`
filter keeps the previous findings, with "updating" shown, until the new ones are ready.
(2) Exporting an ARP finding's frames writes only those inside the window, as every export does.
(3) The released exe is a windowed program (`-H=windowsgui`); started from a terminal it attaches
to that terminal's console (`AttachConsole(ATTACH_PARENT_PROCESS)`) and writes stderr there; from
Explorer or a shortcut it opens no console (SPEC §8). (4) The heap while indexing may peak at about
1.2 GiB at the caps (M3-S1: master already 1.08 GiB; amends D75 and D191(4)); a leaner flow table
is measured later (#32). *The price:* (1) a filter's result can briefly lag a threshold change;
(3) terminal messages print after the prompt, and the exit code needs a waiting start; (4) about
0.3 GiB more than D75 at the caps.

**D198. How the Findings pane looks (the product owner, 2026-12-17).**
Round M3-C1 (track C's mock-ups, PulseMap-notes\m3-findings\). *Decision:* (1) Two lines a
finding: strength, kind, subject and time, then the whole summary; sorting from a footer menu.
(2) In the default layout the Findings pane sits in the right column above Details (60/40); a
saved layout without it gets it at that place (amends D121). (3) Strength is a three-step meter.
(4) The Timeline marks every finding on the overview strip, a mark at each finding's start over
the activity, and the selected finding's span tinted. (5) Findings' colour: coral red (#ff6b6b)
dark, crimson (#c8283c) light. *The price:* 8 findings fit in the right column, against 16 on one
line; Details gets 40 % of its column.

**D199. The update check is `internal/update`, track B's (main session, 2026-12-17).**
`internal/ui` must import it, so track B (M4) owns a new package `internal/update` (SPEC §13),
amending D193's "outside `internal/ui`" to this one package. On the advisor's answer: its own
state file `update.json`, not `settings.json`; it reads only the latest release's `tag_name` and
builds the link itself; refuses redirects off `api.github.com`; stamps the attempt before sending;
never checks a development version; a plain `PulseMap` User-Agent; three calls (`Load`,
`SetChoice`, `Check`). Proxies from the environment only in v1.0 (#33). *The price:* behind a
proxy set only in Windows the check fails silently.

**D200. The MSI is built with WiX 5.0.2, pinned (the product owner, 2026-12-17).**
Round M4-B1. WiX 6 or 7 and later ship under the Open Source Maintenance Fee EULA, which a build
must accept (WiX 7: error WIX7015 otherwise); PulseMap would owe no fee as it stands, but CI would
accept an agreement on the owner's behalf. *Decision:* WiX 5.0.2, MS-RL only, nothing to accept,
pinned in CI; it builds x64 and arm64 MSIs. *The price:* an older major version with fewer fixes;
moving past it reopens this question, with the owner.

**D201. Up to about 1.3 GiB while indexing at the caps (the product owner, 2026-12-17).**
Measured on the real code with every table at its cap (93ea649): the heap peaks at 1,249–1,322 MiB
while indexing, 40 bytes a flow of TCP state freed at the end; about 145 MiB is kept afterwards.
*Decision:* accepted, up to about 1.3 GiB (amends D197(4)). *The price:* about 0.1 GiB more than
D197 at the caps; #32 may win some back.

**D202. The installer's publisher and scope (the product owner, 2026-12-17).**
Round M4-B2. *Decision:* (1) The publisher is "GamehunterKaan" in the MSI's Manufacturer and in
winget, so the winget package id is `GamehunterKaan.PulseMap`. (2) The MSI installs per machine,
into Program Files and on the system PATH; people without admin rights use the zip. *The price:*
(1) can't easily change after the first published MSI; (2) one admin prompt at install, naming an
unknown publisher while the MSI is unsigned, and the scope can't change after 1.0.0 (Windows
Installer doesn't upgrade across install contexts).

**D170. The Findings pane's own calls (track C, the session, 2026-12-17; confirmed in D211).**
*Decision:* (1) A saved layout from before Findings gets it above Details (60/40) when Details is
open alone in its stack, otherwise as a new right column at a quarter of the width; nothing else
in the layout moves. (2) The Graph rings both ends of a conversation or flow subject; a folded
node takes its strongest member's grade; context findings ring and mark nothing. (3) The
toolbar wraps rather than clipping or hiding controls: at 1280 px it takes three lines and about
5 rows show; at 01's 1920×1116 the toolbar takes two and 8 rows show, as D198 priced. (4) Every
control is a command; the search field is Ctrl+Shift+F (Ctrl+F stays the filter bar's). (5) The
Timeline marks are worked out once per list, range and width, one mark per pixel column: in a
spike (spikes/m3c, i7-13620H on AC power, headless CPU frame on net-medium at 1920×1116) 10,000
findings cost 5.9 ms a frame drawn every frame and 2.9–3.3 ms cached, against 2.2 ms for 40;
with the window moving every frame, 4.5 ms against 3.5 ms. It measured the CPU side only, not
the GPU's. *The price:* (3) fewer rows in a narrow window;
(5) marks closer than a pixel merge.

**D203. Rings and Timeline marks follow the Findings pane's choices (the product owner, 2026-12-17).**
Round M3-C2. *Decision:* the Graph's rings and the Timeline's finding marks show only findings the
Findings pane's Strength and Kinds choices let through, so hiding a noisy kind also clears its rings
and marks (search and the two toggles narrow the list only). *The price:* a hidden kind's subject
loses its ring until the kind is shown again.

**D204. The update check uses Windows' fixed proxy and proxy script, not auto-detect (the product
owner, 2026-12-17).** Round M4-B3 (#33). *Decision:* after `HTTPS_PROXY`, the update check uses
the proxy script (PAC) URL and the fixed proxy set in Windows, through WinHTTP's lookup; Windows'
automatic proxy detection (WPAD) is not used in v1.0. *The price:* fetching a configured proxy
script is one more request, to the server the admin set; networks that rely on automatic detection
alone still fail the check silently.

**D205. D152(5), D184 and D185 confirmed; the logo accepted (the product owner, 2026-12-17).**
The review of the unattended window's provisional calls. *Decision:* (1) D184's tuned defaults
stand: tunnels are not unusual protocols, long-lived needs an hour, TTL changes ignore NAT-style
mixes of 64 and 128; (2) D185 stands: one watch finding per rule and conversation, 1,000 shared,
resent needs the other side's answer, sweeps counted per minute; (3) D152(5) stands: when the
temp folder is unusable too, the index stays in memory and the bar says so; (4) the generated
icon sheet (#37) is accepted and goes on master. *The price:* as each entry states; #40's Flows
columns stay open.

**D206. The Flows table scrolls sideways (the product owner, 2026-12-17).** #40: the columns end
at 1,116 dp and the default Flows pane at 1280 px is about 960 px wide, so first seen and duration
can't be reached today, and the three TCP-health columns (D148(2), D191(3)) would add about 240 dp.
*Decision:* the table scrolls sideways (Shift+wheel, a horizontal scroll bar, the header moving
with the cells); the health columns go right after B→A, nearest the counts. (Corrected the same
day, from track C's D171: B→A ends at 924 dp and the default pane shows about 950, so the health
columns too need a sideways scroll at the default size; fitting them would take A and B down to
about 73 dp each.) Narrowing A and B alone can't fit (they would be about 55 dp, an IPv4 address and
port needs about 150), and choosing columns is left for later. *The price:* the health columns, first
seen and duration need a sideways scroll at the default size; one more scroll bar to draw and test.

**D171. The Flows health columns' cells (track C, the session, 2026-12-17; confirmed in D211).** D206 placed three
TCP-health columns after B→A. *Decision:* (1) Their headers are the kinds' titles, "Resent or out
of order", "Zero windows" and "Duplicate ACKs" (D191(3): named for what they count). (2) A cell
is the flow's count over the whole capture, both ways summed, with "+" when a way saturated at
65,535; blank for other protocols and until indexing has ended. (3) When detect.HealthReliable is
false, TCP cells say "—" and the footer says why; they sort as 0, and Copy leaves them empty. (4)
The counts and that judgement are taken once when the capture changes, not per cell; an order by
a health column made before them is redone when they come. (5) Copy writes the three columns in
table order. *Measured:* the columns before them end at 924 dp and the default Flows pane at
1280 px shows 950, so they start out of view; D206's "show without scrolling at the default size"
would need A and B at about 73 dp each with these headers (about 140 with 80 dp headers), so it
doesn't hold: raised with the main session.

**D172. The detection settings pane's shape (track C, the session, provisional (session),
2026-12-17; (1) changed and (2) confirmed in D207, the rest confirmed in D211).** D148(5) asked for the detector settings; S2 and S3 settled the file and the rerun.
*Decision:* (1) It is a pane kind of its own, "Detection settings", in no default layout and
never placed by an old layout file; "Show Detection settings pane" and the Kinds menu's last
entry open it, as a tab in the Graph's stack (the widest; else beside Findings or Details). (2)
Kinds are grouped under their family's title; each has a box, title and help, and its thresholds
fold out under a "Thresholds" button that counts the changed ones. (3) A threshold field keeps
an out-of-range or empty value to its range or default and says so; "Reset" and "· default n"
show when changed; "Reset all to defaults" clears every override but the watch rules. (4)
Narrower than 460 dp a threshold takes two lines. (5) The pane scrolls by whole rows, so no text
is cut by its edge. (6) A press on a pane's own field gives it the caret; any other press in a
pane takes the caret out of every field (before, every press in a pane cleared it, so a click
couldn't put it in the Findings search field). (8) The keyboard (D42, D43, the main session): the
pane keeps its own Tab order, as Gio moves focus on Tab only in a real window and only among
what was drawn that frame, and this pane draws whole rows only. (9) Warnings wrap, never "…"
(the main session): what the user must act on is shown whole. An empty filter is a rule not yet written, no
fault; a new rule is "Rule n", the least n free. (7) The watch rules sit under the
Watch rule kind, in the order kept; a broken rule is kept and saved (T4) and says it is left
out; new rules, from "Add rule" or "Save filter as watch rule", are named "Rule n", strength
medium, their name selected to type over. *Provisional:* where it opens and
folded-or-open go to the product owner as pictures, in
`PulseMap-notes\m3-findings\settings\` (beside Findings or beside the Graph, folded or all open,
both themes); the recommendation is beside the Graph, folded.

**D207. Detection settings opens tabbed with Findings; thresholds fold (the product owner,
2026-12-18).** Round M3-C3 on D172's pictures. *Decision:* (1) changed: "Show Detection settings
pane" and the Kinds menu's "Detection settings…" open it as a tab in Findings' stack, tabbed
together with Findings (else beside Details, else in the Graph's stack), not in the Graph's stack;
still by hand only. (2) confirmed: each kind's thresholds fold under a "Thresholds" button that
counts the changed ones. *The price:* in the default layout the pane is about 320 px wide, so help
sentences shorten with "…" and each threshold takes two lines (D172(4)), and Findings is hidden
while the settings tab is in front.

**D208. Three false alarms from the owner's own captures removed (the product owner, 2026-12-18;
(2) changed in D209).**
Round M3-D3, from track D's false-alarm run on the owner's LAN and VM captures (test-results,
bfb2185, d456780). *Decision:* (1) `beacon.connection` skips multicast and broadcast destinations
(SSDP every 2 minutes was a beacon: 3 findings); (2) `outlier.fan-out` and `outlier.fan-in` skip an
endpoint in nearly every conversation, usually the capturing host (1 finding); (3) a
`spike.endpoint` is folded into the `spike.conversation` that carries the endpoint's peak (29 of 31
were repeats). Track D sets the thresholds and records them in SPEC §2.2. *The price:* a beacon to a
multicast group, and fan-out by the capturing host itself, are no longer reported; an endpoint's
spike made by one conversation shows only as that conversation's.

**D209. Fan-out by the capture's own host kept; resets and mDNS narrowed; TTL unchanged (the
product owner, 2026-12-18).** Round M3-D4, from track D's spikes on the owner's LAN and the four
public captures (PulseMap-notes\fa\de). *Decision:* (1) changes D208(2): fan-out and fan-in by an
endpoint in nearly every conversation are kept, their sentence names it "the capture's own host"
and they are graded low; skipping them would lose Neris' bot (2,204 peers, about 460 an hour,
against the owner's desktop's 300); (2) `conn.resets` counts only resets the service sends (owner's
LAN 13 → 1, Neris 7 → 0, MAWI 144 → about 37, CTU-13 #42 442 → about 151); (3) mDNS (UDP 5353)
is no longer a DNS port for `pattern.dns-volume` (owner's LAN 4 → 1; public captures unchanged);
(4) `header.ttl` unchanged: the owner's four are real 11–14 hop changes and the public captures
give no gap for a threshold. *The price:* a capture taken on an infected host shows its fan-out
only as a low finding; a client's resets are never findings; mDNS floods aren't DNS-volume
findings.

**D210. How the update question and notice look (the product owner, 2026-12-18).** Round M3-C4,
track C's proposal for D19 and D193. *Decision:* (1) the first-launch question is a strip along the
window's top, not a dialog, so a capture opened from Explorer shows at once: "Check GitHub once a
day for a newer PulseMap? It sends nothing about you or your captures.", [Check daily] and [No
thanks]; unanswered, it asks again next launch; (2) the command "Check for updates daily", ticked
when on, changes the answer (D19's "changeable in settings"); (3) the notice is the same strip,
"PulseMap <version> is out.", with [Open release page], opening in the default browser the link
`internal/update` builds from a checked `v` and three numbers tag, and [Dismiss], hiding it until
a newer version; (4) the strip pushes the panes down while shown, and every pane keeps its place.
*The price:* PulseMap's first call that opens a browser; the strip takes a row while it shows.

**D211. M3's provisional decisions reviewed (the product owner, 2026-12-18).** Round M3-R1 at
M3's close, every one confirmed as built: D150 and D151 (the engine's header byte, repeats, and
`finding context` as an error), D180–D183 (how detection reads flows, ICMP and fragments, bounds,
the MAC kinds; D183(4) was already changed by D185(5)), D170 (the Findings pane's own calls),
D171 (the Flows health cells) and D172(3)–(9) (Detection settings' fields, scrolling, keyboard and
warnings). M4's provisional entries (D160, D162, D163, D165, D167) wait for M4's close. *The
price:* none beyond each entry's own.

**D212. M3 is done (2026-12-18).** Every acceptance box in #25 holds. *What M3 covered:* the
engine's per-flow facts, per-packet TCP flags, TCP-health counts, MAC and ARP tables, the findings
cache and the `finding` filter keyword (#26, D150–D152, D196); detection in `internal/detect`, 46
kinds in 12 families plus watch rules, each with a positive and a near miss on `pmgen` case
captures held strictly by `TestCases` (21 families; #27, D180–D185, D192, D203, D208, D209); the
Findings pane with search, strength, kinds, sorting and both toggles, Graph rings and Timeline
marks, finding commands and menus (D191), Detection settings tabbed with Findings with thresholds
and watch rules (D172, D207), the Flows health columns and sideways scroll (D171, D206), the
update question and notice (D210), all from the keyboard in both themes (#28, D170, D198);
uncached opens through a delete-on-close temp file (D152). *Where it was checked:* LOCAL and CI on
every push (CI green on c640da0); `TestFindingsWalkthrough` and `TestFilterRefitsGraph` on Neris;
PNGs of every new view in both themes reviewed by the main session (PulseMap-notes\m3-findings);
the product owner's real-window minute on Neris (passes after #41, test-results 2026-12-18).
*Spikes within budget:* M3-S1, M3-S3, E4 and the watch-rule run at the table caps (2ae24b6,
c640da0: ten broad rules add 0.9 s at the flow cap, peak 952 MiB) and CTU-13 #42 (683 MiB peak,
D152), all under D201's 1.3 GiB. *False alarms:* four public captures and the owner's LAN and VM
captures (owner's LAN 161 → 115, VMs 1 → 0, Neris 213 → 204 keeping the bot; D184, D208, D209).
*Reviews:* the provisional decisions (round M3-R1, D211: all confirmed; earlier D205, D207); the
test-plan audit at close (every cited test on master and passing; four gaps run and logged:
the Neris walkthrough, TestClearIndexCache ×100, watch rules at the caps, #31 made deterministic).
*Caveats kept:* twice a commit reached master with its gate failing (1113185, 03bb51b), fixed
within minutes; every track now pushes only through the unpiped gate chain. *Left out, with where
it went:* the filter cheat sheet (#42), the Graph legend over nodes at middle sizes (#43), #6 and
the M4 decisions (D160–D167) → M4.

**D213. M4's scope and tracks (the product owner, 2026-12-18).** Round M4-P1. *Decision:* (1) M4
adds #35 (every DLL PulseMap loads by name from System32 only), #34 (the render checks passing on
arm64), #42 (a filter cheat sheet), #43 (the Graph legend clear of nodes) and #32 (a leaner flow
table measured, landed only if it saves enough to matter); #6 stays "if time allows". (2) The
manual visual pass becomes an automated one: a PNG of every pane and menu in both themes, reviewed
by the main session, plus the product owner's one-minute look on the release candidate. (3) The
cheat sheet opens as a popup from a "?" button at the filter field's right end, from F1 while the
field has the caret, and from a "Filter cheat sheet" command; it lists the keywords (`host`, `net`,
`port`, `proto`, `finding`, `and`, `or`, `not`, parentheses) with examples. (Corrected when built,
f924744: the grammar has no `proto`; the sheet lists the protocol words `tcp`, `udp`, `icmp`, `ip`
and `ip6`.) (4) Tracks by
directory: B, release (`cmd/pulsemap`, `.github`, `scripts`, README; D160–D169); C, the window
(`internal/ui` but the Graph's drawing files; D230–D239); D, Graph drawing (`internal/ui/graph*.go`
and its spikes, for M4 only; D240–D249); A, the engine (D220–D229). The main session continues
from D214, below D220, then from D250. *The price:* two tracks write in `internal/ui`, kept apart
by file; the visual pass rests on headless renders and one minute in a real window.

**D214. The Graph fits its drawing beside the legend (the product owner, 2026-12-18).** Round
M4-D1 on #43: track D's sweep found the legend over a node at 43 pane sizes. *Decision:* (1) the
fitted view lays the nodes out in the pane minus the legend's corner, a strip beside it or a band
above it, whichever leaves the larger drawing; the legend stays bottom left (D72); (2) "never
covers" holds for the fitted view only: once the user pans or zooms, nodes may pass under it, as
edges do. *The price:* the drawing is somewhat smaller at middle pane sizes.

**D230. DLLs from System32 only, through x/sys (the main session, 2026-12-18).** #35: Go's
`syscall.NewLazyDLL` searches the exe's folder first, and `dwmapi.dll` is not a KnownDLL, so a
`dwmapi.dll` planted beside the exe was loaded (`TestDLLsFromSystem32` showed it before the fix).
*Decision:* every DLL loaded by name goes through `golang.org/x/sys/windows.NewLazySystemDLL`;
x/sys becomes a direct requirement (it was already in the build through Gio: no new module, no
runtime requirement, D13). internal/update's WinHTTP load, `LoadLibraryExW` with
`LOAD_LIBRARY_SEARCH_SYSTEM32`, is the one other way. A gate step refuses any other load by name
outside tests (wording agreed with track B, whose file gate.ps1 is). main's first call,
`ui.RestrictDLLSearch`, is `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, for loads by
bare name with default flags in libraries; Gio's libEGL load passes its own flags, so track B builds
with `noopengl` (lesson 143511a). *The price:* one more direct module line in go.mod.

**D215. #47 joins M4 (the product owner, 2026-12-18).** Track A's #32 run (69b385f) found the
indexing peak at the caps set by three per-flow slices growing by append (about 890 MB allocated
for 225 MB kept), not by the flow map. *Decision:* #47, measuring slices sized or grown without
both copies live, is in M4 for track A, under the same bar as #32 (at least 64 MiB off the median
peak at the caps, at most 3 % slower), landed only if it clears it. *The price:* none to the
release; the peak already sits under D201's 1.3 GiB.

**D216. One time format per capture (the product owner, 2026-12-18; round M4-T1).** The M4
visual pass found times past an hour mixing two formats in one line ("4:03.555 / 4:45:06": four
minutes beside four hours, and "First seen 27:45.232" beside "Last seen 4:44:49"), because each
offset chose its format from its own size (D121(1)). *Decision:* the capture's length chooses
the format for all its offsets: under an hour m:ss.mmm as before; an hour or longer, every
offset is h:mm:ss.mmm ("0:04:03.555 / 4:45:06.000") in the bar, the Timeline's axis, Details
and hover text. The bar's time no longer changes width as the playhead crosses an hour.
Amends D121(1). *The price:* long captures show a leading "0:" and milliseconds where they
were dropped.

**D231. The Graph's pixels are compared on x64 only (the advisor, 2026-12-18; the product owner's
go-ahead).** #34: on arm64 every render picture with the Graph laid out on a capture differed from
x64's references by 20,000 to 145,000 pixels (max 232 to 255 of 255), the nodes placed elsewhere;
pictures without it differed by at most 8 of 255 at edges, under checkRender's rule. References
made on x64 with `GOAMD64=v3` (fused multiply-adds) matched arm64 no better, nor did removing
`math.Hypot` (assembly on amd64) from the force layout: arm64's compiler fuses other expressions,
and the layout's thousands of steps magnify the difference (probe runs 50255267723,
50256400491). *Decision:* one comparison rule and one set of references on both architectures
(more than 24 of 255 in a channel is a bad pixel, at most 0.5 % of them). A picture with the Graph
laid out on a capture is marked at its call site (`checkGraphRender`): drawn everywhere, compared
on amd64 only. The Graph's property tests run on both. An unmarked picture that fails on arm64 is
a failure, never a reason to mark it. The arm64 CI job runs the full gate, `-NoUiTests` gone.
*The price:* the arm64 job no longer proves the Graph's pixels, and one capture lays out
differently on arm64 and x64 (each is still deterministic on its own).

**D217. The Graph's node limit stays 500 until moving frames are faster (the product owner,
2026-12-18; round M4-G1).** #6's first landing (5d6bb1c, spike S13b) made still frames cheap
(1,797 nodes: 77–85 → 11–15 ms headless on the RTX 5070), but frames where the nodes move (pan,
zoom, settling) now set the limit (777 nodes 22–23 ms, 1,797 nodes 39–40 ms). *Decision:* N
stays 500 (D44) while track D cuts the moving frames (a pan replays the kept layers under an
offset; then zoom and the label checks). N is raised afterwards to the largest value whose moving
frames fit the frame budget on the weaker GPU (the Intel UHD) as well as the RTX 5070, measured
headless and then checked in a real window (D194). *The price:* captures with more than 500
endpoints keep folding at today's level until then.

**D232. The visual pass's colour and layout fixes (track C, 2026-12-18; the main session
approved each).** #48, from the M4 visual pass. *Decision:* (1) Text in the warm accent is drawn
opaque in a warm text colour (dark #ffb547, light #9a3d00), at least 4.5:1 on the background, the
surface and both selection tints (`TestWarmTextContrast`). (2) The selection's tints are set per
theme, since Gio blends in linear light: Tint and TintStrong are #ffb547 at 0x0c and 0x1c in dark,
#d55e00 at 0x30 and 0x60 in light. (3) The Timeline draws a selected finding's span under the
bars, which keep their colour. (4) A table column whose header can't be drawn shows no cells.
(5) A finding's subject is never shortened while its kind can give way; its start moves to the
summary's line. (6) The bar's status gives way in words, never in numbers: the file name, then
short units ("490 pkts · 40 endpts · 169 convs"). (7) Lanes' bars are drawn opaque, already
blended over their lane, so the GPU backend can't change their colour (#50). *The price:*
light's tints are four times dark's alpha for the same look, and the render references were
redrawn.

**D240. The selected endpoint keeps its label, across edges if need be (the product owner,
2026-12-18; amends D78).** The M4 visual pass found the selected Fan-in endpoint on net-small
without a label, and a neighbour's label beside it reading as its name (#49). Edges, not other
labels, left it no room: it was labelled at 27 of 39 Graph sizes, and at 10 another label sat
where its own would go. Options measured (spike `spikes/m4-graph/zz_sel_test.go.txt`): A, its
label may cross edges on a plate of the background colour (37 of 39, none misread); B, also above
or below it (no gain); C, where it gets no label, no other label takes its two places (27 of 39, 2
misread); A + C (37 of 39, none misread, and the default layout, where nodes block it, shows no
neighbour's label beside it). *Decision:* A + C, for the one selected endpoint (a selection of
several, or a folded node, keeps D78's rule). *The price:* its label hides the edges under it,
and where it can't be placed a neighbour may lose its label. *Extended (main session, 2026-12-18, after the RC
visual pass):* with C alone, nodes beside the hub left Fan-in's 10.0.0.11 unlabelled at
1280×800, and its neighbours lost theirs, so the busiest corner had no names. Where both its
places beside it are blocked, its label also tries above, below and the four diagonals, on its
plate, still clear of nodes, rings and other labels. Only if all eight fail do its places beside
it stay empty.

**D218. Work past v1.0 goes to an "After v1.0" milestone (the product owner, 2026-12-18; round
M4-M1).** Every issue sits in a milestone (product owner, 2026-12-11), and #51 (raising the
Graph's node limit) is the first deferred past the release. *Decision:* a GitHub milestone
"After v1.0", with no date, holds work deferred past v1.0; it is planned into numbered milestones
when work resumes after the release. *The price:* none.

**D219. File associations for .pcap and .pcapng (the product owner, 2026-12-18; round M4-F1).**
Raised by the product owner at the release candidate's look, in M4. Amends D163(1)'s "no file
association". *Decision:* (1) Only `.pcap` and `.pcapng`; `.cap` is left out (Microsoft Network
Monitor uses it for a format PulseMap can't read). (2) The MSI registers a PulseMap ProgID
(`"<install>\pulsemap.exe" "%1"`, the app's icon) and adds it to both extensions'
`OpenWithProgids`, plus the application's `SupportedTypes` and a `RegisteredApplications` entry, so
PulseMap shows under right-click → Open with. It does not write the extensions' own handler:
whatever opens them now (on the product owner's machine, Wireshark, through the machine-wide class
registration with no user choice) keeps doing so. Uninstalling removes every entry; the installer
test checks them after install and their absence after uninstall. (3) Windows lets only the user
set a default (the per-user choice is protected), so PulseMap gets a command, "Make PulseMap the
default for captures", in the command list and in Settings, opening Windows' Default apps page at
PulseMap's entry (`ms-settings:defaultapps?registeredAppMachine=PulseMap`, or the Default apps page
where that link isn't supported). No installer page (it would need WiX's UI extension, and quiet
and winget installs never show one). *The price:* PulseMap becomes the default only when the user
picks it; the zip build registers nothing.

**D250. PulseMap takes .pcap and .pcapng only when no program has them (the product owner,
2026-12-18; round M4-F2).** Amends D219(2), which never wrote the extensions' handler. *Decision:*
at install, where neither `HKLM\Software\Classes` nor `HKCU\Software\Classes` gives `.pcap`
(or `.pcapng`) a handler, the MSI makes PulseMap's ProgID that extension's handler; where one
exists (Wireshark's, or any other), it is left as it is. A user's own choice in Windows' picker
outranks either. Uninstalling removes the handler only while it is still PulseMap's: a program
installed after PulseMap that took the extension keeps it. The installer test covers all three
cases: no handler (PulseMap takes it, and uninstall gives it back to none), an existing handler
(unchanged), and a handler set after install (kept through uninstall). *The price:* on a machine
with no other capture tool, PulseMap opens captures on a double-click without asking.

**D251. CI is the gate; no local gate before a push (the product owner, 2026-12-18).** The local
gate took about 5 minutes, CI ran the same steps again on every push, and with four tracks pushing,
a push was rejected up to six times while its gate ran (#52). *Decision:* nobody runs
`scripts/gate.ps1` before pushing. Push with `git pull --rebase && git push`; CI runs the gate on
every push (Windows x64, Windows arm64, Linux). The session that pushed watches its run in the
background and, if it goes red, fixes master before any other work. Local runs of one package's
tests while working stay as useful as before. Amends CLAUDE.md's gate rule (D26). *The price:*
master can be red for the length of a CI run plus the fix; a red master is everyone's first job.
*Refined the same day (the product owner):* nobody waits for a CI run either. Push, start the watch
in the background and carry on with the next work; act only when the run fails.

**D241. A render picture may differ by 100 pixels, not 0.5 % (track D, 2026-12-18; the main
session approved).** D231's rule allowed 0.5 % bad pixels (3,200 at 1000×640, 5,120 at
1280×800). Three changes passed inside it without a redraw: the bar's status (3fec05a, about 1,100
px in every graph_*), labels kept off finding rings (8cce208, 193–415 px) and D240's plate
(396–995 px). Measured (2fc438e, 21bbf14): on this machine the RTX 5070 twice, the Intel UHD and
WARP drew every picture within 3 px of each other; CI's run 50295927206 found 0 bad pixels in all
78 x64 pictures and in the 20 arm64 compares. *Decision:* a picture may have at most 100 bad
pixels (more than 24 of 255 in a channel, as before): about four times the largest count seen,
with a floor of 100. `checkRender` logs each picture's count. Every graph_* and details_endpoint
reference was redrawn first (cd8f7a8). *The price:* a change that moves a few hundred pixels needs
its references redrawn in the same commit, and a renderer that draws further off will fail
where it passed.

**D242. CI splits the Windows gate and fuzzes once (track D, 2026-12-18; the product owner
approved).** Since D251 CI is the gate, and a run took 11.5 minutes on Windows x64 (run
50295134305): vet 22 s, `-race` on every package but internal/ui 90 s, internal/ui under `-race`
411 s (48 s without it, here), the fuzz smoke 110 s (12 targets one after another, in all three
jobs), the checks and builds 10 s. Arm64 and Linux took about 3.5 minutes. *Decision:*
(1) `gate.ps1 -Part main` races every package but internal/ui and runs internal/ui without
`-race`, comparing its pictures (D231). (2) `-Part ui-race`, a job of its own at the same time,
runs internal/ui under `-race` and skips the tests that only draw pictures or sweep sizes
(`TestRender*`, `TestVisualPass`, `*SmallSizes` and five Graph and Flows pixel loops: 41 of 214
tests, 80 % of the time). Indexing, the layout worker, export and the other concurrency tests stay
under `-race`. (3) The fuzz smoke runs every target at once, and only on arm64 (Windows, so
internal/update's targets run too); x64 and Linux pass `-NoFuzz`. (4) `-Part all`, the
default, is still the whole gate in one command. *The price:* the picture tests no longer run
under `-race`, and a fuzz target that fails only on x64 or Linux is found by the weekly fuzz
rather than on the push. *Measured:* 3d61faa's run took 3 m 18 s and 97d950a's 3 m 7 s, all jobs
green, against 12 to 14 minutes before the split; the whole gate in one command takes 1 m 50 s
here. *Added (the product owner, the same day):* a push or pull request
that changes only `**/*.md`, `docs/**` or LICENSE starts no CI run (`paths-ignore`); no gate step
or test reads them (only packaging, in release.yml, copies LICENSE and README.md).

**D252. M4's provisional decisions reviewed (the product owner, 2026-12-18).** Round M4-R2, five
items, each recommended by the advisor. *Decision:* (1) D160 confirmed: a log per run, and the
crash dialog from an idle monitor process (about 8 MB, visible in Task Manager). (2) D162
confirmed: the update check as built, off until the first-run answer, at most daily.
(3) D163 confirmed, with its "no file association" read as amended by D219 (Open with) and D250
(the handler only where none is set); the upgrade or uninstall with PulseMap open, which leaves
the open copy running the old version until it is closed, is accepted. (4) D165 confirmed: the
proxy order, no Windows sign-in, up to 15 s before a failing check gives up. (5) D167 confirmed:
the icon generator and the committed resource objects. *The price:* as each entry states.

**D253. `pulsemap --version` (the product owner, 2026-12-20).** *Decision:* `pulsemap --version`
prints `pulsemap <version>` on stdout and exits 0 without opening the window; the windowed exe
attaches stdout to the starting terminal's console as D197(3) does stderr, keeping a redirected
one. *Why:* winget's moderators clear Validation-Executable-Error by running the package's exe with
`--version` (microsoft/winget-pkgs#511472, held on that label), and it is the usual way to ask a
command-line program its version. *The price:* one more flag; it ships with the next release, so
1.0.0's winget submission doesn't have it.

**D254. M4 is done; v1.0.0 is released (the product owner, 2026-12-20).** Every acceptance box in
#29 holds but winget, which the product owner moved to After v1.0 (#63): its pull request
(microsoft/winget-pkgs#511472) waits for Microsoft's moderators. *What M4 covered:* logs and the
crash dialog (D18), the opt-in update check (D19, D199, D210), the MSI and zip for x64 and arm64 and
the winget manifest from the release workflow on a version tag (#30, D169, D219, D250, D260, D261),
arm64 builds and render checks (D231), the logo and icon (#37), every DLL from System32 (#35, D168,
D230), the filter cheat sheet (#42), the Graph legend (#43, D214), per-flow slices without double
copies (#47, D215), cheaper Graph drawing (#6, D217), README screenshots, and a CI split to about 3
minutes with docs-only pushes skipped (D241, D242, D251). *Where it was checked:* LOCAL and CI on
every push; the release run 50492325883 on v1.0.0 (2323ff8), including install, upgrade and
uninstall of both MSIs; the 1-hour fuzz of all 12 targets; the final visual pass of every pane and
menu in both themes on 1b5241e, reviewed by the main session; the product owner's release minute
(#52's double-click, Open with, the icon, the crash box, no console). *Reviews:* the provisional
decisions (round M4-R2, D252: all confirmed); the test-plan audit at close (gaps run and logged: the
release minute, the long fuzz, `winget validate`, `package.ps1` locally). *Released:* v1.0.0,
published 2026-12-19; v1.0.1 adds `pulsemap --version` (D253).

**D260. No OpenWithProgids entry: an existing handler keeps the double-click (track B, 2026-12-18).**
Amends D219(2) and D250, after #52 failed the product owner's look: with the d44eb6f MSI,
double-clicking a `.pcapng` opened PulseMap, not Wireshark, though Wireshark's ProgID was still the
extension's default and no user choice existed. *Measured* (spike `spikes/assoc`, runs 50304792770
and 50305938327, Windows Server 2025 x64 and Windows 11 26200 arm64, `AssocQueryStringW` and
`SHAssocEnumHandlers`): with no user choice, Windows records the first default it resolves for an
extension (in HKCU `FileExts\<ext>\OpenWithProgids`) and resolves the extension only while that is
the one handler it knows. A second handler arriving later, as a ProgID in the extension's
`OpenWithProgids` or as a changed default, leaves the extension undecided, and the shell then
opened PulseMap. Of D219's four registrations, only the `OpenWithProgids` entry did it; rewriting
the other handler's keys or their last-write times changes nothing. `Capabilities` with
`RegisteredApplications` alone list PulseMap among Open with's recommended apps and keep it on the
Default apps page. *Decision:* (1) the MSI no longer writes PulseMap into the extensions'
`OpenWithProgids`; the ProgID, `Applications\pulsemap.exe`, `Capabilities` and
`RegisteredApplications` stay. (2) An upgrade from a build that wrote the entry removes it, so such
a machine's handler opens its files again. (3) D250's taking of an extension with no handler works
only on an extension Windows has never resolved: where it has recorded a handler before, PulseMap
as the new default leaves the extension undecided, and the user's pick in Windows' dialog decides.
(4) `test-msi.ps1` checks what Windows resolves and what Open with recommends, not only the keys
(`scripts/assoc-query.ps1`), and with the release workflow's `previous-run` input it upgrades an
older build's MSI first. *The price:* PulseMap doesn't appear in an extension's own
`OpenWithProgids`; where a handler was recorded before, D250's take shows Windows' dialog instead; where PulseMap took an extension that had no key, uninstall leaves that key empty, with no Windows Installer value under it to remove it with (it resolves as no key does, and the test accepts it empty).

**D261. An uninstall with PulseMap open may leave its exe until the next restart (track B, 2026-12-19).**
Amends D163(5)'s "finishes without a reboot (exit 0)". The v1.0.0 release run 50491134885 failed in
the arm64 MSI test, twice: Windows Installer didn't move the open `pulsemap.exe` aside, as in every
earlier run, but left it in place, scheduled its deletion for the next restart ("Info 1903") and
exited 3010. A restart was pending at the uninstall (`MsiSystemRebootPending = 1`) there and in the
green dry run 50307722867 alike, on the same runner image; the cause wasn't found. *Decision:* (1)
this is Windows Installer's own behaviour and is accepted: uninstalling with PulseMap open may leave
`pulsemap.exe` (and its folder) until the next restart; everything else is gone. (2) `test-msi.ps1` accepts 3010 for that
uninstall only, and only when nothing but `pulsemap.exe` is left in PulseMap's folder and
PendingFileRenameOperations names it; 3010 fails every other step. *The price:* on such a machine
PulseMap's folder outlives the uninstall until the restart.

**D280. An IP length of 0 is the length on the wire; ECE and CWR don't make a kind of packet (track A,
2026-12-22).** *Decision:* (1) An IPv4 total length of 0, which a capture made on the sending
machine holds for segments its network card will cut (TSO, LSO), means what the frame had on the
wire after its link layer, as tshark reads it, whole or snapped; it was counted as a bad IP header
(#64). An IPv6 payload length of 0 means the same (it gave the bytes captured, too few in a snapped
capture). A total length of 1 to 19 is still a bad header. (2) The per-flow facts leave ECE and CWR
out: a pure ACK carrying them is an ACK alone, and a packet with only them has no flags (#94). A
`Packet`'s `TCPFlags` keeps them. (3) Both change what a cached index holds, so its format version
is 10: each capture is indexed once more when it next opens.

**D281. A pcapng section keeps at most 65,536 interfaces (track A, 2026-12-22).** Each kept
interface costs 40 bytes, so a 381 MB file of nothing but interface blocks took 2.3 GB (#94).
*Decision:* 65,536 a section, as many as the obsolete Packet Block's 16-bit number can name. An
interface block past it is skipped as damaged, as is a packet naming that interface, so after 64 in a row the
rest of the file counts as damaged, which the statistics show. *The price:* a real capture with more
interfaces in one section would lose the later ones' packets; none is known.

**D282. A packet at the last nanosecond an `int64` holds has a bad timestamp (track A, 2026-12-22).** Windows are
half-open, and an `int64` can't hold the end just past its own last value: the span's end wrapped to
a negative number and every query came back empty (#94). *Decision:* the pcapng reader counts that
one value as a bad timestamp. Holding the end at the last value instead would have left the packet
outside every window and made the cached index refuse itself.

**D290. A SYN's own data or FIN doesn't complete its connection (track B, 2026-12-22).** Settles
D180(3)'s "goes on after the SYN" for #68, inside `internal/detect`, so cached indexes stay as they
are. *Decision:* an opener went on if it sent a pure ACK, or data or FIN in more packets than its
SYNs and RSTs. The engine's SYN and RST counts stop at 255: past that only a pure ACK counts.
*The price:* a port pair reused 255 times or more without one pure ACK from the opener would read
as not completed; a handshake's third packet is one.

**D291. Findings about one subject are joined before a kind's lightest are dropped (track B,
2026-12-22).** Amends D180(7) for #72. *Decision:* when a kind passes 4,000 findings while a pass
runs, those with one identity are joined first, so one host failing on thousands of ports holds one
place, not all 1,000. *The price:* D180(7)'s remains only once 1,000 distinct subjects are kept: a
lighter finding about one of them is then counted as omitted, not joined.

**D292. What a finding's sentence is about (track B, 2026-12-22).** From #95's low items.
*Decision:* (1) a finding of one conversation keeps which end opened its flows as a number of its
own, so two hosts scanning each other, joined into one finding, name the one whose scan the numbers
are; (2) `conn.repeated` gives its busiest window's count with that window's length, as scans do,
not the length from the first window to the last; (3) a spike judged by the fixed threshold says the
endpoint or conversation was active too briefly for a relative one, not that there were too few
endpoints; (4) a UDP packet is a later fragment only when the engine saw its flow carry one, so
ordinary UDP from port 0 to port 0 isn't (amends D181(4)). *The price:* (4) a UDP flow of port 0
holding both counts them all as fragments.

**D293. A side that sent a SYN-ACK and went on was reached, not the opener (the product owner,
2026-12-22).** Amends D180(1); from #95. A capture of the server's side alone made the server a port
scanner of its client. *Decision:* with no SYN seen, a side that sent a SYN-ACK and then an ACK, data
or FIN accepted the connection, so the other side opened it. One that sent only bare SYN-ACKs keeps
D180(1)'s rule: that is how a SYN-ACK probe looks. `context.one-way` counts flows with packets one
way only, whichever side that is. *The price:* a scan whose SYN-ACKs carry data, or are followed by
an ACK, is no longer found; in one-sided captures some scans, fan-outs and beacons are now about the
other host than in 1.0.1. *Measured* on a MAWI trace where many flows show one direction: `scan.port`
228 to 17, `scan.slow` 344 to 142.

**D294. A joined finding says so (the product owner, 2026-12-22).** From #95. Findings of one kind
about one subject are joined, their flows and spans together but the numbers the heaviest one's, so
the sentence could seem to be about all the flows. *Decision:* the sentence ends "; the heaviest of 2
such findings here", for every kind that joins. *The price:* a longer sentence.

**D310. The Timeline's window stays where the user puts it (the product owner, 2026-12-22).**
Amends D125(4). The window was brought back to the playhead on every frame, so it couldn't be zoomed
or moved away from it (#80). *Decision:* the window follows the playhead only while it holds it. Once
the user moves it off the playhead it stays put, while playing too, and follows again when the
playhead comes into it or on a seek. Playing again from the start at the capture's end is not a seek
(track D). *The price:* playing with the window elsewhere shows no playhead in the panes until it
gets there; the strip still shows it.

**D320. A new filter leaves the Graph as it was until it has been applied (the product owner,
2026-12-22).** Amends D120, by which a new filter was counted at once: on a large capture that first
count held a few percent of the packets, and laying it out moved 456 of 461 nodes before the whole
count laid them out again (#89). *Decision:* on an indexed capture the Graph keeps the old picture
until the filter has been applied to all of it, then moves on once, even if that takes a few seconds.
While the capture is still being indexed a filter is counted as before. *The price:* until then the
nodes and edges are the last filter's, and a filter on findings waits for detection.

**D330. An unreadable update.json is never written over (track F, 2026-12-22).** Amends D162(1);
#93. *Decision:* only a missing, damaged or other-version `update.json` reads as never asked and
off. One that is there but can't be read (a second PulseMap is replacing it, or access is denied)
is tried again every 20 ms for 0.2 s, as is the rename that replaces it; then the choice, the
dismissal or the check fails with an error and the file stays as it was. *Measured:* three processes
changing it in a tight loop, about 1,000 calls each, lost nothing and had 24 errors, where two had
lost the choice after about 50 calls. *The price:* the window can wait up to 0.4 s on a button when
the file is held that long; two processes changing it in the same moment still keep only the later
one's change, as there is no lock between them.

**D331. The update check's smaller corrections (track F, 2026-12-22).** From #99. *Decision:*
(1) An answer that comes after the user turned the check off is kept in `update.json` but not told,
nor is the last answer seen when the request fails. (2) A development build, which never checks,
doesn't ask "Check GitHub once a day…?" and its command is off. (3) A release tag's `v` is optional
everywhere, as D162(3) has it; the window's link check and the SPEC wanted it. (4) Amends D165(4): a
fault inside `winhttp.dll` isn't recovered and ends PulseMap with the crash dialog.
`debug.SetPanicOnFault` turns only faults in Go code into panics, here the reading of the strings
WinHTTP returned. No input that causes one is known, and the proxy script runs in Windows' own
service, so the lookup isn't moved to a process of its own. (5) `HTTPS_PROXY` may hold a name and
password, which Go sends to that proxy; no others are ever sent. *The price:* turning the check off
and on again within one launch shows an answer that came while it was off only at the next launch.

**D311. A save changes only what that copy changed in settings.json (track D, 2026-12-22).**
Two open PulseMaps each wrote their whole copy, read at their start, so one lost the other's watch
rules and thresholds (#81). *Decision:* a save takes a lock shared by the user's PulseMaps (a named
mutex, waited for at most 2 s), rereads the file and applies this copy's changes since its last
save: the theme, the Lanes scale, and each threshold, kind switched off and watch rule by itself.
Saves run on their own goroutine, as the layout's do; closing waits for them. An open copy doesn't
pick up another's changes until it starts again. `layout.json` stays whole: the last copy to change
it wins. *The price:* a rule edited in both copies is kept twice, once as each left it.

**D312. A packet from an address to itself counts once for its endpoint (track D, 2026-12-22).**
An endpoint's totals in Details and the Matrix counted such a packet (a loopback capture's) twice, as
sent and as received; the Graph, the conversation, the capture and an export count it once (#97).
*Decision:* once everywhere: an endpoint's packets are those it sent or received. *The price:* its
sent and its received packets, were they shown apart, would add up to more than its total.

**D300. A menu too tall for the window scrolls (track C, 2026-12-22).** #77: Findings' Kinds menu can
have 48 lines of 26 dp and lost its end below a window's edge. *Decision:* a menu shows as many whole
entries as the window has room for; the wheel (three entries a notch) and ↑ ↓ scroll it, and a bar at
its right says where it is, as in Lanes. No columns or submenus: one long menu exists, and it is a
checklist read downwards.

**D301. An offset before the first packet has a minus sign (main session, provisional, 2026-12-22).**
#96: a packet stamped before the capture's first one (SPEC 2.1) read 0:00.000 in Flows, Findings,
Details and hover text, while Flows' Copy wrote the real negative value. *Decision:* the window shows
the value Copy writes: -0:05.000, no sign under a millisecond. The format (D216) follows the capture's
length from its earliest packet, so an hour before the first packet reads in hours too. The bar's
position is unchanged: it counts from the capture's earliest packet, so it is never negative.
Provisional: the product owner may overrule it.

**D332. PulseMap lets go of the terminal once it has started (the product owner, 2026-12-22).**
Amends SPEC §8, D197(3) and D253; #92. The windowed exe stayed attached to the console of the
terminal that started it, so a Ctrl+C there (to stop another command, say) or closing the terminal
ended PulseMap at once, with 0xC000013A, no dialog, and a running export lost. *Decision:* it prints
its start-up messages there (the version line, a bad `--at` or `--filter`), then detaches from the
console before its window opens; later messages go only to the log. `--version` and argument errors
print to the terminal as before. A redirected stderr is kept, and a console build (`go install`) is
still the terminal's own program. *The price:* no later message, such as a failed update check,
shows in the terminal; where no log could be started either, later messages are lost.

**D333. A failed upgrade keeps the old version, and a run by hand is always dry (track F, 2026-12-22).**
From #99. WiX's default `MajorUpgrade` schedule removes the old version before the new one's
transaction starts: a test MSI that fails at its last step left no PulseMap at all (dry run
51066358144). *Decision:* (1) `Schedule="afterInstallInitialize"`: the removal is inside the
transaction and rolls back with it. (2) `package.ps1 -TestOut` also builds that failing MSI and
`test-msi.ps1` upgrades to it, then checks the installed version, its keys and the extensions'
handlers. D163(5)'s behaviour with PulseMap open is unchanged on x64 and arm64 (dry run
51066350145). (3) `test-msi.ps1` takes a refused downgrade only as exit 1603 with "A newer PulseMap
is already installed." in the log; before, any msiexec failure passed. (4) The release job runs only
on a pushed tag, so `gh workflow run release.yml --ref <tag>` publishes nothing. (5) CI's own
workflow no longer runs on tags, whose gate the release workflow runs. (6) Actions are pinned to
commits, with the version beside them. *The price:* an update of an action is an edit here; the MSI
test takes about a minute longer.

**D334. Known vulnerabilities: a weekly check, and a floor for Go (track F, 2026-12-22).** From #99.
govulncheck listed 11 advisories for the source, 5 of them in Go 1.27.3's standard library (v1.0.1
was built with 1.27.5, which has those fixes) and the rest in `x/image`, `x/net` and `x/text`; none
was reachable from a capture. *Decision:* (1) those modules go to their newest releases, `x/sys`
with them. (2) `toolchain go1.27.5` in go.mod: no build of ours uses an older patch, whatever the
machine or runner has; the `go` command fetches it when needed. (3) `.github/workflows/vuln.yml`
runs govulncheck on the app every Monday, and when go.mod, go.sum or it changes on master; it fails
on an advisory the app's code can reach. It isn't part of the gate, where a new advisory would turn
an unrelated push red. *Checked:* no advisory left, both architectures build with `CGO_ENABLED=0`,
the exe names the same DLLs as before. *The price:* a red weekly run is seen only by whoever looks
at it or gets GitHub's mail; the exe is 80 KB larger.

**D335. `pulsemap --help` exits 0 (the main session, 2026-12-22; provisional).** From #99. *Decision:*
`-h` and `--help` print the usage on stderr, as before, and exit 0 instead of 2; a mistake still
exits 2. *Why:* asking for help isn't a mistake, it matches `--version` (D253), and it is the usual
convention. The product owner may still overrule it.

**D340. Windows contrast themes are followed (the product owner, 2026-12-22).** From #101; ends
that part of D43. *Decision:* while the theme setting is "Follow Windows", PulseMap takes its
background, text, border and selection colours from the contrast theme in use, live; protocol
colours stay, in the dark or light set that reads better; "Theme: dark" and "Theme: light" still
override it. *Rejected:* a high-contrast palette of our own, which ignores the colours the person
chose; leaving it out. *How (the main session):* `SystemParametersInfoW` says whether one is on,
`GetSysColor` gives its colours, and the window's own messages (WM_SYSCOLORCHANGE, WM_SETTINGCHANGE,
WM_THEMECHANGED) say when to read them again. A colour too close to the window's is moved towards
the text's, since anyone can edit a contrast theme. A new palette colour, Border, is the divider's
in our two themes, so they look as before. *The price:* selected rows keep the theme's text colour
over a tint of its highlight instead of the highlight's own text and fill.

**D341. Releases carry build proofs from Sigstore (the product owner, 2026-12-28).** *Decision:* from
v1.0.2 the release job attests every file it publishes with GitHub's artifact attestations
(`actions/attest`), just before it opens the draft; `gh attestation verify` then shows that a
download was built by this repository's workflow and not changed since. *Not instead of code
signing (Q-3):* Windows checks Authenticode signatures, so SmartScreen and the admin prompt still
name an unknown publisher. *How (the main session):* a prerelease's MSIs and their checksums are
dropped in a step before, so what is attested is what is published; a run by hand attests nothing.
*The price:* each release leaves a permanent entry in Sigstore's public log naming the repository
and workflow; the step itself is first run by a tag; if it fails, no draft is made.

**D342. The winget manifest uses schema 1.28.0 (the main session, 2027-01-01).** Amends D164's 1.6.0.
A winget-pkgs moderator asked for it on microsoft/winget-pkgs#511472: 1.12 is the oldest accepted.
*Decision:* the current schema, with the same fields; `winget validate` passes. *The price:* the
minimum moves, so check the version in `scripts/winget.ps1` before each submission.

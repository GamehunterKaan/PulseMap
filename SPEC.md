# PulseMap: specification

**Status:** M0 done (D57); M1 planned (D53, D58), its design rounds under way, 2026-12-11. Decisions: [docs/decisions.md](docs/decisions.md).

## 1. Concept

PulseMap is a native desktop app that shows how traffic moves in a packet capture: who talks to
whom, when, how much, and what stands out. It is for network engineers, security analysts and
learners who need the overview and a way to navigate it; packet-by-packet dissection stays in
Wireshark, which PulseMap hands a selection to (D6). It is a from-scratch remake: nothing of the
earlier Python version's design or UI carries over (D1).

### Glossary (D11)

Use these words, and only these, in code, UI, docs and logs.

- **Capture**: the packet source. In v1 a pcap or pcapng file (D8).
- **Packet**: one frame read from a capture.
- **Endpoint**: one IP address, v4 or v6; a node in the Graph pane (D12).
- **Conversation**: all traffic between two endpoints, both directions; an edge in the Graph pane.
- **Flow**: one bidirectional transport 5-tuple (protocol, endpoint:port ↔ endpoint:port) inside
  a conversation, for the whole capture; side A sent its first packet (D31).
- **Pulse**: the animated mark of one or more packets moving along an edge.
- **Timeline**: the capture's time axis.
- **Playhead**: the current time on the timeline.
- **Window**: the time range the panes currently show.
- **Pane**: one dockable view (Graph, Matrix, Lanes, Timeline, Flows, Details; Findings from M3).
- **Layout**: the arrangement of panes in the main window.
- **Selection**: the endpoints, conversations or flows picked, one kind at a time; shared by every
  pane and bounded in time by the window (D89).
- **Filter**: the expression that limits what every pane shows (§5).
- **Finding**: something that stands out in a capture, found by a detector or a watch rule, graded
  low, medium or high and explained in numbers against the capture's own normal (D148). Never
  "alert" or "attack".
- **Detector**: one rule or statistic that produces findings of one kind (D148).
- **Watch rule**: a filter the user saves; what it matches becomes a finding (D148).
- **Index**: the on-disk, per-capture structure the engine builds so panes can query any window
  of any capture quickly (§4).

## 2. Architecture

One self-contained Go binary, built with `CGO_ENABLED=0`, that works offline and needs nothing
installed (D2, D3, D13). It has no network listener (D9) and makes no network calls except the
opt-in update check (D19).

Two parts with a written contract between them:

- **Engine** (`internal/engine/...`): reads captures, decodes packets, builds and caches the index,
  computes the aggregates the panes draw, parses and evaluates filters, answers queries. Pure Go,
  no UI imports; builds and is tested on Windows and Linux (D5).
- **UI** (`internal/ui/...`): the Gio window, the docking layout, the panes, themes and input.
  Reads from the engine only through the contract.
- **App** (`cmd/pulsemap`): command line, settings, logs, crash handling; wires the two together.

### 2.1 Engine–UI contract (D51, D61, D62, D35)

The UI uses only these exported names of package `internal/engine`. Track A may change how they
are computed but not what they mean; changing a signature or meaning is a decision both tracks
agree through the main session (D58). As landed in M1 (7356a48, c012a67, 3ac9239, c50c6d3) and
M2's E2 (c629425, 9ac3ad3, dc2edbe, 6856706, 315c5b1, 58b9e41).

| Name | Meaning |
|---|---|
| `Open(path) (*Capture, error)`; `(*Capture).IndexInMemory() error` | Uncached: the records go to a temporary file deleted at `Close` (§4, D152); `IndexInMemory` says why they are in memory instead, nil when on disk. Refuses a path that isn't a regular file (a folder, pipe, console or device) before reading it. Before returning reads only the first 64 KiB (the capture's key, D23, kept for `Export`) and the magic and fixed header (`ErrNotCapture` otherwise), then indexes in the background; never blocks on the rest of the file (D62). |
| `OpenCache(dir, capBytes) (*Cache, error)`; `(*Cache).Open(path)`, `Clear()` | The per-user index cache (D23, D66): the app passes `%LOCALAPPDATA%\PulseMap\index`. `Open` refuses what `Open` refuses, reuses a valid entry; `Clear` skips entries in use. Each fails if the cache's lock file can't be locked (#12); the capture can still open uncached. |
| `(*Capture).Cancel()` | Stops indexing; what is indexed stays queryable; `Progress().Cancelled` (D24, D41's cancel button). |
| `(*Capture).Close() error`, `Wait()` | Close stops indexing and releases the file and the index: queries afterwards return empty. A findings file write under way finishes before Close returns, and none starts after (#38). Wait blocks until indexing ends. |
| `(*Capture).Stats()` | Never filtered. `Frames == IP + NonIP + Untracked + MalformedTotal()`; `Untracked` counts packets past a table cap (D34); `Damaged` if the file ended in a broken record. Outside that sum (D196): `Backwards`, indexed packets timestamped earlier than the indexed packet before them in the file; `Repeats`, TCP segments carrying more than a byte of data that equal their direction's previous packet (sequence, acknowledgement, flags, length and IPv4 identification; IPv6 has none, so its copies match on the rest and a doubled IPv6 capture counts too, as would an IPv6 segment resent within 10 ms) within 10 ms, so duplicate ACKs and keep-alives never count (D196); `Capped`, which tables (`CappedEndpoints`, `CappedConversations`, `CappedFlows`) were full at the first untracked packet, and `CappedAt`, its offset. |
| `(*Capture).Start()` | Timestamp of the first packet read. All times are `time.Duration` offsets from it; earlier packets in an out-of-order capture have negative offsets. |
| `(*Capture).Filter(f) *View`; `ParseFilter(expr) (*Filter, error)` | A filtered view with the same queries and its own progress (D67). Neither `Filter` nor the view's queries wait for its pass; until its `Progress()` is `Done` they may undercount, never overcount (D90). The error is a `*FilterError` with the byte range of the token at fault. `Filter(nil)` is the capture's own view. A view whose filter uses `finding` is `Done` only when its pass was built from the findings list now set (or the one served through a rerun) and no list is awaited, so **its `Done` can turn false again**: on `SetFindings`, and on `ExpectFindings` while no list has been set (D196 §4.3, §11 (b)); its pass then starts again from nothing and `Changes()` moves. While detection is Expected or Running with no list set yet, such a view matches nothing (`not finding` included). `(*Filter).UsesFindings() (pos, end, ok)` gives the byte range of the first `finding` (K5). |
| `(*View).Select(s Selection) *View` | A view of the packets of `v` (its filter too) that also belong to `s`'s endpoints, conversations or flows, the union of whatever is set (D89(4)). Starts no pass; its `Progress` is `v`'s. Its window queries all scan (no block totals), so its `Activity` costs what a windowed `FlowActivity` does. IDs past the table caps select nothing. |
| `(*View).Release()` | Stops a filtered or selection view's background work; its window queries then answer empty. Releasing a filtered view releases the selection views made from it. Does nothing on the capture's own view. The UI releases the view it replaces. |
| `*View` (embedded in `Capture`) | The queries below. Never return errors: a failed read sets `Progress().Err` and returns what could be read. |
| `Progress()` | Bytes read of total, `Done`, `Cancelled`, `NotKept` (the index exceeds the whole cache and is deleted at Close, D66), `Err` for I/O only (D25). |
| `Changes() uint64` | Moves whenever any answer may differ; panes ask again only then. |
| `Span()` | From the earliest to just past the latest packet indexed so far. |
| `Endpoints()`, `Conversations()`, `Flows()` | Shared read-only views indexed by dense IDs (D34); callers never modify them. IDs only append. A conversation's `A` has the lower endpoint ID; a flow's `A` sent its first packet (D31). |
| `Packets(w, fn)` | Each packet in `w` in time order until `fn` returns false; `fn` is quick and never calls the capture. A `Packet` holds offset, frame number, wire size, flow, conversation, protocol and direction (D32), and the header byte (D196): `TCPFlags` for TCP (CWR…FIN as on the wire), `ICMPType` for ICMP and ICMPv6, the other 0; `Header` says it was read, false for a later fragment, an ICMP header cut short and other protocols, so a 0 there is no NULL scan or echo reply. For Details; no pane calls it per frame. |
| `Activity(w, n)` | `w` in `n` equal buckets of packets and bytes; exact (D65). |
| `ProtocolActivity(w)` | Packets and bytes per protocol in `w`; exact (the legend, D72). |
| `ConversationActivity(w)`, `FlowActivity(w)`; `…Ctx(ctx, w)` | Per conversation / flow active in `w`; exact. A `FlowActivity` also holds the traffic each way, `FromA` (sent by the flow's A, which sent its first packet) and `FromB`, summing to its totals, and the flow's `First` and `Last` packet indexed so far in the whole capture, not limited by the window or the filter (D124). A `ConversationActivity` holds the same each way, `FromA` sent by the conversation's A (the lower endpoint ID) (6b7e839). Over `Span()` from precomputed totals; over a smaller window they scan it, taking the index's lock one sealed chunk at a time, so not per frame; flows that appear during a scan are left out of it. The `…Ctx` forms return nil once `ctx` is done (58b9e41). |
| `Lanes(ctx, w, n, convs) []Lane` | Each of `convs`' packets and bytes in `n` equal buckets of `w`, each way (`FromA` sent by the conversation's A, the lower endpoint ID), exact, never sampled (P4). Lanes come back in the order of `convs`; repeated or unknown conversations get empty lanes. Scans `w` as above; returns nil once `ctx` is done. |
| `(*Capture).Export(ctx, dst, v, w, opt ExportOptions) (ExportResult, error)` | Writes `v`'s packets (filter and selection) in `w` to a new file at `dst` in the capture's format, records and blocks copied byte for byte (D122). Waits, cancellable by `ctx`, until indexing has ended and `v` is `Done`, so it never writes too few (D90). A view whose filter uses `finding` waits on detection through `Done` alone (D196 R1), and if new findings reset its pass while its packets are marked it waits again, so they come from one complete flow set (R2). Refuses `dst` being the capture (the same file by any name), an empty result, a released or another capture's view, a damaged index (a block that failed its check, or a frame number past what the file's size allows), and a capture file changed since it was opened (its key) or during the pass (its size or modification time; on Windows the capture is also opened without write sharing for the pass, so an export is refused with `ErrCaptureInUse` while another program holds it open for writing, D147(4)). `opt.WithoutSecrets` leaves out decryption-secrets blocks (D147(5)), and `Secrets` is then false. `opt.Frames` are frame numbers to copy besides the view's packets, a MAC finding's frames (D191(1)): only those the MAC table lists with a time inside `w` are copied, a time outside `Span()` counting at its nearest edge (D197(2)), and with no span (a capture of ARP alone) every one listed; they count in `Packets`, and the export is refused as empty only when both are. Stops within one read of `ctx` being cancelled. Writes a temporary file in `dst`'s folder and renames it; leaves nothing on an error or cancel. `opt.Progress(read, total)`, if set, is called on `Export`'s goroutine every few thousand frames. `ExportResult` gives `Packets` written and `Secrets` (decryption-secrets blocks copied: the bar says so). Unlike queries it returns an error; the UI calls it off its frame. |
| `Pulses(width, first, n) PulseSlices` | Packets per conversation, direction and protocol in slices `first … first+n−1` of a fixed grid: slice k holds offsets with ⌊offset / width⌋ = k, negative allowed. A finished slice never changes, so the caller keeps slices and asks only for new ones. `Sample` is 1 when exact, k when one block in k was read past a 65,536-record ceiling (D35). |
| `FlowFacts() []FlowFacts` | Each flow's facts by flow ID once indexing has ended (after a cancel, of what was indexed), nil before; shared, read-only, never filtered, counted in file order (D196). Per direction (0 sent by the flow's A): `Seen`, the kinds of packet sent (TCP: SYN, SYN-ACK, FIN, RST, ACK alone, data, and the odd flag sets null, Xmas, SYN+FIN, FIN without ACK and others without ACK; ICMP and ICMPv6: echo request and reply, port and other unreachable, time exceeded, redirect, router advert and solicit, neighbour solicit and advert, parameter problem, other; any protocol: a fragment, a later fragment); SYNs without ACK and RSTs (saturating at 255); the TTL or hop-limit range, over all packets and over the RSTs. TCP health per direction, saturating at 65,535: `Resent`, segments with data, SYN or FIN ending at or before the highest sequence seen (resent or out of order; keep-alives excluded); `ZeroWindow`, window 0 outside SYN, FIN and RST; `DupACK`, RFC 5681's duplicate ACKs. A SYN without ACK starts a direction's sequence state afresh, unless it repeats the ISN before any data: then it is resent (M3-S2). |
| `(*Capture).ScanPackets(ctx, w, fn func([]Packet) bool) error` | Every packet of the capture in `w`, unfiltered, in time order (equal times in frame order), in batches of at most 4,096 until `fn` returns false (D196). The index's lock is taken per batch, never across `fn`, so `Close`, `SetFindings` and queries never wait behind a scan; it reads around the block cache, so a scan never evicts what the panes use. The batch is reused. Returns `ErrIndexing` before indexing has ended, `ErrClosed` once closed, the context's error once done, and an error for an index block that can't be read or is damaged (never skipping it); nil otherwise. |
| `(*Capture).MatchFlows(ctx, fs []*Filter) ([]FlowDirBits, error)` | Watch rules (D196 D4, C3): each filter evaluated on every flow, each direction, in one pass over the flow table, off the caller's lock. `FlowDirBits.Has(id, fromB)` says whether the filter matches the packets the flow's A (or B) sent; a flow past the table matches nothing. Refuses a filter using `finding` (K5), naming the rule's index. Returns `ErrIndexing` before indexing has ended, `ErrClosed` after `Close`, and `ctx`'s error once it is done. |
| `MACs() *MACTable` | What ARP and IPv6 neighbour discovery said (D148(7), D191(7), D196), once indexing has ended (after a cancel, of what was indexed), nil before; shared, read-only, never filtered. Read from the messages' bodies only, never from a frame's link-layer addresses: ARP requests and replies (Ethernet/IPv4), neighbour solicitations with a source link-layer option and advertisements with a target one (hop limit 255, code 0, not fragmented); a body or option cut short gives nothing. ARP frames still count as `NonIP`. `Entries`, by outer VLAN and address (at most 65,536): the IP `Endpoint` with that address or `NoEndpoint`, up to 4 `Bindings` in order of first seen (MAC, `ND`, first and last time, requests, replies, gratuitous ones, the first 8 frames with their times), `MoreMACs` counting messages for further MACs. `Senders`, by VLAN and MAC (at most 65,536): first and last time, requests, distinct addresses asked for (`Targets`, saturating at 65,535), the most messages in one second, the most addresses first asked for within any 60 s (`PeakNewTargets`, a window sliding over first asks by timestamp, ending at the sender's latest stamp: one stamped earlier counts at the latest unless it falls before the window, so reordering only undercounts; at most `Targets`), the last 8 frames. Times may be negative or outside `Span()`; a capture with no IP packet counts them from its first message. At most 1,048,576 frames in all (`FramesCapped`) and 262,144 (sender, address) pairs counted (`TargetsCapped`); messages that fit no row are `Untracked`. `LinkLayer` is false when no frame had an Ethernet-like link layer. |
| `FlowTotals() ([][2]Bucket, []FlowTime)` | Each flow's packets and bytes each way and its `First` and `Last` packet offset, by flow ID, for the whole capture, once indexing has ended; nil before. Shared, read-only, never filtered (D196). |
| `Kinds()`, `KindByName(name)`; `FindingKind`'s `String()`, `Family()`, `Context()` | The finding kinds (D192): a fixed table of 46 names `family.kind` in 12 families, never renamed once released. `Context()` marks the `context` family: kinds that qualify others, have no flows and never match a filter (D196). |
| `(*Capture).ExpectFindings()`, `FindingsProgress(done, total)`, `SetFindings(s FindingSet) error`, `EndFindings(err)` | Detection's side (D196). `SetFindings` checks every bound and refuses a set whole, changing nothing: at most 1,000 findings a kind and 10,000 in all; per finding a known kind, a grade low–high, a subject of one kind set (endpoints, conversations or flows), sorted, distinct, inside the tables, at most 4,096 IDs; at most 4,096 flows, sorted, distinct, each in its kind's `KindFlows`; 1–16 spans in order, not overlapping; at most 16 numbers; on a `mac` kind only, at most 16 frames (sorted, within the frames read) and 16 rows each of the MAC table's entries and senders (sorted, within the table); `Rule` (under 32) on `watch` only, `Proto` on `spike.protocol` only; no flows on a context kind; at most 1,048,576 flow IDs and as many subject IDs in all; no two findings with one identity (kind, subject, `Proto`, MAC rows, `Rule`). `Unread`, the kinds not looked for because their packets couldn't be read (a damaged index), is sorted, distinct, known kinds with no findings, `KindFlows` or `Omitted` in the set, and `UnreadErr` (why) is one line of at most 256 bytes, set exactly when `Unread` is; the phase is still Done, and such a set is never written to the findings file (M3-contract §13). The engine keeps the set's slices as given. A list once set stays served through `ExpectFindings`, `FindingsProgress` and `EndFindings` until the next `SetFindings`. On a closed capture `SetFindings` returns `ErrClosed` and the others do nothing. |
| `(*Capture).CachedFindings() (FindingSet, bool)` | The set in the capture's `findings` cache file, if its entry is kept and the file passes every check; read whole on each call. Detect compares the set's `Key` with its own and, if they match, hands it to `SetFindings` unchanged, which then writes nothing (D196 §5). `SetFindings` writes the set served to a kept entry's file; a set handed over before the entry was kept is written when it is; a failed write leaves `NotKept` set and no error. |
| `SetTableCapsForTest(endpoints, conversations, flows int) (restore func())` | Lowers the table caps (D34) for captures opened afterwards, until `restore`, so another package's test fills a table with a few thousand flows (`context.table-full`'s case). Tests only, never alongside a parallel test that opens captures; the gate refuses a call outside a `_test.go` file. |
| `(*View).Findings() ([]Finding, []bool, FindingsState)` | The list served (shared, read-only, replaced whole), one mark per finding for this view, and the state: `Phase` (None, Expected, Running with `Done` of `Total`, Done, Failed with `Err`, Stopped), `Partial` (indexing was cancelled), `Fresh` (from the current run), `NotKept` (not in the index cache: no kept entry, or the write failed), `Gen` (moves on every `SetFindings`, never on a phase change, so marks and `finding` views keep their work through a rerun), `Omitted` by kind, `Unread` and `UnreadErr` (the served set's: kinds not looked for, and why). A mark says the finding has packets in the view's filter, from its flows and, for a cut finding (`More` > 0), its subject's flows, so a cut finding may be over-marked; context findings and findings without flows never are. Marks are worked out off the caller once per list and pass step and are false until then; a selection view gives its parent's, a released view none. |

Rules:
- **Concurrency:** every method may be called from any goroutine while indexing runs and returns
  what is indexed so far (D24). The UI never blocks its frame on anything but these calls, and
  calls `Open`, `Cancel` and `Close` off its frame: the last two wait for the indexer to stop,
  which a stalled network share delays.
- **Order:** window queries may miss packets that arrive late in an out-of-order capture; they are
  complete after `Done`. A pane keeping pulse slices treats a slice as final if it ended at or
  before `Span().End` when fetched, drops them when `Done` turns true, and starts again on a
  new width or view. A view whose filter uses `finding` can turn `Done` more than once (D196 R4).
- **Cost:** whole-capture queries and `Activity`/`ProtocolActivity` cost about the same at any
  capture size (S10: `Activity(span, 400)` 8 ms cold at 100M packets); windowed keyed queries and
  `Pulses` scan the window at about 9M records/s, bounded by the ceiling for `Pulses`. `Lanes` scans
  its window (S22: 40 lanes over a whole 100M-record index 2.05 s, 1 % of it 7 ms); `Export` reads
  the capture up to the last wanted frame (S20b: net-large, 1.35 GB, everything 4.7 s, a 1 % window
  0.2 s).

**Concurrency:** indexing runs on its own goroutines and reports progress; the UI goroutine never
blocks on the engine. Panes fill in progressively while a capture is still indexing (D24).

**Failure:** a malformed packet is counted and skipped, never fatal (D25). A panic anywhere is
caught, logged and shown in a dialog with the log path (D18).

### 2.2 Detection (`internal/detect`, D148, D190, D196)

Track D's: what `internal/detect` exports to the UI (the pass, its state, thresholds, each kind's
title and wording, `HealthReliable`), written here as each part lands. The engine's side of the
contract, the `Finding` type, the kind table and the store, is §2.1's.

The UI uses only these exported names of package `internal/detect`. As landed (868ab9e, e4cfdbe,
7397afc, 103a00b).

| Name | Meaning |
|---|---|
| `Start(c, cfg, onChange) *Run` | Attaches detection to `c`: calls `ExpectFindings` at once (a `finding` filter then waits), waits off the caller for indexing to end, then hands `c` its kept findings unchanged if `CachedFindings` has a set with this pass's key (the same `Version`, settings and rules on the same capture), or runs every detector switched on in `cfg` and hands the list to `c` with `SetFindings`, reporting `FindingsProgress` after each detector. `onChange`, if set, is called off the caller whenever the findings' state changes and must not block. Every way out reaches a final phase: done, failed (a panic included, with `EndFindings`) or stopped. A capture closed meanwhile ends it quietly. |
| `(*Run).Served() (Config, bool)` | The normalized config of the list the `Run` last handed to the capture (a kept set included); false before any. A watch finding's `Rule` indexes its `Watch`. It stays through a `Rerun` that is running, stopped or failed, as the list does. Shared, read-only. |
| `(*Run).Rerun(cfg)`, `Stop()` | `Rerun` supersedes the running pass (which returns without setting anything) and runs again with `cfg`, keeping the earlier list served meanwhile (D196). `Stop` ends a running pass as stopped and never blocks; a pass already handing its list over finishes. |
| `Config{Off, Thresholds, Watch}`, `WatchRule{Name, Filter, Grade, MinPackets}`, `(*Config).Normalize()` | The user's overrides, kept in settings.json as `findings` (S2): kinds switched off, values by kind and threshold key, at most 32 watch rules. A missing entry means the default. `Normalize` drops unknown kinds and keys and non-numbers, clamps each value to its threshold's range (rounding whole ones), sorts and dedupes `Off`, keeps the first 32 rules and gives a rule without a valid grade `medium`; one bad entry never discards the rest. It writes nothing the caller's `Config` shares, so the UI may keep its copy. The findings key, which the cache will compare, covers `Version`, every detector's on-state and values and the rules. |
| `Detectors() []Detector`; `Detector{Name, Title, Help, On, Thresholds}`, `Threshold{Key, Label, Unit, Default, Min, Max, Step, Integer}` | Every kind in the engine's order (D192), for the settings pane: its kept name, title, one-line help, whether it is on by default, and its adjustable numbers. Every default is provisional until tuned on real captures (D148(9)). Shared, read-only. |
| `CheckWatch(expr) error` | Whether `expr` can be a watch rule: the filter grammar accepts it and it doesn't use `finding` (K5). The error is an `*engine.FilterError` whose `Pos` and `End` mark what to underline (the `finding` token for K5). |
| `KindTitle(k)`, `FamilyTitle(family)` | A kind's title ("Port scan") and a family's ("Scans"). |
| `Describe(f, c) Description{Subject, Summary}` | A finding in words: the subject ("10.99.1.1", "10.99.1.1 → 10.0.0.10" with the side that opened its flows first, "host:port → host:port" for a flow, a protocol, or "the capture") and a summary in numbers ("reached 100 ports in 5s, 95 % unanswered or refused; most pairs here reach 1"). A finding joined from both ways of a conversation names the side its numbers are about (D292). Any finding joined from several says so: "; the heaviest of 2 such findings here" (D294). Counts that saturate in the engine read as a lower bound ("65,535 or more"); a fallback to a fixed threshold and a step down for a one-way capture are said. |
| `HealthReliable(c) bool` | Whether `c`'s TCP health counts can be trusted: `Backwards` under 1 % of IP packets and `Repeats` under 10 % of TCP packets (the `context.out-of-order` and `context.repeats` defaults, D180(6), D182(2)). The Flows pane flags its health columns when false; true until indexing has ended. Health findings are left out when false. |
| `Version` | The detector set's version, part of the findings key: a change to a detector's logic, a default or an evidence key's meaning bumps it so cached findings are recomputed, not misread. |

How the detectors decide (D148(2), D180): a flow's opener is the side that alone sent a SYN; with
no SYN, the side facing one that sent a SYN-ACK and then went on (D293); with neither and data both ways, the side off a well-known port; else the first sender (D31). A TCP
probe answered by RST alone is refused and counts as unanswered. A connection attempt is completed
once its opener goes on after the SYN (D180(3)); data or FIN on the SYN itself isn't that (D290). `context.one-way` leaves out unanswered SYNs, sent
again to a host that isn't there. Each kind keeps its heaviest
1,000 findings (grade, then weight), 10,000 in all, the rest counted as omitted; while a pass runs
a kind holds at most 4,000, those about one subject joined before any is left out, and the record scan's counts become findings only for the heaviest 1,000 of a kind (D25, D182). Flows of later fragments only are no connections (D182(1)). The shared record scan reads `ScanPackets` in batches; ICMP
messages are counted per endpoint in a window counted in half-window slices, so a burst within
the window is always seen and one up to 1.5 times as long may be (D181). If the scan fails (a
damaged block) its kinds find nothing and the error is logged ("pulsemap: detection: reading the
packets failed"); the set names them in `Unread`, sorted, with the error on one line of at most
256 bytes in `UnreadErr`, so the pane can say what wasn't looked for. The
`mac.*` kinds read `MACs()` (D183): `mac.two-macs` is two of an address's MACs both seen over at
least the threshold's stretch (from the later first message to the earlier last one), and
`mac.change` a MAC first seen after the one before it stopped, those two being exclusive for a
pair of MACs; `mac.gratuitous` sums a MAC's gratuitous messages over every address it claimed,
its rate holding only when they reach it and are at least half the MAC's messages, the table's
per-second peak counting every message; `mac.sweep` holds the most addresses the sender first asked for
within any 60 s (`PeakNewTargets`, D185(5)). Each names its rows of
the table (at most 16), carries their frames (at most 16), selects the address's IP endpoint when
there is one (none otherwise, the rows telling such findings apart), and, from neighbour
discovery, has the ICMPv6 flows its endpoints sent those messages in. `header.ttl` takes a way's
TTL spread only from one starting TTL (64, 128, 255) or with RSTs starting from 255 and other
packets not; `header.ip-proto` counts IPv6 in IPv4, GRE, ESP and AH as usual; `pattern.long-lived`
needs at least an hour (D184). Watch rules run in one `MatchFlows` pass (D185): a finding per
rule and conversation it matches, made of the matched flows, its numbers the packets sent the
ways that matched (at least the rule's `MinPackets`), graded as the rule says, `Rule` its index in
`Config.Watch`; a rule `CheckWatch` refuses is left out and logged. ICMP message, fragment and
redirect findings span their messages: the window (or the capture) cut to the first and last
packets of the flows that carried them; a sweep names its sender's own addresses as MAC entry
rows; `health.resent` counts a way only if the other way answered (a SYN-ACK, an ACK or data), so
SYNs sent again to no one stay `conn.failed`'s or a flood's. From the owner's captures (D208):
`beacon.connection` leaves out connections to a broadcast or multicast address (SSDP, mDNS), and a
`spike.endpoint` is folded into the `spike.conversation` of that endpoint that peaks in the same
bucket with at least 90 % of the endpoint's packets there. D209: an endpoint in at least 80 % of the
capture's conversations is the capture's own host for `outlier.fan-out` and `outlier.fan-in`, said
as such ("it is the capture's own host, in 85 % of its conversations") and graded low;
`conn.resets` counts a connection only if the service (the side reached) sent a RST; and
`pattern.dns-volume` counts ports 53 and 853, not mDNS's 5353. Not yet landed: UDP probes refused by ICMP port unreachable.

## 3. Captures and decoding

- **v1 inputs:** pcap and pcapng files, read by the engine's own pure-Go readers, which read only
  each frame's headers (D30); `gopacket/pcapgo` is used only by `cmd/pmgen` and tests. No live
  capture in v1 (D8). The binary must not import `gopacket/pcap`, so Npcap is never needed (D13, D22).
- **Decoded layers:** Ethernet, IPv4, IPv6, TCP, UDP, ICMP/ICMPv6. Decoding follows each
  capture's link type, never an assumed Ethernet. A length of 0 in an IP header, as a sender's own
  capture holds with segmentation offload, means the frame's length on the wire (D280).
- **Endpoints:** IP addresses only. Non-IP frames (ARP, LLDP, …) are counted in statistics but not
  drawn in v1 (D12).
- **Untrusted input:** every capture may be hostile (D25): readers, decoders and the filter parser
  have Go fuzz tests; malformed packets are counted per kind: truncated link, truncated IP, bad
  IP header, truncated transport, unsupported link, bad timestamp (missing, as in a pcapng Simple
  Packet Block, or outside 1970–2262, D282) and damaged block (a pcapng block the reader skips; after 64
  in a row the rest of the file counts as damaged). pcapng interfaces may mix link types.
- **Readers** (D30): each record's headers and at most the first 64 KiB of its frame are read, so
  a record claiming any length costs bounded memory; a record up to 1 MiB is read whole so a file
  cut inside it counts as damaged. Timestamps are computed in 64 bits (pcap) or 128 bits (pcapng
  `if_tsresol`, `if_tsoffset`); a classic pcap's link type is its lower 16 bits. pcapng sections
  each carry their own byte order and interfaces; a block whose trailing length disagrees, or that
  names an interface the section lacks, is skipped as damaged, and so is an interface block past a
  section's 65,536th (D281). Before returning, `Open` reads
  only the first 64 KiB, for the capture's key (D23, kept for export), and the magic and the fixed
  header (D62); a pcapng with no interface block ends as damaged.
- **Export** (D122): `Export` waits until indexing has ended and the view's pass is done, marks
  the frame numbers of the view's packets in the window (a scan, as below), checks the file's key
  against the one taken at opening, then copies in one pass with the indexer's reader, so frames
  number as D32's: pcap's header and records byte for byte; pcapng's section headers (length
  rewritten to unknown when the block has one, 28 bytes or more), interface, name-resolution and decryption-secrets blocks (unless left out, D147(5)), and the wanted
  packet blocks; statistics, custom and damaged blocks dropped. It stops after the last wanted
  frame, writes a temporary file in the destination's folder and renames it, and leaves nothing
  behind on an error or cancel. It refuses the capture itself as destination (the same file, by
  any name), an empty result, a damaged index, a changed capture and (Windows) a capture another
  program holds open for writing, which it also keeps from being written during the pass (D147(4)),
  and reports whether secrets
  were copied. A capture cut inside a final record over 1 MiB (indexed from its start) can't
  export that frame, and says so.
- **Flows** (D31): keyed by IP protocol number and the two endpoint:port pairs, ports 0 where the
  protocol has none (ICMP, later fragments); side A sent the first packet seen.

## 4. Index and cache

- **Unlimited capture size** (D15): the engine keeps an on-disk index, not the capture, in memory.
  Spike S4: a decode pass over a warm-cache 1.33 GB pcap took 0.38 s (5.3M packets/s) and 24 bytes
  per packet as a compact record.
- **Location** (D23): `%LOCALAPPDATA%\PulseMap\index`, keyed by the capture's path, size,
  modification time and a hash of its header, so a changed file gets a fresh index. Capped at
  10 GB by default, oldest evicted first; a "Clear index cache" command empties it. The index holds
  addresses, ports, timestamps and MAC addresses (M8): it is as sensitive as the capture and never leaves the user's
  profile.
- **Progressive open** (D24): panes fill in as indexing proceeds, with a progress bar and cancel.
  Reopening a capture uses its cached index at once.
- **Format:** versioned, internal, not a public interface. 24 bytes per packet: time offset, frame
  number (low 40 bits; indexing stops with an error past 2⁴⁰ frames) with the header byte and
  whether it was read in the bits above it (D196), wire size, flow and direction (D32). Our own chunked files read with `ReadAt`, each
  chunk sorted on its own and merged per query (D33):
  - `records`: chunks of 64K records (plus at most one indexing batch), each sorted by time on its
    own, cut into blocks of 1,024 records. Readers see a chunk once it is sealed; the records not
    yet in one (the tail) are kept in memory and scanned.
  - `meta`, written when indexing ends: format version, the capture's key, start, span, stats,
    the endpoint, conversation and flow tables, per-flow totals per direction, each flow's first
    and last packet offset (16 bytes per flow, D124), its facts (28 bytes per flow, D196), the MAC table (format version 7), and the directory
    of chunks with each block's time range, packet and byte totals per protocol and the CRC-32C of
    its records; a SHA-256 of it all at the end.
  - `findings`, written by `SetFindings` once the entry is kept (D196 §5): its own magic `PMFD`
    and format version, the capture's key, detect's key, the set whole, a SHA-256. Refused
    unread past a bound worked out from the flow table (every kind's flow set, 10,000 findings
    at their largest, the most IDs: about 32.5 MiB at the caps); a file failing any check, or
    another format version, is deleted, never the index. Written through a temporary file and
    a rename under the cache's lock, never recreating a deleted entry; counted against the cap.
  - Decoded blocks are kept in a bounded cache (2,048 blocks, 48 MiB). An uncached `Open` writes
    the same records file, with the same checks on reading back (D25), to a randomly named file in
    the temp folder, opened delete-on-close (unlinked at once off Windows), so a crash or kill
    leaves nothing behind (D152). Only if that file can't be created do the records stay in memory
    (about 24 bytes a packet, unbounded; D152, D205) and the bar says "index kept in memory"
    and why. A full disk stops indexing as through the cache (D66(4)); the records never move back
    into memory.
- **Bounded tables** (D34, D75): distinct endpoints, conversations and flows are capped at 1,048,576,
  1,572,864 and 3,145,728: spike S17 measured the heap while indexing at about 138, 87 and 213
  bytes each. With M3's per-flow facts and the 40 bytes per flow of TCP state kept while indexing, the heap
  peaks at about 1.1 GiB at the caps (1,132–1,135 MiB) and about 108 MiB is kept after, records
  excluded: the tables grow by doubling, never past their caps (#47, D215; spike M3-S1's case D, 8
  interleaved rounds; 1.22–1.29 GiB and 145 MiB before). D201 accepts up to about 1.3 GiB; D75's
  0.9 GiB had grown to 1.08 before M3. A packet that needs a new entry past a cap
  is counted in `Stats.Untracked`, not indexed and not drawn.
- **Queries** (D65, D35 provisional): exact at any window size, except `Pulses` (below). Each
  block keeps its packet and
  byte totals per protocol: `Activity` adds the totals of blocks wholly inside one bucket and
  scans the rest; `ProtocolActivity` (D72's legend) does the same for one window.
  Whole-capture `ConversationActivity` and `FlowActivity` come from per-flow totals. Windowed
  per-conversation and per-flow queries, `Lanes` and export's frame marking scan the records in
  the window, taking the index's read lock for one sealed chunk at a time so indexing and other
  queries go on between chunks; flows that appear during a scan are left out of it. The `…Ctx`
  forms of the activity queries stop within a block once their context is done. Keyed per-block
  summaries were measured at 0.9–1.0 entries per packet, no cheaper than the records. Spike S10
  on a 100M-packet index: `Activity(span, 400)` 8 ms cold, 2.4 ms warm (2M packets: 6 and 1 ms);
  windowed queries about 9M packets per second in the window.
- **Pulses** (D35 provisional): counted on a fixed grid, slice k being [k×width, (k+1)×width)
  from `Start`, so a slice that has ended never changes and the Graph pane keeps the slices it has.
  When the slices asked for lie in blocks holding more than 65,536 records (about 7 ms of
  scanning; counted from block totals before reading, unfiltered even for a filtered view), the
  call reads one block in k of each run of blocks lying in one slice, weights it by the blocks it
  stands for, and returns k as `Sample`; blocks crossing a slice's edge and the unsealed tail are
  read whole, so no slice with packets comes back empty. No number shown to the user comes from
  `Pulses`.
- **Cache lifecycle** (D66): least recently opened evicted first; an index over the whole cap lives
  for the session; cancelled indexes are discarded; a full disk stops indexing with an error;
  corrupt entries are rebuilt.
  - An entry is a folder named by the first 16 bytes, in hex, of a SHA-256 over the capture's
    absolute path (case-folded), size, modification time and the SHA-256 of its first 64 KiB.
    It holds `records`, `meta` and `opened` (the last time it was opened).
  - A new index is built in a `tmp-` folder and renamed into place when indexing ends; if the
    rename fails (another window won), the index is used for the session and deleted at close.
  - Reopening reads `meta` and checks every length, count, ID and the checksum; on any doubt the
    entry is deleted and the capture indexed again. A meta file larger than its records allow is
    refused unread; a table larger than its records or the caps allow, or totals that don't add up
    without overflow, are refused.
  - A block is checked when it is read: its CRC, its time range and order, and its flow IDs. A
    damaged block is reported through `Progress().Err` and its entry's `meta` deleted, so the
    next open of the capture indexes it again.
  - An entry is deleted by renaming it to a `del-` folder first; Windows refuses that while a file
    in it is open, so Clear and eviction skip an entry in use whole. Committing an entry, Clear
    and eviction hold the folder's `lock` file (`LockFileEx`, `flock` elsewhere), so two PulseMaps
    on one cache never race. A lock file that can't be opened or locked is an error, never
    ignored: `OpenCache`, `Open` and `Clear` return it (the app then opens the capture uncached
    and says why), and an index whose commit can't lock isn't kept (#12).
  - Clear and eviction leave `tmp-` folders being built alone and don't count them against the
    cap; a `tmp-` folder untouched for a day, or any `del-` folder, was left by a crash and is
    deleted.

## 5. Filter language (D13)

Our own small BPF-style language, implemented in Go, used for files and, later, for live capture
too. PulseMap never compiles real BPF and never needs a library to filter. v1's grammar (D67):

```
expr      = and { ("or" | "||") and }
and       = unary { ("and" | "&&") unary }
unary     = ("not" | "!") unary | "(" expr ")" | primitive
primitive = "ip" | "ip6" | "icmp"
          | ["tcp" | "udp"] [dir] ("port" N | "portrange" N "-" N)
          | "tcp" | "udp"
          | [dir] "host" ADDR | [dir] "net" CIDR | dir (ADDR | CIDR)
          | "finding" [NAME]
dir       = "src" | "dst"
```

- `and` binds tighter than `or`; `not` tighter than both.
- ADDR is an IPv4 or IPv6 literal, CIDR an address with a prefix length, N a number 0–65535.
  Host names and service names are not accepted (no lookups, D19). A v4-mapped IPv6 address, or a
  v4-mapped prefix of /96 or longer, matches its IPv4 form. A CIDR with host bits set
  (`10.0.0.1/8`) is an error that suggests the network, as in tcpdump (D37).
- Without `src` or `dst`, `host`, `net`, `port` and `portrange` match either side.
- `port` and `portrange` match TCP and UDP packets only; `tcp port 80` limits them to one.
  `icmp` matches ICMP and ICMPv6; `ip` IPv4 packets, `ip6` IPv6 packets.
- `finding` matches the flows of the served findings (both directions; time is not part of a
  filter, D67): of any kind, or of the kind (`finding scan.port`) or family (`finding scan`)
  named (D196 §4.3). An unknown name, or a `context` kind or family (they have no flows), is an
  error at the name. A watch rule can't use it (K5).
- No inherited qualifiers: `port 80 or 443` is an error at `443`. No byte offsets, `len` or
  link-layer primitives.
- An error names the token at fault by its byte offsets (`FilterError`). Expressions are at most
  4,096 bytes, nest at most 64 deep and hold at most 32 terms (primitives; D38): a
  filter is evaluated twice per flow, and 32 terms cost about 0.42 µs, so about 2.5 s at the
  3M-flow cap, against 30–85 ms for a filter of one or two terms. That evaluation runs on the
  view's pass, never on the caller (#10).
- **Applying a filter** (D67): it sees a packet's addresses, ports and IP protocol, which are fixed
  per flow and direction, so against the index it is evaluated twice per flow, giving a flow set.
  Every query of the filtered view masks by it. One background pass per filtered view first
  evaluates the flows, in steps and without the index's lock, so neither queries nor indexing
  wait for it (#10); then it builds the filter's block totals, so its `Activity` is as cheap as
  unfiltered once passed. A flow not yet evaluated matches nothing, so until the pass is done the
  view's answers may undercount but never overcount; once every flow is evaluated they are exact,
  by scanning before a chunk is passed and by block totals after. The view's `Progress` reports
  the pass: `Done` when it has caught up with a finished index. Spike S12: about 10M
  records per second from disk, about 110M from the block cache. `Stats` is never filtered.

## 6. Panes and layout

- **Multi-view layout** (D7, D40): every pane is equal and dockable: a tree of splits with a tab
  stack at each leaf, five drop zones when a tab is dragged, inside the main window only, one pane
  of each kind. Gio has no docking widget; we build one (M1 track B).
- **Window-wide bar** (D41): across the top: the command list and Open buttons, play, speed,
  clock, the filter field, capture status (or the last error), indexing or the filter's pass,
  and cancel. Cancel keeps what was indexed.
- **Filter field** (D120): Ctrl+F (the "Filter…" command) puts the caret in it; while it has the
  caret it takes every key but Escape, F6 and Ctrl chords, and Escape or a press in a pane leaves
  it. Each keystroke only parses: an error gives the field a warning border and a "!" mark,
  underlines the token at fault and writes the message under the field, over the panes. Enter
  applies a valid filter (the border then shows one is in effect); Enter on an empty field, or
  "Clear filter", clears it; Enter on the filter in effect does nothing. A text that parses but
  isn't the filter in effect says "Enter to apply" (an emptied field "Enter to clear") in the
  field, muted, with the plain border, caret or not (D135); while detection reruns, a filter in
  effect that uses `finding` says "updating…" there instead (D197(1)). ↑ and ↓ recall this
  session's applied filters; nothing is saved. Another capture opens unfiltered, the field empty.
  The bar's status names the capture and counts its packets, endpoints and conversations; where it doesn't fit, it
  gives way in words, never in numbers: the file name is shortened, then left out, then the counts take short units
  ("490 pkts · 40 endpts · 169 convs") (#48).
  Every pane's counts go through the filtered view; the bar shows "Filtering n%" while its pass
  runs, then "0 packets match" in the warning colour if nothing does; the Timeline then says "No packets match <filter>"; a window holding none of the matches says "No
  matching packets in the window". A replaced or cleared filter's view is released, so its pass
  stops.
- **Filter cheat sheet** (D213(3), #42): a "?" at the filter field's right end, F1 while the field
  has the caret, and the "Filter cheat sheet" command open a popup under the field (under the
  error message, if any), over the panes: "Filter language", an example of each keyword (`host`,
  `src`/`dst`, `net`, `port`, `tcp port`, `portrange`, `tcp` `udp` `icmp`, `ip` `ip6`,
  `finding`, `finding KIND`, `and`, `or`, `not`, parentheses) with what it matches, and "Addresses
  only, no names. Repeat the keyword: port 80 or port 443." It opens with the caret in the field,
  so a filter can be written while reading it. Escape closes it (the next Escape leaves the
  field), as do F1, the "?" again, and the caret leaving the field; a press on it reaches nothing
  below.
- **Filter to selection** (D89(5)): the command writes the selection into the field and applies
  it, matching exactly its packets: endpoints as `host` terms, a subnet whose every endpoint is
  selected as one `net` term; a conversation as `host A and host B`; a flow as each end's address
  and port in both directions (8 terms; ICMP `host A and host B and icmp`). Past D38's 32 terms, or
  for a flow of another IP protocol or of later fragments, the filter is left alone and a note
  under the field says why for six seconds or until the field is edited.
- **Exclude from filter** (D141(5)): appends `and not (…)` for the selection, written as Filter to
  selection writes it, to the filter in effect, `(<filter>) and not (…)`; with no filter, `not (…)`.
  It builds on the filter applied, not text pending in the field (D135). Past D38's 32 terms,
  the filter's and the selection's together, the filter is left alone and the note says why.
- **Right-click menus** (D141): a secondary press on an item opens a menu at the pointer, kept
  inside the window. An item not wholly selected is selected first; one already selected keeps the
  selection. The pane takes focus. The menu lists the pane's own commands that act on the
  selection, then the window's (Filter to selection, Exclude from filter, Export selected
  packets…, Export without decryption secrets…, Open in Wireshark), each with its shortcut and each also in the command list, then
  Copy, which puts the item's text on the clipboard: an endpoint's address, a conversation's two,
  a flow's protocol and its ends with their ports. Shift+F10 ("Open menu") and the Menu key open
  it for the focused pane's keyboard item, below its line; ↑ ↓ choose, Enter runs, Escape or a
  press outside closes it, and the window's shortcuts wait while it is open. Every menu, a pane's
  drop-downs too, that has more entries than the window has room for shows as many as fit and
  scrolls by the wheel and by ↑ ↓, with a bar at its right (D300). A pane joins by
  naming the item at a point and its keyboard item (`menuer`, pane.go's seam). The items are what
  a click selects: in the Graph a node (a folded one's Copy gives its prefix, and its menu offers
  Unfold or Fold), a summed edge (its conversations; Copy gives the two names) and a subnet's
  name (its endpoints; Copy gives the prefix); in the Matrix a cell and a label; a lane; a Flows
  row. The Graph has no keyboard item, so Shift+F10 opens nothing there. In the filter
  field the menu is Cut, Copy and Paste, Cut and Copy only with text selected; Shift+F10 there
  opens it under the field.
- **Command list** (D42): Ctrl+Shift+P lists every available action with its shortcut; a button
  opens it. Typing filters by words in any order; ↑ ↓ choose, Enter runs, Escape or a click outside
  closes. Shortcuts are dispatched from the same table, and while the list is open its search box
  takes every key. Pane commands: "Show <pane> pane" (reopens a closed one at its default place),
  "Close <pane> pane", "Reset layout". "Clear index cache" empties the cache off the frame,
  keeping entries in use, and the bar says it was cleared (§4).
- **Open capture** (D59): Ctrl+O, the Windows file dialog (`GetOpenFileNameW` through `syscall`,
  owned by the main window). The dialog and `Open` both run off the frame (D62); a capture that
  fails to open leaves the current one and says why in the bar. While "Opening x…" shows, a
  Cancel beside it ("Cancel opening") gives up on the open, and Ctrl+O may open another in its
  place; the abandoned open's result is dropped and its capture closed when it comes (an open
  stuck on a stalled share, #18). Captures open through the index
  cache (§4, #11); if its folder can't be created or used, the capture opens uncached and the bar
  adds "opened without the index cache" and why. If the uncached index has to stay in memory (no
  usable temp folder), the bar adds "index kept in memory" and why, as a warning (D152).
- **Docking** (D40): tabs show a × to close; a press moved 6 dp starts a drag; the outer quarter of
  a stack on each side is that side's zone, the middle the centre; a release outside every stack or
  Escape cancels. The default layout (D121): Graph, Matrix, Lanes and Flows as tabs in the main stack,
  Details in a column on its right (a quarter of the width), with Findings above it in that column
  (60/40, D198), the Timeline alone along the bottom (a quarter of the height); saved layouts are kept and "Reset layout" gives it. A reopened pane
  joins a stack holding one of its default stack-mates, or else a new stack on the side its
  default stack has, with that stack's share. Findings has no stack-mates: it goes above Details
  (60/40) when Details is open in a stack of its own, or else into a new column on the right, a
  quarter of the width (D170).
- **v1 panes** (D14):
  - **Graph**: endpoints and conversations, with pulses following the playhead.
  - **Matrix**: endpoint × endpoint activity.
  - **Lanes**: conversations over time, one row each.
  - **Timeline** (D125): the window's activity and the playhead, seek by click or drag; a 16 dp
    strip above shows the whole capture with the window as a framed bar. The wheel zooms about
    the pointer, Shift+wheel scrolls a tenth of the window per notch; on the strip, dragging the
    bar moves the window, dragging its edges resizes it, a press outside centres it there, a
    double-click shows the whole capture ("Show whole capture", Ctrl+0 with the Timeline
    focused). Playing past the window's end pages it forward by its width; a seek outside moves
    it to contain the playhead; a window the user moved off the playhead stays where it is, playing
    too, until the playhead comes into it or a seek (D310); while it is the whole capture it grows
    with indexing.
  - **Flows**: a sortable table of flows.
  - **Details** (D121(3), D89(4)): a summary of the selection in the window and filter, with no
    packets (D6). With nothing selected: the capture (file, size, first packet's clock time,
    packets and frames, what wasn't indexed, table counts) and what is shown (the window's ends as
    offsets and clock times, the filter, the traffic). One endpoint: address, subnet, traffic and its
    ten busiest conversations; one conversation: both ends, traffic and traffic each way, protocols and its ten busiest
    flows; one flow: protocol, ends and conversation, traffic, each way, and its first
    and last packet in the whole capture (D124). Several: how many, their traffic (a
    conversation between two selected endpoints counted once), how many have no packets in the
    window and filter, and the ten busiest. Listed ends, conversations and flows are items: a click
    or Enter selects one, Ctrl+click or Ctrl+Enter adds or removes it, ↑ ↓ move between them, Ctrl+C
    copies the pane as text. It ends with "Open in Wireshark". An endpoint's first and last seen
    are later.
- **Findings** (D148(5), D198), the seventh pane: detection starts when a capture opens, before
  any pane or filter sees it (D190(1)). With no list the pane says where detection stands: waiting
  for indexing (its per cent), detecting (a bar and steps done), nothing stood out, failed (why) or
  stopped. Over a list, a banner says when indexing was cancelled ("Partly read: … only what was
  read"), and another names, by title, the kinds not looked for because their packets couldn't be
  read (a damaged index, `Unread`), saying the log has why; with no list that sentence replaces
  "Every detector that is on ran over the whole capture". A list shows two lines a finding: a three-step strength meter in the findings' colour
  (coral red #ff6b6b dark, crimson #c8283c light), or an "i" for a context finding; the kind (a
  watch finding "Watch rule: <name>", named by the rules its list was made with, so an edit not
  yet run renames nothing) and its subject; then the summary, cut with "…" where the pane is too narrow, and its start at
  the line's right end. The subject is never cut while the kind can give way; the start is left out before the summary
  falls under 60 dp (#48). Above it a
  search field (every word must match: a subnet such as 10.0.0.0/24 by the subject's addresses
  and a MAC finding's addresses, which may have no endpoint; any other word anywhere in the
  finding's words), a strength menu (any, medium and up, high), a
  kind checklist of the kinds found (stays open while ticking; a box before each kind, ticked
  when it shows; the strength and sort menus tick the choice taken; boxes and ticks are drawn,
  as the Go fonts have no ✓), "In window" (a span meets the
  window) and "Matching filter" (packets in the filter; context findings stay); the controls wrap
  in a narrow pane. The footer counts what shows ("5 of 7 findings · 1 context", "n more not
  kept", "updating…" during a rerun, D197(1); "not saved: detection runs again next time" when
  the list isn't in the index cache though the cache is in use, C8: an uncached open is said in
  the bar) and holds the sort menu: strength (context last,
  then by start), time, kind. A click or Enter picks a finding: it selects its subject and moves
  the playhead to its start; the row stays lit while that selection holds (a finding with no
  subject, such as a MAC finding for an address with no IP traffic, selects nothing and stays lit
  until another selection). A right-click picks it
  without moving the playhead and opens the menu with the finding's commands and Copy (one with
  no subject: those and Copy, and the export commands if it has ARP frames). "Filter to this
  finding" (D191(8); not for a context finding or one with no flows) puts `finding <kind> and
  host A` in the filter field and applies it, as if typed: one conversation or flow names both
  ends (`and host A and host B`), several endpoints or more any of them (`and (host A or host
  B)`); past 31 hosts, or with no subject, `finding <kind>` alone; a watch rule's finding, the
  rule's own filter. It shows the flows of findings of that kind on those hosts, so others of
  that kind there show too. "Copy Wireshark filter" (D191(1), a MAC finding with ARP frames)
  copies `frame.number in {…}` of its frames, through the window whichever tab is in front.
  While a MAC finding is picked, Export and Open in Wireshark add its ARP frames (inside the
  window, D197(2)); one with no subject is a selection of its frames alone, exported by "Export
  selected packets…" ("Export shown packets…" waits until another selection). A capture of ARP
  alone has no span: there every frame the finding lists is exported, whatever the window; Ctrl+C copies the cursor's finding
  (kind · subject · time, then the summary). ↑ ↓ PageUp PageDown Ctrl+Home Ctrl+End move the
  cursor. Elsewhere (D192(2), D198(4)): the Graph rings each finding's subject (its endpoints, or
  a conversation's or flow's two ends; a folded node takes its strongest member) in the findings'
  colour, 1.5, 2.5 or 3.5 dp wide by strength; the Timeline marks every finding on the overview
  strip (a line over its spans, a tick at its start, taller the stronger) and with a small
  triangle at its start over the activity, and tints the selected finding's spans under the
  bars, which keep their colour (D232). Context
  findings are marked nowhere. Rings and marks follow the pane's Strength and Kinds choices: a
  finding they hide is neither ringed nor marked (D203); search and the two toggles narrow the
  list only. Every control is also a command (D42): "Search findings"
  (Ctrl+Shift+F; Escape leaves the field), "Findings strength…", "Findings kinds…" and the two
  toggles; each brings the pane to the front first. Where the toolbar is too narrow its controls wrap to a further line. While a rerun
  runs the footer says "updating…"; after a rerun that failed or was stopped, with the previous
  list still shown, it says "the last run failed" or "was stopped". The selected finding follows
  a rerun to its place in the new list (same kind, subject, protocol, rule and MAC rows), whether
  or not the pane is open. In a pane too small for its toolbar's widest control, or for the
  toolbar, the footer and two findings, it says "Too small for the findings: make the pane
  larger." (#36); narrower rows drop the start time before the kind, and the footer's count
  shortens with "…" before it meets the sort menu.
- **Detection settings** (D148(5), D172, D207), opened by hand only: by "Show Detection settings pane"
  or the last entry of Findings' Kinds menu, "Detection settings…"; it opens as a tab in
  Findings' stack, tabbed with Findings (D207; else beside Details, else in the Graph's stack),
  and no layout opens it by itself, old ones
  included. A line says detection runs again a second after the last change and the settings are
  saved in settings.json, with "Reset all to defaults" (off with nothing changed). Under each
  family's title, every kind: a box (on or off), its title and help, and a "Thresholds" button
  folding its numbers in and out ("Thresholds (2 changed)", or "(2)" where narrow). A threshold:
  its label, a number field, its unit, "· default n" and "Reset" when changed. A number out of
  range is kept to it and one that isn't a number uses the default, either said in the warning
  colour with a thicker field border. Narrower than 460 dp a threshold takes two lines (the label
  over the field). Only what differs from the defaults is saved (S2): a value typed back to its
  default leaves the file. The pane scrolls by whole rows (the wheel a row a notch, a press on the
  bar's track a page). While a field has the caret the window's shortcuts pause; Escape leaves
  it. Smaller than 280 × 150 dp (as high as a narrow watch rule, rows being drawn whole) it says "Too small for the settings: make the pane larger."
  Under the Watch rule kind, the watch rules (D148(1), D191(2), T4): two lines say a rule is a
  filter whose matching conversations become findings, and that rules are saved in settings.json
  with their filters, addresses included. Each rule: its name, "Strength: Low/Medium/High" (a
  menu), "At least n packets" and Delete (on one line from 620 dp, else a line each for the name,
  the strength and the packets), then its filter. A filter detection refuses (one that doesn't
  parse, or uses `finding`) is kept and saved but underlined, its field bordered in the warning
  colour, with "! <why>: this rule is left out until it is fixed"; an empty filter is no fault but
  says "Type a filter: until then the rule finds nothing." "Add rule" adds "Rule n" (the least n
  no rule is named),
  strength medium, scrolled to with its name selected; at 32 rules it is off and says "At most 32
  rules: delete one to add another." "Save filter as watch rule" (a command, available while a
  filter that can be a rule is in effect and under 32 rules) adds the filter in effect the same
  way and brings the pane. From the keyboard (D42, D43): Tab and Shift+Tab go through every
  control in order (Reset all, each kind's box and Thresholds, each open threshold's field and
  Reset, each rule's name, strength, packets, filter and Delete, Add rule), round the end and
  scrolled into view, drawn or not; with none of them focused the pane takes Tab while it is the
  focused pane. Space or Enter presses a box or button; while a control has the keyboard the
  window's plain-key shortcuts pause as for a field. A button with the keyboard has a 2 dp ring,
  a field a 2 dp border, in the focus colour. A button that goes when pressed hands the keyboard
  on: Reset to its field, Reset all to the first box, Delete to Add rule. A Strength menu opened by
  keyboard hands it back to its button. A warning (a rule's
  error, a threshold's note) is never shortened: it wraps onto as many lines as it needs, under
  its field, and its row grows; so do the rules' two notes, the only place rules are explained;
  a kind's help and hints may end in "…". A row taller than the pane makes
  it say it is too small.
- **Small panes** (#36, #39): no text overlaps another or is cut mid-word; a text that has no
  room shortens with "…" or is left out. Lanes' names take at most what leaves a few bars beside
  them and "Scale:" gives way before the chips; the Flows table's headers and cells shorten to
  their column and the pane's edge; the Graph's legend is left out where it would take more than
  half the pane's width or height, and the fitted view lays the nodes out beside or above it,
  whichever leaves the larger drawing, so in a fitted view it covers no node (D214; a panned or
  zoomed view may pass nodes under it); a tab's title shortens before its ×, and a tab with no room
  for a shortened title is left out with those after it, and when the tabs don't all fit the
  strip starts at the shown pane's tab, so it can always be switched or closed. Below a useful size a pane says "Too
  small for the … : make the pane larger." instead: the Matrix under three endpoints, Findings as
  above, Lanes without room for its chips, a lane, or 60 dp of names beside 40 dp of bars, Flows
  under the header, two rows and the footer or the protocol and 80 dp of A, the Graph under
  140 × 100 dp. A note that can't fit whole words in the pane is left out.
- **Times** (D121(1)): the bar and the Timeline's axis show offsets since the first packet
  (m:ss.mmm; in a capture an hour or longer, every offset is h:mm:ss.mmm, so the bar, the
  axis, Details and hover text share one format, D216; an offset before the first packet read, in
  an out-of-order capture, has a minus sign, -0:05.000, D301); Details and hover text show the offset and the clock time in
  local time with its UTC offset ("0:12.345 · 14:02:23.801 +03:00"; a date where a moment stands
  alone). No setting.
- **Selection and filter** are shared by every pane. Each pane kind registers its drawing and
  commands from its own file (the pane seam, D88); the window, filter, selection and one count of
  the window's flows, conversations and endpoints, made off the frame once the window has been
  still for 250 ms, are shared state every pane reads (D89, E2.3a). Escape clears the selection.
  A pane's own text field pauses the window's shortcuts while it has the caret, as the filter
  field does (only Ctrl chords and F6 work). A press on a pane's own field gives it the caret; a
  press anywhere else in a pane takes the caret out of every field (D172(6)).
- **Export and hand-off** (D6, D14, D122): "Export shown packets…" (with a selection "Export
  selected packets…"; "Export without decryption secrets…" does the same without pcapng
  decryption-secrets blocks, D147(5)) writes the packets that are selected, match the filter and lie in the
  window, in the source's format, to a file chosen in Windows' Save dialog (named
  `<stem>-export.<ext>`, the overwrite asked). "Open in Wireshark" writes them to
  `%LOCALAPPDATA%\PulseMap\handoff\` as `pulsemap-handoff-<stem>-<random>.<ext>`, the file made
  before the export pass, and opens that file in Wireshark, found in App Paths (HKLM, then HKCU),
  then `%ProgramFiles%\Wireshark`, then PATH, taken only as an absolute path to an existing `.exe`,
  and started with an argument list, unelevated, in its own folder (D147(8)). The stem is the capture's name without its
  extension, letters, digits, space, `.`, `_` and `-` kept, anything else `_`, at most 80
  characters; the extension is the format read (`.pcap` or `.pcapng`), whatever the name says; if it isn't found the bar says where it looked, and nothing
  is written. Both wait for indexing to finish, run one at a time off the frame with "Exporting
  n%" in the bar and "Cancel export", and say the result in the bar for at least eight seconds and until the next key press or click after them, input during them not counting (D147(6); "Exported n
  packets to x", "includes decryption secrets" in the warning colour when the file has them;
  "Wireshark wasn't found in App Paths, %ProgramFiles%\Wireshark or PATH"; on Windows, while
  another program holds the capture open for writing, "Can't export while another program is
  writing <capture>: close it and try again", D147(4)). An export writes what
  was shown when it started: a filter or selection changed meanwhile doesn't change it, and the
  old filter's view is released when it ends. A cancelled or failed export leaves no file, and
  opening another capture cancels it without the window waiting: the old capture closes once
  the export has stopped. Closing the window waits at most two seconds for it and for the indexer
  to stop. A capture whose indexing was cancelled can be exported once the indexer has stopped. Hand-off files whose Wireshark has exited are deleted at exit, the rest
  at the next start once a minute old, skipping any Wireshark still holds; the clean-up deletes
  only `pulsemap-handoff-` files and `.pulsemap-export-` leftovers, and nothing when the folder is
  a link or junction. Without an absolute `%LOCALAPPDATA%` there is no hand-off.
- **Layout persistence** (D17, D68): `layout.json` and `settings.json`, versioned; a bad file gives
  the default and is kept; "Reset layout" restores the default. Named layouts are later.
- **Keyboard** (D69): F6 moves focus between panes, Ctrl+Tab between tabs; Space, +, −, Home and
  End work everywhere; arrows go to the focused pane.
- **Graph pane in M1** (D70, D71, D72, D77–D85, D140): pan, zoom, fit, hover details; Barnes–Hut
  layout off the UI goroutine; every endpoint drawn, folded into subnets so the nodes fit the
  pane readably (about 150–300 at default size); nodes never overlap, sized by traffic with room
  for hubs; a subnet's endpoints pulled together and shaded behind, named by prefix; labels only
  where they collide with nothing; edges dim, the busiest few bright; unconnected groups packed in
  rows; a pulse shape per protocol (D74: TCP circle, UDP square, ICMP diamond, other triangle,
  3.5 dp) with a halo that quietens as the view gets denser (D84); a legend. In detail:
  - The tables are counted off the frame, at most twice a second while indexing. Every endpoint
    with packets in the view is inside exactly one drawn node (D140): its own, or a folded
    subnet's. Subnets fold on byte boundaries (/8, /16, /24; IPv6 every byte from /32 to /120, D144), each named by
    the narrowest boundary its endpoints share, so every unfold splits a node; the busiest node,
    by packets sent and received in the window, unfolds first (D85; ranked off the frame once the
    window settles). At most 500 nodes are drawn (N, D44, spike S13: the GPU's ceiling), and the
    pane has room for one per 64 × 64 dp on screen (D77, D81). At the fitted view the busiest
    open first; once the user zooms or pans, the folding follows the view (D143): subnets with no
    endpoint on screen fold, then the busiest drawn on screen open while the nodes on screen fit
    the room and at most 500 are drawn; zooming out folds the quietest on screen until they fit.
    An opened subnet draws only its parts on screen (D145); those off screen are one node for its
    rest, "10.1.4.0/24 · 30 more", drawn off screen where its busiest part is, as a muted ring
    with an ellipsis. Hovered, it says how many endpoints of the subnet are off screen; a click
    selects them; panning brings each part back as it comes on screen. A rest of one part is that
    part, and a rest of every part is the subnet itself, in its place. Folds stay nested: zooming in never folds a node in view; a pan folds and unfolds
    nodes at the view's edges. "Fit to view" goes back to the fitted folding. A note in the top left says "No
    packets match …" when the filter matches none.
  - The folding for 500 nodes is the one laid out. A coarser folding draws each node at the
    centre of the laid-out nodes it holds, so zooming in unfolds a node in place, its parts
    spreading from where it was, and moves no node it doesn't unfold (D84(4)); zooming out folds
    them back to their centre. A folded node is labelled "10.1.7.0/24 · 44" (prefix and endpoint
    count). An edge between two nodes sums the conversations between their endpoints;
    conversations within a node are not drawn.
  - Opening by hand (D142, provisional D113): a double-click on a folded node, or "Unfold
    (Graph)" with its endpoints selected, opens it whatever its traffic; it stays open through
    zooms, filters and recounts while a finished count still folds it and, once the user has zoomed or
    panned, while any of its endpoints is on screen; then it folds as any other (D143). Each node
    the user opened and those above it are open; while more than 500 nodes would be drawn, the
    other subnets fold again, quietest first. A part that lies inside a laid-out node is drawn on a sunflower
    spiral around the node it opened from, about one edge length apart, its busiest part where the
    node was, so nothing else moves. If the nodes the user opened alone need more than 500, the
    last opened shows its busiest parts that fit and one node for the rest, labelled
    "fd00::/64 · 300 more", and a note says "No room: 300 endpoints of fd00::/64 stay folded".
    "Fold (Graph)", with any of its parts selected, closes the subnet the user opened and any
    they opened inside it.
  - A node's share is the square root of its packets in the window over the busiest node's, so
    area follows packets (D85). Its room in the layout is 1 + 2 × share edge lengths (3 for the
    busiest), and two nodes keep the mean of their rooms apart. On screen a node's radius runs
    from 3 to 22 dp by share, but never past 0.35 of the distance to the nearest drawn node, so
    nodes never overlap (D78, D84, D140).
  - The layout pulls each subnet's endpoints (/24 for IPv4, /64 for IPv6) towards their centre
    and pushes subnets' centres apart; an edge pulls by (deg a × deg b)^−½, so the many edges of a
    shared server don't drag every client to the middle (D84). A folded node is a group of its own.
  - A subnet with at least 3 endpoints shown unfolded gets a faint shaded area behind them: each node's
    disc reaches 0.6 of the way to its nearest same-subnet neighbour (4 to 40 dp past the node),
    joined by bands along a spanning tree, filled once. Its prefix (such as 10.1.7.0/24) is
    written above the area, else below, where it collides with nothing; the largest subnets
    are named first, before addresses, and address labels keep off the names (D78, D84).
  - Every edge is dim: 0.6 of its tier's alpha, fading further as edges cover more of the pane (what runs
    off it doesn't count, #91), down to a fifth. Only the 12 edges with the most packets in the pulse window are drawn
    bright; the pulses show the rest of the activity (D82).
  - Pulses come from the engine's `Pulses` slices (D35), 32 to a pulse's crossing time; the pane
    keeps the slices it has and asks only for new or still-open ones. Each slice's conversation,
    direction and protocol is one pulse, leaving at the slice's middle. At most 2,000 pulses are
    drawn per frame (D44): those in the pane, evenly sampled beyond that. When the playhead is at the end of a capture
    indexed to its end, the pulses' clock runs on at the playing speed for one crossing (and half
    a slice), so pulses in flight finish their trip, none is left after it and none leaves; a
    pause elsewhere freezes them (D146). A pulse's halo has at most
    2.6 × its radius, shrinking to 0.35 of the node spacing on screen (never below 1.3 × the
    radius), and fades as the halos cover more of the pane (D84, amending D74). The frame's
    budget is CPU + GPU <= 16.7 ms.
  - The layout runs on its own goroutine and publishes positions about every 15 ms; drawn
    positions ease towards them, so merging or repacked groups move. The packing follows the
    pane's shape when it changes by more than 10 %.
  - The view fits the nodes drawn at the fitted view, easing, until the user drags to pan or turns the wheel to
    zoom about the pointer; "Fit to view" fits again, and so does a filter set or cleared (#41).
  - Hovering an endpoint rings it and shows its address with packets and bytes over the capture;
    hovering a folded node shows its packets and bytes with the rest of the capture and within
    it, what an endpoint sends itself included; hovering an edge shows "A ↔ B" with its totals and, when it sums more than one, the
    number of conversations.
  - Labels (addresses, or a folded node's name) go right of the busiest nodes, else left, only where a label and
    2 dp around it touch no node, finding ring, edge, other label, the legend or the note (D78,
    #49); at most 200,
    so zooming in shows more of them. When one endpoint is selected, its label is placed first
    and may cross edges, on a plate of the background colour. It goes right or left of the node,
    else above, below or on a diagonal; where nodes or rings leave it no room in any of those, no
    other label takes its places beside it, so none reads as its name (D240).
  - The legend, bottom left, lists TCP, UDP, ICMP and Other with their shape, colour and the
    packets in the pulse window (the last pulse-travel time up to the playhead, from
    `ProtocolActivity`, exact), traffic within folded nodes included; a last row, "Subnet", shows the shaded
    area's swatch.
- **Selection in the Graph** (P5, D89, D140): a click on a node selects its endpoint, or a folded
  node's endpoints; on an edge its conversation, or every conversation it sums (provisional
  D111); on a subnet's name every endpoint of the capture in that subnet;
  Ctrl+click adds or removes (several: all of them); a click on empty space clears; a press moved
  6 dp is a drag and pans. Selected endpoints get a thicker ring and selected conversations a
  wider edge, in the warm accent; endpoints and edges carrying selected packets in the window
  get a lighter warm ring or edge (D89(3)); a folded node or a summed edge shows its strongest.
- **The Graph and the filter** (D120, D320): the Graph counts, ranks, sizes and pulses through the
  filtered view. Endpoints and conversations with no matching packets are not drawn. On an indexed
  capture a new filter leaves the picture as it was until the filter has been applied to all of it,
  a few seconds on a large one, and then the layout moves on once from where it was; while the
  capture is still being indexed it is counted at once and again as the capture grows. The legend
  counts only matching packets. Clearing the filter draws everything again. A group the filter changes settles about
  as compact as a fresh layout of it: if its kept positions spread it much wider than its nodes
  need, it is shrunk towards its centre, keeping its shape, and warmed enough to travel its
  reach (net-large under udp had settled 2.5 times as wide, with tiny nodes).
- **Matrix pane** (D126(1)–(3), S25): the busiest endpoints in the window and filter (packets sent
  and received) that fit at 14 dp a cell, ordered by address so subnets form blocks (a subnet's
  border drawn), with "+k more endpoints, not shown". Under the grid that note and "rows send,
  columns receive" share a line when both fit, else take one each, shortened with "…" to the
  room; the key goes right of the grid only while at least three endpoints fit beside it, else it
  hides; and with room for fewer than three the pane says "Too small for the matrix: make the
  pane larger." instead of a grid (#36). A row's cell is the packets that endpoint sent
  to the column's: a square sized on a log scale to the busiest cell shown, in one colour ramp, with
  a key; hovering a cell gives its packets and bytes that way, a label the endpoint's totals. The
  counts are made off the frame from the window's conversation counts each way (at most 512
  endpoints ranked). A click on a cell with packets selects its conversation, on a label its endpoint;
  Ctrl+click adds or removes; elsewhere clears. With focus the arrows move a cell cursor, Enter
  selects its conversation and Ctrl+Enter adds or removes it. Selected endpoints' rows and
  columns are tinted and their labels warm with a bar; cells of conversations carrying selected
  packets are warm, lighter (D89(3)).
- **Lanes pane** (D126(4), S22, S25, S28): the 500 busiest conversations in the window and filter
  (packets), busiest first, one 34 dp lane each, scrolled by the wheel (three lanes a notch) or
  the keyboard. A lane is labelled "A ↔ B" with ↑ ↓ packet counts; its bars are packets per bucket
  across the window (3 dp a bucket), A→B (sent by the conversation's A) above the midline and B→A
  below; a bucket with packets is at least 1 px; the playhead is a line across the lanes. The
  scale is the user's, on the caption line or by command: one linear scale for all lanes (the
  default), a scale per lane, or one log scale for all lanes; the shared scales' peak is over all
  500 lanes, so it holds while scrolling. The scale is kept in `settings.json` (`lanesScale`). The engine scans the window
  off the frame (`View.Lanes`); a new window or filter cancels a scan, a grown capture lets it
  finish first, and a new width waits 250 ms still, the old lanes stretched meanwhile. The bars
  are drawn into an image when they change (S28). Hovering a bucket gives its time (offset and
  clock, D121(1)) and packets each way; a label, the conversation's totals. A click selects the
  conversation, Ctrl+click adds or removes; with focus ↑ ↓ and Page Up/Down move a lane cursor,
  Enter selects and Ctrl+Enter adds or removes. Lanes of selected conversations are tinted with a
  warm bar and warm bars; lanes carrying selected packets are tinted lighter with lighter warm
  bars (D89(3)).
- **Flows pane in M2** (D89(6), S21, D110): every flow with packets in the window and filter, from
  the shared count, in a table that draws only the rows in view. Columns: protocol, A, B
  (address:port, IPv6 in brackets, the address alone without ports), packets and bytes in the
  window, packets each way in the window (A→B is what the flow's A, which sent its first packet,
  sent), and first seen (a capture offset) and duration (first packet to last), both over the
  whole capture, not limited by the window or filter (D124). A copy gives first seen and duration
  in seconds. In detail:
  - Sorted by packets, most first; a header click sorts by that column (numbers most first,
    text A to Z), a second click turns it round; ties go by flow ID; addresses sort by address,
    then port. Each sort runs off the frame (about 0.7 s at the 3.1M-flow cap, S21) while the
    previous order stays drawn and the footer says "sorting…"; a new order keeps the cursor on
    its flow, at the same place in the pane. "Sort by <column> (Flows)" are commands.
  - A click selects a row's flow, Ctrl+click adds or removes it, Shift+click selects the rows from
    the last clicked to this one, a click past the columns clears (D89(1)). Selected rows are
    tinted with the warm accent and marked on the left (D89(3)).
  - With the pane focused: ↑ ↓ PageUp PageDown move the row cursor and Ctrl+Home, Ctrl+End go to
    the first and last row (Home, End and Space stay window-wide, D69); with Shift they select
    from the anchor to the cursor. Enter selects the cursor's row, Ctrl+Enter adds or removes it.
    Ctrl+C copies the selected flows' rows in the order shown, or the cursor's row with no flow
    selected, as tab-separated text with a header and exact numbers; made off the frame, it reaches
    the clipboard wherever the user has gone, unless something else was copied meanwhile.
  - The wheel scrolls 3 rows a notch, and parts of a notch, as a touchpad sends, add up, here and
    in every pane that scrolls by rows (#76); the scroll bar's thumb drags, a click on its track pages.
    The first row shown is kept as an index, so the last row lands exactly at any length. The
    footer counts the flows in the window.
  - The table scrolls sideways when its columns are wider than the pane (D206): Shift+wheel and a
    horizontal scroll bar; the header scrolls with the cells. In M3 the TCP-health columns
    (resent, zero window, duplicate ACKs, both ways summed, over the whole capture) come right
    after B→A, before first seen and duration (#40). A column partly in view shortens its text to
    the part shown; a column whose header can't be drawn shows no cells either (D232). The health headers are the kinds' titles ("Resent or out of order", "Zero
    windows", "Duplicate ACKs"); a cell is blank for other protocols and until indexing has ended,
    shows "+" when a way's count saturated at 65,535, and says "—" when the counts can't be
    trusted (many packets out of time order or captured twice), which the footer explains; "—"
    sorts as 0 and copies empty (D171). Copy writes the columns in table order.
  - Cell text is drawn from glyphs shaped once per character and kept (no kerning), one path per
    cell: shaping each new string made paging cost 6–16 ms of CPU (S21).
- **Rendering:** draw each style as one batched path per frame. Spike S2: per-shape drawing ran at
  36 fps, batched at 95 fps, for 1,000 nodes, 1,500 edges and 1,500 pulses.

## 7. Look and interaction (D16)

- Dark and light themes, following the Windows setting live, with a "Follow Windows / Dark /
  Light" setting and a dark title bar in dark mode (D73): the UI reads
  `HKCU\…\Themes\Personalize\AppsUseLightTheme` (missing means light) and a registry change
  notification on that key redraws the window in the new palette; the title bar is set through
  `DwmSetWindowAttribute` (attribute 20). The command list offers "Theme: follow Windows",
  "Theme: dark" and "Theme: light", saved in `settings.json`.
- Colour-blind-safe palette; colour never carries meaning alone.
- Accessible in v1 means (D43): the palette above, a second cue besides colour, full keyboard
  control and readable contrast. No screen readers in v1.
- A Windows contrast theme is followed live while the setting is "Follow Windows" (D340, #101):
  its window, text, disabled-text and link colours, and its highlight as the warm accent; outlines
  and rules take the text's colour. A colour that doesn't read on its window colour is moved
  towards its text colour until text is 4.5:1 and lines and marks 3:1. Protocol colours stay, the
  dark or the light set, whichever stands out more. "Theme: dark" and "Theme: light" keep their own.
- Text in the warm accent (labels of selected and connected items, warnings) is drawn opaque in a
  darker warm text colour where the accent itself is too light: at least 4.5:1 on the
  background, the surface and the selection's tints, in both themes (#48). The selection's tints
  are set per theme, light's stronger than dark's, since Gio blends in linear light (D232).
- Every action reachable from the keyboard: every action is a command in the command list
  (Ctrl+Shift+P), which the keyboard opens and drives (D42).
- **Keyboard** (D69): one pane has focus, shown by a warm 2 dp ring; a press anywhere in a pane
  or on its tab focuses it. F6 / Shift+F6 move focus between visible panes in reading order;
  Ctrl+Tab / Ctrl+Shift+Tab switch tabs in the focused pane's stack. Window-wide: Space play or
  pause, + and − speed, Home and End, Ctrl+O, Ctrl+F the filter field, Ctrl+Shift+P, Ctrl+W close
  the focused pane, Escape clear the selection.
  The arrows belong to the focused pane: in the Timeline ← and → step a twentieth of the window;
  in the Graph the four arrows pan a tenth of the pane. Ctrl+= (or Ctrl++), Ctrl+− and Ctrl+0 act
  on the focused pane (D125): the Graph zooms about its centre and fits to view; the Timeline
  zooms the window about its middle and shows the whole capture.
  A shortcut listens only while its command is available, so a key a pane doesn't want stays free.
  Docking by keyboard is in the command list: "Move pane left/right/up/down" (into the nearest
  stack on that side, else a new stack split off that side), "Move pane to next stack", "Grow
  pane" and "Shrink pane" (5 % of the innermost split). Shortcuts are not configurable in v1.
- Visual direction: **Observatory** (D52). Dark: blue-black with cool blue structure; light: pale
  blue-grey with navy. A warm playhead. Edges grow brighter and wider with their conversation's
  traffic; nodes are rings sized by traffic, servers reading as hubs; pulses carry the protocol colour (Okabe–Ito) with a
  soft halo that quietens in dense views; each subnet has a faint shaded area named by its
  prefix; addresses are labelled where they collide with nothing (D78, D84).

## 8. Command line (D9)

- `pulsemap [capture]`: open the app, optionally with a capture.
- `--at <time>`: place the playhead: an offset since the first packet (`90`, `1:30`, `1:02:03.5`) or
  an RFC 3339 time, no zone meaning local; placed once indexing reaches it, clamped to the capture
  with a note (D123). A malformed time goes to stderr and the bar.
  `--filter <expr>`: apply a filter; a bad one opens with its error shown in the filter bar and on
  stderr, nothing filtered (D120).
  The released exe is a windowed program (D197): started from a terminal it attaches to that
  terminal's console and writes its start-up messages (stderr) there, after the prompt has returned.
  Then, before its window opens, it lets go of the console, so neither Ctrl+C in that terminal nor
  closing it ends PulseMap; later messages go only to the log (#92, D332). Its exit code is
  seen only by a waiting start (`Start-Process -Wait`, `start /wait`); started from Explorer or a
  shortcut it opens no console. A redirected stderr stays in use to the end. The log keeps
  everything either way.
  Flags go before or after the capture; two captures, an unknown flag, or `--at`/`--filter`
  without a capture exit with code 2.
- `pulsemap --version`: print `pulsemap <version>` on stdout and exit 0, without opening the window
  (D253). Started from a terminal, the windowed exe attaches stdout to that console as it does
  stderr; a redirected stdout is kept.
- `pulsemap --help` or `-h`: print the usage on stderr and exit 0, without opening the window (D335).
- Later: `pulsemap stats <capture> --json` (headless statistics) and `-` for a pcap stream on stdin.

## 9. Settings and files

| What | Where | Notes |
|---|---|---|
| Layout | `%APPDATA%\PulseMap\layout.json` | Kept on uninstall (D18). Versioned JSON (D68): the dock tree (splits with fractions, stacks with tab order and active tab), the closed panes, the window's size in dp and whether it is maximised. Written through a temporary file and a rename once a change has been still for 1 s, and at exit |
| Settings | `%APPDATA%\PulseMap\settings.json` | Kept on uninstall. Versioned JSON: `theme` ("follow", "dark", "light"; D73), `lanesScale` ("linear", "lane", "log"; D126(4); unknown or missing reads "linear"), `findings` (detection's overrides, S2: `off`, `thresholds`, `watch`; only what differs from the defaults; an entry that can't be read is left out and logged, never the file; a change is saved and detection reruns 1 s after the last edit, S3; a capture opens with the saved ones). Two open PulseMaps share it: each save rereads the file, one copy at a time, and changes only the settings, thresholds, kinds and rules changed in that copy, off the frame (D311). "Reset layout" never touches it |
| Index cache | `%LOCALAPPDATA%\PulseMap\index\` | 10 GB cap, clearable (D23). Every capture opens through it; a folder that can't be used means uncached opens, said in the bar (#11) |
| Uncached records | `%TEMP%\pulsemap-<random>.records` | Only when a capture opens uncached (§4, D152): the index's records, nothing else, no capture path in the name; deleted when the capture closes or the process ends |
| Logs | `%LOCALAPPDATA%\PulseMap\logs\` | Rotated by run (D18, D160): one file per run, `pulsemap-<local time>-<pid>.log`, whose first line names the version, OS, architecture, Go release and pid; the 10 newest kept (one another instance holds open is skipped); at most 10 MB a run, then one line saying so and later lines on stderr only; a crash is appended past the cap. Everything logged also goes to stderr, where there is one (§8). No usable folder: stderr only, and the app runs on |

A layout or settings file that can't be read, or has another version, is renamed to `*.bad`, one
line is logged, and the defaults are used. A layout file is sanitised: unknown pane kinds and
repeats are dropped, fractions clamped to 10–90 %, depth capped at 16; a pane kind it never
mentions (closed or open) opens at its default place, except Detection settings, which opens only
by hand (D172).

## 10. Trust and security

- **No listener:** nothing on the machine or network can talk to PulseMap (D9).
- **No silent elevation:** PulseMap never elevates by itself. Later, live capture may offer an
  explicit "Run as administrator" that relaunches it through the Windows consent prompt (D55).
- **No network** except the opt-in update check (D19), with the proxy script (PAC) it may fetch
  first, and later opt-in DNS/GeoIP lookups. When Windows names a proxy script and `HTTPS_PROXY`
  is not set, each check first has Windows' auto-proxy service fetch that script from the server
  the user or admin set, and run it (D204, D165).
  The update check (D199, `internal/update`) keeps its own state in `%APPDATA%\PulseMap\update.json`
  (one that can't be read just now is tried again for 0.2 s, then left as it is, never written over,
  D330) and reads only the latest release's tag. Its proxy is `HTTPS_PROXY` when set, else the proxy
  script or fixed proxy set in Windows, never Windows' automatic detection (D204, D165); behind a
  proxy that asks for a sign-in (unless `HTTPS_PROXY` itself holds the name and password), or found
  only by automatic detection, it fails silently.
- **Hostile captures:** the main threat is a crafted capture file (D25): fuzzing, bounds-checked
  decoding, skip-and-count on malformed data, no unbounded allocation from file-supplied lengths.
- **Live capture** (later, D22) uses Npcap if it is installed and is the only feature that does.
- **DLLs from System32 only** (D230, #35): every DLL PulseMap loads by name comes from System32,
  never from the exe's folder, so a DLL planted beside `pulsemap.exe` (say, in Downloads) is never
  loaded: `golang.org/x/sys/windows.NewLazySystemDLL`, or for WinHTTP `LoadLibraryExW` with
  `LOAD_LIBRARY_SEARCH_SYSTEM32`. The gate refuses any other load by name outside tests. main's
  first call sets the process's default DLL search to System32 only, so a library's own load by
  bare name with default flags doesn't find a planted copy either; Gio's OpenGL fallback, which
  passes its own search flags, is built out with the `noopengl` tag.

## 11. Operations and distribution

- **Releases** (D10, D161, D169): GitHub Releases, built by `.github/workflows/release.yml` on a `v*`
  tag: CI's gate as its own jobs and, at the same time, `scripts/package.ps1`, which zips `pulsemap.exe`, `LICENSE` and `README.md` for
  amd64 and arm64 as `PulseMap-<version>-windows-<arch>.zip`, windowed (`-H=windowsgui`, D197(3)),
  the version stamped into the exe (`-X main.version`, logged at launch), with `SHA256SUMS.txt`,
  into a draft release, made only once the gate and both MSI tests pass, which the product owner
  publishes; a tag with a `-` (`v1.0.0-rc.1`) makes a prerelease. Run by hand, the workflow
  is a dry run, on a tag too, that keeps the zips as the run's artifact and publishes nothing. `go install`.
  Unsigned until code signing is decided (Q-3). From v1.0.2 every published file has a GitHub
  artifact attestation (Sigstore), made in the release job just before the draft, which
  `gh attestation verify <file> -R GamehunterKaan/PulseMap` checks (D341). Windows doesn't read it.
- **MSI** (D163, D200, D202): per machine, built with WiX 5.0.2 for x64 and arm64 and published
  with each release (not prereleases): `pulsemap.exe` in Program Files\PulseMap, on the system
  PATH, a Start-menu shortcut, publisher "GamehunterKaan". Each MSI upgrades the one before it and
  refuses an older one; an upgrade that fails leaves the old version installed (D333). The release workflow installs, has an upgrade fail, upgrades, refuses the downgrade and
  uninstalls each on its own architecture before the draft release is made, upgrading and
  uninstalling with PulseMap open. What a user sees then: neither asks to close PulseMap or to
  restart Windows; a PulseMap left open keeps running the old version (from its moved exe, which
  Windows deletes at the next restart) until it is closed, and the next start runs the new one.
  After an uninstall nothing is left in Program Files, the Start menu or Add/Remove Programs
  (D163(5)), except that an uninstall with PulseMap open may leave its open `pulsemap.exe` in
  place until the next restart deletes it (msiexec exits 3010, D261).
- **File associations** (D219): the MSI registers PulseMap for `.pcap` and `.pcapng` under
  right-click → Open with (a ProgID opening `pulsemap.exe "%1"`, `Applications\pulsemap.exe`,
  `Capabilities` and `RegisteredApplications`; never the extensions' `OpenWithProgids`, which
  leaves an extension's existing handler undecided, D260). Where no program handles an
  extension, PulseMap becomes its handler (where Windows recorded a handler before, it asks the
  user instead, D260); where one does (Wireshark), a double-click still opens
  it (D250). Uninstalling removes it
  all, and the handler only while it is still PulseMap's. The command "Make PulseMap the default for
  captures" (command list, and a button under "Reset all to defaults" in Detection settings)
  hands `ms-settings:defaultapps?registeredAppMachine=PulseMap` to the shell (a link, not a
  command line), or the Default apps page where that fails, since only the user can set a
  default (#52). The zip registers nothing.
- **Icon** (D166, D167): the logo, a constellation with a ringed endpoint on the dark plate, is
  drawn by `scripts/icon` (`go run ./scripts/icon`), which writes its SVGs, a `.ico` of 16, 20, 24,
  32, 40, 48, 64 and 256 px (16–24 px a simpler drawing), the README and social-preview PNGs, and
  `cmd/pulsemap/rsrc_windows_<arch>.syso`, the exe's icon resource, which Gio's window also uses.
  The MSI's Add/Remove Programs entry shows the `.ico`; its shortcut shows the exe's icon.
- **winget** (D164): the release workflow writes the manifest for `GamehunterKaan.PulseMap`
  pointing at the release's MSIs; it is submitted by hand, on the product owner's word.
- **Logs and crashes** (D18, D160): rotated logs (§9). At launch the app starts a second copy of
  its exe as the crash monitor, which waits on a pipe the Go runtime writes its crash output to. A
  panic on any goroutine or a fatal runtime error is appended to the run's log under
  `pulsemap: crashed:`, and the monitor shows a Windows message box: "PulseMap stopped because of
  an error it didn't expect." with the log's path and a request to attach it to an issue on
  github.com/GamehunterKaan/PulseMap. A clean exit, or the app being killed, ends the monitor
  silently. A window that fails (Direct3D 11 can't start, say) shows the same kind of box from the
  app itself, with the error in it, and exits with code 1. A monitor that can't start is logged and the app runs on without it. A build with
  `-tags crashtest` panics 5 s after it starts, for the hand check; releases never have the tag.
- **Updates** (D19, D199, D162): asked once at first launch, off unless the user agrees; at most
  one GitHub Releases check a day; it only shows a notice with a link, never downloads. `internal/update`'s
  `Check` asks `api.github.com/repos/GamehunterKaan/PulseMap/releases/latest` (the latest
  published release, never a draft or prerelease) only when the check is on, the build is a
  release (not `dev` or `0.0.0-dev.<sha>`), and 24 hours have passed since the last attempt or
  that attempt is in the future; it stamps the attempt first, sends only `User-Agent: PulseMap`,
  refuses redirects off `api.github.com`, waits at most 5 s to find a proxy (D165) and 10 s for
  the answer, reads at most 1 MB and only
  `tag_name`, which must be three numbers, with or without a `v` before them; it keeps the tag seen in `update.json` and
  answers from it until the next attempt, and builds the release's link itself. A failure (no
  release yet is a 404, a rate limit a 403 or 429) is returned for the log and never shown. A
  release is offered only if newer: 1.0.0 to a 1.0.0-rc.1 build, never an equal or older one; and
  never once the user has turned the check off, though its request was already out. The
  gate fails if any package but `internal/update` imports `net/http`.
  In the window (D210), in a release build only (a development build never checks, so it neither
  asks nor offers the command, D331): at first launch a strip along the window's top, not a dialog, asks "Check
  GitHub once a day for a newer PulseMap? It sends nothing about you or your captures." with
  [Check daily] and [No thanks]; closing the window unanswered asks again at the next launch. The
  command "Check for updates daily", ticked when on, changes the answer. A newer release shows in
  the same strip, "PulseMap <version> is out.", with [Open release page], which opens the link
  `internal/update` built in the default browser, and [Dismiss], which hides it until a newer
  version appears: `update.json` keeps the dismissed version, and the check offers nothing up to
  it. The strip pushes the panes down by its height; every pane keeps its place.
  It sits under the toolbar, 36 dp, its words left and its buttons right, a focus ring on a
  button reached by Tab. The check starts off the frame after the window's first frame, once a
  launch (or when the command turns it on); its error goes to the log only. Open release page
  opens only a `https://github.com/GamehunterKaan/PulseMap/releases/tag/<tag>` link, the tag as
  above, through ShellExecute. The command list shows the command's state as a box.
- **Uninstall:** the MSI removes the program; settings stay.

## 12. Platforms and build (D5)

- Windows 10 22H2 and Windows 11, x64 and arm64 (spike S6: Gio cross-builds to arm64 without cgo).
  CI runs the full gate on an arm64 Windows runner as well as an x64 one (D161). Render checks
  use the same references and rule on both; a picture with the Graph laid out on a capture is
  compared on x64 only, since the force layout places nodes differently on arm64 (D231).
- Current Go release (1.27 today). Always `CGO_ENABLED=0` on Windows.
- Built with Gio's `noopengl` tag (D168): the release, the gate and CI. Gio's OpenGL fallback
  would load ANGLE's DLLs from the exe's folder; Direct3D 11 draws without it. The gate fails if
  the tagged app still depends on `gioui.org/internal/egl`.
- Linux: the engine builds and its tests run in CI. No packaged app on Linux or macOS until a later
  milestone decides it.

## 13. Code layout

| Path | Owns | Owner from M1 |
|---|---|---|
| `cmd/pulsemap/` | the app binary: CLI, settings, logs, wiring | track B |
| `cmd/pmgen/` | test-capture generator; `cmd/pmgen/cases` builds the detection case captures (D190(3)): per family of finding kinds, a clean background (every connection opened and closed, every lookup answered, real windows and IPv4 identifications) with injected actors, snapped at 160 bytes, and a manifest of the findings it must produce (families: scan, conn, outlier, pattern, pattern.long-lived (62 minutes, for D184's hour), header, watch, icmp-msg, health, spike, mac, mac.arp-only (ARP alone, no IP packet, so no span), and one capture per context kind (`context.table-full`'s opened with the table caps at 1,000: `tableCap` in the manifest) with `.near` captures for the near misses that can't share it; kind, subject by address, from–to as offsets from the first packet, which is IP in every family but mac.arp-only; cross-triggers marked) and the near misses it must not, true by construction; importable by detect's tests (`cases.Generate(family, seed)`), and `pmgen -family F -manifest` writes one | track A |
| `internal/engine/...` | reading, decoding, index, aggregates, filter, queries | track A |
| `internal/ui/...` | Gio window, docking, panes, themes | track B in M1; tracks B and C in M2; track C in M3 (D190) |
| `internal/detect/...` | detectors, the detection pass, thresholds, each finding's wording (M3; the `Finding` type and its cache file are the engine's, D190) | track D |
| `internal/update/` | the opt-in update check: its state file, the request, the answer (D199) | track B (M4) |
| `testdata/` | small generated captures | track A |
| `scripts/` | gate and helper scripts | main session |
| `go.mod`, `go.sum`, `.github/` | module, dependencies, CI workflows | main session; tracks ask it to add a dependency |
| `SPEC.md`, `docs/` | spec, decisions, lessons, tests | main session; tracks edit their own sections |
| `spikes/` | throwaway measurements, ignored by git | anyone |

## 14. Roadmap

### M0: walking skeleton (main session, one track) — done (D57)
- [x] Tag `python-final` on the last Python commit; remove the Python code; Go module
      `github.com/GamehunterKaan/PulseMap`; MIT `LICENSE` (D1, D4).
- [x] `cmd/pmgen` generates pcap and pcapng captures (IPv4, IPv6, TCP, UDP, ICMP, malformed
      frames); small ones committed to `testdata/`. Its TCP carries a running sequence each way,
      acknowledging the other, with ACK (PSH with data) and a 64,240 window, so health counts
      nothing on it (net-small is regenerated with it; small, flows and malformed predate it and
      still hold zeroed TCP headers).
- [x] Engine reads pcap and pcapng and decodes Ethernet, IPv4, IPv6, TCP, UDP and ICMP; malformed
      packets counted, never fatal; first fuzz tests (D25).
- [x] Engine–UI contract written into §2 (Q-1).
- [x] `pulsemap file.pcapng` opens a Gio window: Graph pane above Timeline pane, one draggable
      splitter between them; play, pause, speed, seek.
- [x] Built with `CGO_ENABLED=0`; `go list -deps ./cmd/pulsemap` shows no `gopacket/pcap` (D22).
- [x] Two or three visual directions rendered in Gio; the product owner picks one (D16).
- [x] Gate script and GitHub Actions passing: Windows full with the headless render check, Linux
      engine-only. If Actions can't render without a GPU, record it and keep the render check
      local (Q-2).
- [x] Index speed measured on a generated 2M-packet pcapng, cold and warm cache, asserting the
      decoded protocol counts.

### M1: engine and docking (two tracks, D21)
- **Track A, engine** (`internal/engine/...`, `cmd/pmgen`, `testdata/`; decisions D30–D39):
  on-disk index and cache (D15, D23), progressive indexing with cancel (D24), time-bucket
  aggregates, filter language (D13), flow and conversation queries, fuzzing.
- **Track B, UI** (`internal/ui/...`, `cmd/pulsemap`; decisions D40–D49): docking (D7), layout
  saving and reset (D17), themes and keyboard (D16), the chosen visual direction, the full Graph
  pane, with a protocol legend and a second cue besides colour (D53), and groups that never talk
  to each other packed side by side (D53).
- Round M1-1 (D30–D34, D40–D43, D59–D64) adds to M1: our own readers, "Open capture", placeholder
  panes for M2's four panes, the window-wide bar and the command list.
- Landing order: track A's query API lands before track B wires panes to it; until then track B
  works against the M0 contract with in-memory data.
- Ownership and landing (D58): shared files (`go.mod`, `go.sum`, `.github/`, `scripts/`) are the
  main session's; a contract change (§2.1) is agreed by both tracks through the main session; each
  track pushes to master from its own worktree after the gate. Tracks start once the Advisor's
  blocking questions are answered.

### M2: the v1 panes (D86)
Matrix, Lanes, Flows, Details; shared selection; filter bar, with a filtered view's first query
off the caller (#10); export selection as pcap; open in Wireshark; `--at` and `--filter`; Timeline
zoom and scroll, so the window can be narrower than the capture; subnet folding in the Graph (#7).
- Tracks (D88): A engine (`internal/engine`, `cmd/pmgen`, `testdata`); B the window and time (the
  UI's shared files, `timeline.go`, `cmd/pulsemap`, shared state, filter bar, Details); C panes
  (Flows, Matrix, Lanes, a table widget, the Graph's files). B lands a pane seam and the shared
  state's signatures first; C's panes read them.
- Selection (D89): one kind at a time; highlighted in two strengths in every pane; counts, export
  and Wireshark act on packets selected, matching the filter and in the window; "Filter to
  selection" within D38's 32 terms. The Flows pane: every flow in the window, a virtual table.
- Round M2-3: the filter bar (D120); offsets in the bar and axis, both times in Details and hover,
  the six-pane default layout, Details without packets (D121); export and the Wireshark hand-off
  in the source's own format, secrets kept, one pass, `%LOCALAPPDATA%\PulseMap\handoff` (D122);
  `--at` (D123); first and last seen per flow (D124).
- Timeline zoom (D125): the activity shows the window, a strip above shows the whole capture; the
  wheel zooms, Shift+wheel scrolls, drag seeks; zoom keys follow focus; playing pages the window.
- Matrix and Lanes (D126): the Matrix shows the busiest endpoints that fit, by subnet then address,
  rows send and columns receive, a log-sized square per cell; Lanes' scale is linear and shared by
  default, per lane or log on the user's choice, kept in settings.
- Subnet folding (D140): adaptive on byte boundaries, every endpoint inside a drawn node, the
  busiest unfolding first as you zoom; a folded subnet is one node named "prefix · n", its prefix
  the narrowest byte boundary its endpoints share, so every unfold splits a node.
  Double-click or "Unfold" opens a chosen folded node; "Fold" closes it (D142).
  Zooming in unfolds the busiest nodes on screen, and nodes leaving the view fold back (D143);
  an opened subnet draws only its on-screen parts, the rest as one "· n more" node (D145);
  IPv6 folds byte by byte below /32, /40 … /120 (D144).
- Right-click menus (D141): on everything selectable, listing the commands that apply to the item
  plus Copy; right-clicking an unselected item selects it first; Shift+F10 or the Menu key opens it
  from the keyboard; "Exclude from filter" appends `and not …` for the selection.

### M3: Findings (D148, D149): done (D212)
Anomaly detection as a triage aid: findings graded low, medium and high, each explained in numbers
and one click from its packets; watch rules. Tracks A (engine), D (detection, `internal/detect`),
C (the Findings window) and B (M4, in parallel).
- [x] The engine–detect contract agreed and recorded in §2.1 (A, D).
- [x] The index keeps per-flow fields, per-packet TCP flags, TCP-health counts and MACs; every
  cached index is rebuilt once; the decoder's new fields are fuzzed (A).
- [x] Every detector of D148(2), each with a CI test on a generated capture holding a known
  positive and a known negative (A's generator, D's tests).
- [x] Detection runs when indexing ends, off the frame and cancellable; findings are cached under
  their own version and bounded against crafted captures (D).
- [x] The Findings pane with search, the strength menu, the kind checklist, sorting and both
  toggles; selecting a finding selects its subject and moves the playhead; Graph rings, Timeline
  marks; both themes, keyboard, render references (C).
- [x] The `finding` filter keyword (A, D).
- [x] The detector settings pane, kept in `settings.json` (C).
- [x] Watch rules (C, D).
- [x] Spikes at the table caps: the detection pass, indexing with the new fields, the shared
  record scan: time and memory within budget.
- [x] False alarms measured on the product owner's captures and on approved public sets, and the
  defaults tuned; results recorded.
- [x] Every acceptance box checked from `cmd/pulsemap` or by hand, not on a package's tests alone.

### M4: v1.0 release (D213): done (D254)
Logs and crash dialog, opt-in update check, MSI and winget, release workflow on a version tag,
arm64, README, a logo and app icon (#37), a long fuzz run; every DLL loaded from System32 only
(#35); the render checks passing on arm64 (#34); a filter cheat sheet (#42); the Graph legend
clear of nodes (#43); a leaner flow table measured (#32); an automated visual pass of every pane
and menu in both themes plus the product owner's minute on the release candidate. If time allows,
cheaper Graph drawing past 1,000 endpoints (#6, D86). Tracks B (release), C (window), D (Graph
drawing) and A (engine).

### Later
Live capture via Npcap if installed (D22); `stats --json`; stdin input; protocol breakdown;
DNS/GeoIP names (opt-in), with names from packet contents for findings (DNS query names, TLS
server names, HTTP hosts; their own milestone after v1.0, D148(8)); Linux/macOS packages; code signing (Q-3); named layouts.

## 15. Verification (D20)

- Engine, filter and layout logic: `go test`, with `-race` in CI (this machine has no C compiler, which `-race` needs).
- Readers, decoders and filter parser: Go fuzz tests, short in CI on every push, longer before a
  release (D25).
- Test captures come from `cmd/pmgen`, so there are no licence questions.
- Each pane: a headless Gio render check (spike S7 proved it locally).
- CI on GitHub Actions on every push: Windows x64 and arm64 full, Linux engine-only.
- Before each release: a manual visual pass by the product owner, recorded in the results log.

Which tests run where and when: [docs/test-plan.md](docs/test-plan.md).

## 16. Open questions

- **Q-1. The engine–UI contract.** Answered: SPEC §2.1 (D51).
- **Q-2. Can GitHub's Windows runners render Gio headless without a GPU?** Answered: yes; the
  render check runs in CI (results log, first CI run).
- **Q-3. Code signing.** SignPath Foundation's free signing for open source is the candidate; its
  terms are unchecked. The product owner decides at M3.
- **Q-4. Gate script contents.** Answered: D56.
- **Q-5. Live-capture details** (later milestone): how Npcap's absence is explained, and whether
  ETW deserves a second look after all (it was offered and declined in D22). Also how the
  "Run as administrator" relaunch of D55 is offered and what runs elevated.

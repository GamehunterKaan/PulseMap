# Test plan

Every test PulseMap needs, when it runs, and where. SPEC.md §15 says *how* things are verified;
this file says *which tests at which step*. Add a row whenever a feature lands, in the same commit.

## Where tests run

| Venue | What it is | Use it for | It can't do |
|---|---|---|---|
| **LOCAL** | The dev machine: Windows 11 (build 26300), x64, Go 1.27.3, Npcap installed (non-admin capture allowed), GPU present. Checked by spikes S1–S7. | Unit, race, fuzz, cross-builds, headless render checks, timing | Prove "works without Npcap" by absence (Npcap is installed): use `go list -deps` instead; a clean Windows 10 or arm64 machine |
| **CI** | GitHub Actions on `GamehunterKaan/PulseMap` (public; Actions enabled, all actions allowed: checked 2026-12-11 via the API). Windows and Ubuntu runners. First run passed 2026-12-11 (results log). | Every-push gate on a clean machine; Linux engine build and tests | Judging how anything looks (the render check only compares against references) |
| **HW** | The product owner at the keyboard on their own machine | Visual direction choice, manual visual pass before a release | Automation: keep it to a checklist |

Rules of thumb: anything visual is judged on **HW**; whether a build is clean of a dependency is
checked by `go list -deps`, not by uninstalling it; everything else runs **LOCAL** first, then CI.

## When tests run

| Cadence | Who starts it | What runs | Venue | Time / cost |
|---|---|---|---|---|
| **Before every push** | the gate script (M0 creates it, SPEC Q-4) | format, vet, tests (with `-race` only where a C compiler exists: not this machine), a short fuzz smoke per target, builds for windows/amd64, windows/arm64, linux/amd64 (engine) | LOCAL | target under 3 minutes |
| **Every push** | GitHub Actions | the same gate on clean runners: Windows full, Linux engine-only | CI | free (public repo) |
| **Weekly, while code changes** | the main session | fuzz each target 10 minutes | LOCAL | about 1 hour of machine time |
| **Before a release** | the main session, then the product owner | everything above; fuzz each target 1 hour; manual visual pass of every pane in both themes | LOCAL, HW | half a day |

Record each run other than the push gate in [test-results.md](test-results.md).

## Tests per milestone

Venue in bold is where the test *must* pass; others are optional confirmations.

### M0: walking skeleton

| Test | Proves | Venue |
|---|---|---|
| `pmgen` output round-trips: generated pcap and pcapng read back with the manifest's counts, endpoints, conversations and first and last timestamps | SPEC §3, §14 M0 | **LOCAL**; CI |
| Reader tests: pcap and pcapng from `testdata/`, IPv4, IPv6, TCP, UDP, ICMP decoded to the expected endpoints and conversations (flows come in M1) | SPEC §3, D12 | **LOCAL**; CI |
| Malformed frames in `testdata/` are counted per kind and skipped, reading continues | D25 | **LOCAL**; CI |
| Fuzz smoke: pcap reader, pcapng reader, decoder (short, in the gate) | D25 | **LOCAL**; CI |
| `go list -deps ./cmd/pulsemap` contains no `gopacket/pcap` | D22 | **LOCAL**; CI |
| `CGO_ENABLED=0` builds for windows/amd64 and windows/arm64 | D5 | **LOCAL**; CI |
| Engine builds and its tests pass on Linux | D5 | **CI** |
| Headless render check: Graph and Timeline panes against reference images, dark and light themes | D20, D52 | **LOCAL**, **CI** (Windows; Q-2 answered) |
| Opening a generated capture shows the Graph pane above the Timeline pane; splitter drags; play, pause, speed, seek work | SPEC §6, §14 M0 | **HW** |
| Visual directions shown; the product owner picks one | D16 | **HW** |
| Index pass timing on a generated 2M-packet pcapng, cold and warm cache | D15 | **LOCAL** (one-off, recorded) |

### M1 track A: engine

| Test | Proves | Venue |
|---|---|---|
| Own readers: pcap byte orders and resolutions, 64-bit timestamps, link type upper bits; pcapng sections in both byte orders, `if_tsresol` and `if_tsoffset`, obsolete Packet Block, a bad trailer skipped, no interface block ends damaged; huge records cost bounded memory; `Open` reads only the header (`TestPcap*`, `TestPcapng*`, `TestHugeRecordsAreNotBuffered`, `TestOpenReadsOnlyTheHeader`) | D30, D62, SPEC §3 | **LOCAL**; CI |
| Flows: keyed by protocol and endpoint:port pairs, A is the first sender, directions counted; `testdata/flows.pcapng` matches its manifest's flows (`TestFlows`, `TestCapturesMatchManifest`) | D31 | **LOCAL**; CI |
| Contract: Activity totals equal a scan, Pulses, cancel keeps what is indexed, queries while indexing (race in CI) (`TestActivityTotalsMatchScan`, `TestPulses`, `TestCancelKeepsWhatIsIndexed`, `TestQueriesWhileIndexing`) | D61, D62, D65 | **LOCAL**; CI |
| Storage: records round-trip; chunks whose times overlap give exact Activity, Packets order and per-conversation counts at many window sizes; filtered totals across chunks; per-protocol counts of a window, filtered and not (`TestRecordsRoundTrip`, `TestChunksOverlapAndQueriesAreExact`, `TestFilteredActivityAcrossChunks`, `TestProtocolActivityIsExact`) | D32, D33, D35, D65 | **LOCAL**; CI |
| Cache lifecycle: reopen without reading the capture, a changed file gets a new key, cancelled and too-large indexes are not kept, four kinds of damage rebuild, least recently opened evicted first, Clear (`TestCache*`) | D23, D66 | **LOCAL**; CI |
| Pulses on the grid: exact under the ceiling, equal to a `Packets` walk, two adjacent calls equal one; over it sampled deterministically, every slice with packets non-empty, totals within 5 % (`TestPulses`, `TestPulsesOnTheGrid`, `TestPulsesSampled`) | D35 | **LOCAL**; CI |
| Table caps: packets past a cap counted as untracked, the stats invariant holds (`TestTableCaps`) | D34 | **LOCAL**; CI |
| Filter language: matches, errors with positions, length and depth bounds; a filtered view's queries mask by its flow set (`TestFilter*`, `TestFilteredView`) | D13, D67, SPEC §5 | **LOCAL**; CI |
| Cache against races, damage and crafted entries: Clear from a second Cache while captures open, index and commit; entries in use skipped whole; crash leftovers deleted and not counted; damaged records (flow, time, size) reported and rebuilt at the next open; oversized meta refused unread, tables past the records or caps refused; totals that wrap refused (`TestCacheClearWhileOpening`, `TestCacheSkipsEntriesInUse`, `TestCacheLeftovers`, `TestCacheRebuildsDamagedEntries`, `TestMetaIsBounded`, `TestMetaTotalsDontWrap`) | D66, #9 | **LOCAL**; CI |
| Filter prefixes and bounds: v4-mapped prefixes match IPv4, host bits refused at the prefix, at most 32 terms, `host A` matches as its full prefix (`TestFilterNetPrefixes`, `TestFilterBounds`, `TestFilterHostIsFullPrefix`) | D37, D38, #9 | **LOCAL**; CI |
| Fuzz smoke: pcap reader, pcapng reader, `Open`, index meta and records with every query, filtered too; cache folder operations across two Caches with leftovers and damage; filter parser with matching invariants (`not (e)` is the opposite of e, e and e is e) (`FuzzReadPcap`, `FuzzReadPcapng`, `FuzzOpen`, `FuzzReadMeta`, `FuzzCacheOps`, `FuzzParseFilter`; short, in the gate) | D25, D66, D67, #9 | **LOCAL**; CI |
| `pmgen -network`: the engine reads back what the manifest says, same seed gives the same bytes, and the traffic is network-shaped: about `-hosts` endpoints, most packets to or from servers, 80 % of hosts with at most 10 partners, a scanner touching 200+ (`TestRoundTrip`, `TestDeterministic`, `TestNetworkShape`); the default mode's bytes are unchanged | D76, D64 | **LOCAL**; CI |
| `pmgen -snap`: frames cut to the snap length read back with the manifest's counts and wire bytes (`TestRoundTripSnap`) | D16 | **LOCAL**; CI |
| Query costs on a 100M-packet index, cold and warm block cache (S10) | D65 | **LOCAL** (one-off, recorded) |
| Indexing speed on a 2M-packet capture with many flows (S11) | D15, D30 | **LOCAL** (one-off, recorded) |
| Filter pass speed on a cached 2M-packet index (S12) | D67 | **LOCAL** (one-off, recorded) |
| Heap per endpoint, conversation and flow while indexing, to set the caps (S17) | D34 | **LOCAL** (one-off, recorded) |

### M1 track B: UI

| Test | Proves | Venue |
|---|---|---|
| Dock model: moving a pane to each of the five zones, closing, reopening at its default place, reset, the no-op drops, and 500 random moves keeping one of each pane and no empty stack (`TestDock*`) | D40, SPEC §6 | **LOCAL**; CI |
| Docking through the window with synthetic input (`input.Router`): a tab dragged onto another stack's zone moves its pane, a splitter drag sets the split, Escape cancels a drag, a click selects a tab (`TestDockDragMovesPane`, `TestRenderTabClickAndEmpty`) | D40, S15 | **LOCAL**; CI |
| Headless render check, dark and light: default layout with a capture, a drag over a drop zone, a placeholder pane, every pane closed | D20, D40 | **LOCAL**, **CI** |
| Command list: Ctrl+Shift+P opens it, typed words filter, ↑ ↓ choose, Enter runs, Escape closes; Space typed into it doesn't reach playback; no two commands share a shortcut (`TestCommand*`) | D42 | **LOCAL**; CI |
| Opening off the frame: the result arrives on a later frame and wakes the window; a failed open keeps the capture and warns in the bar (`TestOpenAsync`) | D59, D62 | **LOCAL**; CI |
| Index cache in the app: a capture opened once opens indexed at once from its entry, with the same stats; "Clear index cache" removes closed entries and keeps the one in use, and the bar says so; a cache folder that can't be created, that goes away, or no folder at all opens captures uncached with the bar saying so; a capture that can't be opened says why, not the cache (`TestOpenThroughCache`, `TestClearIndexCache`, `TestOpenUncachedWhenCacheFails`) | D23, D24, #11 | **LOCAL**; CI |
| Headless render check, dark and light: the bar with a capture, the command list open, the window with no capture | D41, D42 | **LOCAL**, **CI** |
| Layout and settings files: round trip; missing, unparsable and other-version files give the default and are kept as `.bad`; a hand-edited file is sanitised; a change is written once settled and at exit with no temporary files left; Reset layout leaves settings alone; Lanes' scale saved at once, unknown or missing read as linear (`TestLayout*`, `TestSettings`) | D17, D68, D126(4) | **LOCAL**; CI |
| Keyboard: F6, Shift+F6, Ctrl+Tab, Ctrl+Shift+Tab, Ctrl+W; the arrows seek only with the Timeline focused while Home and End work anywhere; a click focuses a pane; moving, resizing and closing panes by command; every available command is in the list (`TestFocusKeys`, `TestArrowsGoToTheFocusedPane`, `TestDockingByKeyboard`, `TestEveryCommandInTheList`) | D16, D43, D69 | **LOCAL**; CI |
| Headless render check, dark and light: the focus ring on the Timeline | D69 | **LOCAL**, **CI** |
| Theme: follows Windows' value until the setting fixes dark or light, the setting is saved, "follow" goes back to Windows (`TestThemeFollowsSetting`) | D16, D73 | **LOCAL**; CI |
| Graph layout: components found and packed without overlap, big groups above the strip of singles and pairs, deterministic, shaped to the pane, positions kept as the graph grows, groups merging on a new edge, coincident nodes; the layout goroutine settling while graphs and shapes arrive and a reader runs (`TestLayout*`, `TestLayoutWorker`, run with `-race` in CI) | D71 | **LOCAL**; CI (`-race`) |
| Graph pane: drag pans with the pointer, the wheel zooms keeping the endpoint under the pointer still, Fit to view; arrows pan only with the Graph focused, Ctrl+= / Ctrl+− / Ctrl+0; hover gives an endpoint's and a conversation's details; only the busiest N endpoints and the edges between them are drawn; the window's path (layout goroutine, counting off the frame, Close stops it) (`TestGraph*`) | D70, D71 | **LOCAL**; CI |
| Graph look: on net-small at 600×400 the room folds the endpoints into fewer nodes than laid out and unfolds more when zoomed in, leaving every node it doesn't unfold where it was (D77, D140, D84(4)); a separation set in the layout leaves no two nodes closer than it; shown nodes never overlap and labels collide with no node, label or box (D78) (`TestGraphReadable`, `TestLayoutSeparation`) | D77, D78, D140 | **LOCAL**; CI |
| Graph edges and structure: only the edges with the most packets in the pulse window are bright, busiest first (D82); heavier nodes keep more room in the layout; the subnet pull separates client groups that shared servers would mix (D83, D84) (`TestGraphBrightEdges`, `TestLayoutWeights`, `TestLayoutSubnetPull`) | D82, D83 | **LOCAL**; CI |
| Headless render check, dark and light: the Graph zoomed out past the fitted view, halos shrunk and faded, a subnet shaded and named (`TestRenderGraphDense`; the fitted view's shading of both subnets is in `graph_timeline`) | D84 | **LOCAL**, **CI** |
| Graph ranking: the busiest are the most packets sent and received in the window, counted there; a new window is ranked only once it has been still for 250 ms; playing and a Graph zoom keep the drawn set (`TestGraphRanksByWindow`, `TestGraphDrawnSetStable`) | D85 | **LOCAL**; CI |
| Pulse slices: the ring covers the window in order, keeps final slices as the window moves, drops those that leave, starts again for a new width, and its slices count every packet once (`TestPulseRing`) | D35 | **LOCAL**; CI |
| Headless render check, dark and light: the Graph zoomed in, hovering the busiest endpoint, with the "+k more" note and the legend | D70, D72, D74 | **LOCAL**, **CI** |
| By hand: the Graph on a large capture while it indexes and after: pan, zoom, fit, hover, labels, legend, groups merging; smooth at the window's real size | D70, D71 | **HW** |
| Docking by hand: drag tabs between stacks and to each zone, splitters, close with ×, outside-the-window release cancels | D40 | **HW** |
| By hand: rearrange, resize and maximise, quit and start again: the layout and window come back; Reset layout | D17, D68 | **HW** |
| By hand: switch Windows between dark and light while PulseMap runs: the window and its title bar follow; the theme commands | D16, D73 | **HW** |
| By hand, keyboard only: open a capture, play, seek, rearrange and reset the layout without the mouse | D16, D43, D69 | **HW** |
| By hand: open a large capture and let it finish indexing, quit, start again and reopen it: it opens at once; "Clear index cache", then reopen: it indexes again | D23, D24, #11 | **HW** |
| By hand: the bar's buttons, Cancel while a large capture indexes, the command list with the mouse, Ctrl+O's dialog (owned by the window, cancel and open) | D41, D42, D59 | **HW** |

### M2 track A: engine

| Test | Proves | Venue |
|---|---|---|
| A filtered view's flow set off the caller: while the filter's evaluation is held, every query answers at once and indexing finishes; the view then answers as an unheld one. Three states: part of the set evaluated (undercounts, never over, not `Done`), the set complete with no chunk passed (exact by scanning), the pass done (exact by block totals). A filtered view queried while indexing (race in CI) (`TestFilterNeverBlocksQueriesOrIndexing`, `TestFilterPassStates`, `TestQueriesWhileIndexing`) | #10, D67 | **LOCAL**; **CI** (`-race`) |
| A cache lock file that can't be opened is reported: `OpenCache` fails, and `Open` and `Clear` fail on a Cache whose lock file went bad later, while the capture still opens uncached (`TestCacheLockFailureIsReported`) | #12, D66 | **LOCAL**; CI |
| Each flow's first and last packet equals a walk of every packet in a capture whose chunks overlap in time, survives the meta file, and a time outside the span is refused (`TestFlowTimes`) | D124, D66 | **LOCAL**; CI |
| Export's copying: every other frame of each test capture copied reads back as exactly those frames, every frame of a pcap copies to the same bytes; a pcapng's section headers copied with their length unknown (also with a bad trailer), interface, name and secrets blocks copied and reported, statistics, custom and damaged blocks dropped, frames numbered as the index numbers them, sections in both byte orders; a capture shorter than its index refused; cancel stops it (`TestCopyFramesRoundTrip`, `TestCopyFramesBlocks`, `TestCopyFramesRefusesShortCaptureAndStops`) | D122, D32 | **LOCAL**; CI |
| Fuzz smoke: export's copy of any capture's odd frames reads back cleanly as exactly those frames (`FuzzCopyFrames`; short, in the gate) | D122, D25 | **LOCAL**; CI |
| Lanes: per conversation, direction and bucket, equal to a walk of every packet over windows of several sizes, unfiltered and filtered, chunks overlapping in time; repeated and unknown conversations get empty lanes; a cancelled query answers nil (`TestLanesAreExact`) | P4 | **LOCAL**; CI |
| Lanes cost on 2M- and 100M-record indexes, whole span and 1 % (S22) | P4 | **LOCAL** (one-off, recorded) |
| Flow and conversation activity each way equal a walk of every packet, whole span (totals) and a window (scan), filtered too; each flow's first and last packet are its own whatever the window (`TestActivityDirectionsAndFlowTimes`) | E2, D124 | **LOCAL**; CI |
| Export: the packets of a view in a window, exported and reopened, are the same packets (time, size, protocol), from a pcap with non-IP frames and fragments, a pcapng and a pcapng with a skipped damaged block; whole capture, a window, filtered, selected, both; refuses the capture itself (also by a hard link), an empty result, another capture's view, a released view, a cancelled context, a capture not opened from a file and a file changed since it was opened, leaving no file; progress reaches the bytes read of the file's size; a cancel mid-copy leaves no file (`TestExportRoundTrip`, `TestExportRefuses`, `TestExportProgressAndCancel`) | D122, D32, D90 | **LOCAL**; CI |
| Untrusted input (#18): an export refuses a cached index with a block that fails its check, and one whose frame number is past the file's size allows, instead of writing too few packets; refuses a capture written to during the pass (on Windows no program can open it for writing meanwhile, D147(4); elsewhere the size-and-time check); on Windows refuses while another program holds the capture open for writing and exports once it closes, and exports from a path past MAX_PATH with the extended (`\\?\`) form a system without long paths needs forced on a short path, local and UNC (`TestExportRefusesCaptureInUse`, `TestExportLongPath`, `TestExportExtendedPath`); an export without decryption secrets copies the same packets with no secrets block and says so (D147(5), `TestExportWithoutSecrets`); a cancelled copy stops within one read; a 24-byte pcapng section header is copied as it is, and 65 in a row don't refuse what the indexer read; a capture cut inside a final record over 1 MiB says so, not that it changed; `Open` and the cache refuse a folder and (Windows) a named pipe at once (`TestExportRefusesDamagedIndex`, `TestExportBoundsFrameNumbers`, `TestExportRefusesChangeDuringPass`, `TestExportCancelStopsReading`, `TestCopySmallSectionHeaders`, `TestCopyCutLargeRecord`, `TestOpenRefusesNotAFile`, `TestOpenRefusesPipe`); `FuzzCopyFrames` fails when export refuses a capture the indexer read to a clean end | #18 | **LOCAL**; CI |
| By hand: S20 rerun through `Export` on net-large (whole, 1 % window, one flow), each output read in full by tshark and reopened with the same packets | D122 | **HW** (one-off, recorded) |
| Abandoning activity queries: a cancelled windowed `FlowActivityCtx` or `ConversationActivityCtx` answers nil, the whole span (from totals) ignores the context, an uncancelled one equals the plain query (`TestActivityCtx`) | E2 item 2 | **LOCAL**; CI |
| Subnet folding (internal/ui/fold.go, for the Graph): every endpoint with packets 0 or more in exactly one node and the rest in none, a node's packets its members', busiest first, within room once the top level fits, a lone endpoint drawn as itself, a node named by the narrowest boundary its endpoints share, parents holding their nodes; cut equals a direct folding at every room; more room only splits nodes, and `at` finds each node's ancestor in a folding for less room (D84.4); the busiest subnet unfolds first, IPv6 on its own boundaries ; IPv6 byte by byte (D144): a /64 of 600 random or sequential addresses and a /48 of 600 active /64s open at room 500, no unfold makes more than 256 nodes (`TestFoldCutMatchesDirectFolding`, `TestFoldIsNestedInRoom`, `TestFoldBusiestFirst`, `TestFoldInclusion`; for D143, each tree node knows the node it unfolds from, `folding(open)` draws exactly the nodes not open under open ones, and opening nodes in any order under open ones only splits, closing only merges, down to a /64's 600 addresses (`TestFoldIPv6ByteByByte`, `TestFoldOpenSet`, `TestFoldOpenSetIsNested`); 6,000 endpoints: tree 2.3 ms, cut 57 µs (`BenchmarkFold`) | D140, #7 | **LOCAL**; CI |
| Selection views: endpoints, conversations, flows and their union select the right packets, combined with a filter; a selection of a selection view selects from its view; their activity scans and equals a walk; Release empties a filtered or selection view, stops the pass and releases selection views of a released view, never the capture's own; selection views queried while indexing (race in CI) (`TestSelectionViews`, `TestSelectionViewActivityIsExact`, `TestRelease`, `TestQueriesWhileIndexing`) | E2, D89 | **LOCAL**; CI |

### M2 track B: the window and time

| Test | Proves | Venue |
|---|---|---|
| Pane seam: every registered pane is drawn, reset on a new capture and stopped at Close, and its commands listen only while it is open (or focused) with a capture open; the Graph's and Timeline's tests and render references pass unchanged on it (`TestArrowsGoToTheFocusedPane`, `TestCommandShortcutsAreUnique`, `TestRender*`) | D88 | **LOCAL**; CI |
| Selection model: one kind at a time, replace, Ctrl+click toggle, add a range, another kind replaces, clear; Escape clears it but a tab drag's Escape only cancels the drag (`TestSelectionModel`, `TestEscapeClearsSelection`) | D89(1) | **LOCAL**; CI |
| Shared window and counts: the window is the whole capture until narrowed, clamped, a covering window is the whole capture; the shared count of a window equals the engine's per-conversation answer and the window's packets, by flow, conversation and endpoint; a selection lights exactly the conversations, flows and partners carrying its packets in the window; a new window is counted once still for 250 ms, a selection change reuses the count, a new capture forgets it all, a count for a replaced filter is dropped, and one still running is cancelled once the new filter has settled (`TestSharedWindow`, `TestSharedTotalsAndHighlight`, `TestSharedCountSettles`, `TestSharedDropsStaleCount`, `TestSharedCancelsStaleCount`) | D89(2)(3), S4, E2.3a | **LOCAL**; CI |
| Filter bar: Ctrl+F gives the field the caret and Space types into it; each keystroke parses and an error points at the token; Enter applies only a valid filter and the shared count and the Timeline then go through the filtered view; Escape leaves the field and keeps the selection; Enter on an empty field clears; ↑ recalls; "Clear filter" (`TestFilterBar`) | D120, S6 | **LOCAL**; CI |
| Text not applied: "Enter to apply" while typed and after Escape, gone once applied (spaces aside), back for a changed text, none for an error, "Enter to clear" for an emptied field (`TestFilterPending`); headless render check of the hint, dark and light (`TestRenderFilterPending`) | D135 | **LOCAL**; CI |
| Headless render check, dark and light: the filter field with an error (border, "!", underline, message) and with a filter in effect (`TestRenderFilterBar`) | D120, D16 | **LOCAL**, **CI** |
| Export: a filter's packets, then a conversation's in half the window, written in the source's format with exactly the shown count, the dialog offered `small-export.pcap`, the bar says what was written; a cancelled dialog writes and says nothing (`TestExport`) | D122(1)(3) | **LOCAL**; CI |
| Untrusted input (#18): hand-off and Save names from a cleaned stem and the format read (`notes.txt:cap.cmd` hands off as `pulsemap-handoff-notes.txt_cap-….pcapng`) (`TestExportNames`); the clean-up keeps other files, files under a minute old and everything behind a junction (`TestCleanHandoffDir`); Wireshark only as an absolute `.exe`, an empty or relative `%ProgramFiles%` or `LOCALAPPDATA` refused (`TestPickWireshark`, Windows); `--at` refuses NaN, hex floats and overflowing hours (`TestParseAt`) | D122, D123, D132 | **LOCAL**; CI |
| Opening another capture during an export returns at once and the old capture closes once the export stops; closing the window gives up waiting after `exportExitWait` and leaves the capture open (`TestExportStopsOffTheFrame`; fails when the frame waits) | #18 2b | **LOCAL**; CI |
| An open that never returns: Ctrl+O opens another in its place, "Cancel opening" gives it up, and its late result is dropped and its capture closed (`TestStuckOpen`; fails with Ctrl+O refused or the late result used) | #18 10b, D59 | **LOCAL**; CI |
| Right-click menu on a Details item: selected first unless already in the selection, at the pointer, the selection's commands then Copy (the conversation's addresses on the clipboard), Escape closes keeping the selection, none over a heading, an entry runs its command (`TestMenuOnItem`; fails without select-first or with it always); Shift+F10 and the Menu key open it below the keyboard's item (`TestMenuFromKeyboard`); kept in the window (`TestMenuPlace`); Copy's text for every flow, IPv6 in brackets (`TestItemCopyText`) | D141 | **LOCAL**; CI |
| Right-click menus in the Graph, Matrix, Lanes and Flows: a folded node's selects its endpoints, Copy gives its prefix, "Unfold (Graph)" is listed and opens it; a summed edge's selects its conversations; a Matrix cell's and label's, a lane's (bars and label) and a Flows row's select their item; Shift+F10 opens the cell, lane or row cursor's; the Flows header has none (`TestGraphMenu`, `TestMatrixMenu`, `TestLanesMenu`, `TestFlowsMenu`) | D141, D142 | **LOCAL**; CI |
| Exclude from filter: `(udp or tcp) and not (…)` shows exactly the filter's packets less the conversation's; `not (…)` with no filter; four flows with a filter don't fit 32 terms and the note says so (`TestExcludeFromFilter`) | D141(5), D108 | **LOCAL**; CI |
| The filter field's menu: Cut and Copy only with a selection, a right-click keeps the selection, Cut writes the clipboard, Paste inserts it, the caret returns, Shift+F10 opens it under the field (`TestFieldMenu`) | D141(4) | **LOCAL**; CI |
| Headless render checks, dark and light: a Details item's menu, the filter field's menu (`TestRenderMenus`) | D141, D16 | **LOCAL**, **CI** |
| Selected text in a text field stands out: the selection colour 3:1 against the field and the text on it 4.5:1 in both themes (dark 3.06 and 4.84, light 3.11 and 4.77), drawn in the filter field; render references `filter_selection` (`TestFieldSelectionVisible`; fails with Gio's default, 1.1:1) | D141, D16, #19 | **LOCAL**, **CI** |
| By hand: right-click items in every pane, Shift+F10 and the Menu key on a focused item and in the filter field, Cut, Copy and Paste with the real clipboard, Exclude from filter | D141 | **HW** |
| The bar's notice stays at least eight seconds and until a key press or click after them: a click at 2 s doesn't end it, a minute later it is still there, the next click ends it; a key press (the window's flag) ends one too (`TestNoticeStaysUntilInput`; fails if eight seconds end it, or if keys don't) | D147(6) | **LOCAL**; CI |
| Export and Open in Wireshark refused while another program holds the capture open for writing: the bar says "Can't export while another program is writing live.pcap: close it and try again", no file is left, and once it closes the export goes ahead (`TestExportRefusedWhileWritten`, Windows; fails with the engine's generic text) | D147(4) | **LOCAL**; CI (Windows) |
| "Export without decryption secrets…": a pcapng with a decryption-secrets block exports through the same Save dialog (`keys-export.pcapng`) with the same packets and no such block, and the bar has no secrets warning; the plain export still copies it and warns (`TestExportWithoutSecrets`; fails if the option isn't passed) | D147(5) | **LOCAL**; CI |
| Wireshark starts in its own folder with the file as one argument (`TestWiresharkCmd`; fails without the folder) | D147(8), D122(5) | **LOCAL**; CI |
| No export while indexing: on a 2-million-packet capture just opened, no export command is offered and Details' "Open in Wireshark" says to wait and writes nothing (`TestNoExportWhileIndexing`; fails without the guard) | D109 | **LOCAL**; CI |
| Open in Wireshark: two hand-offs under different names in the hand-off folder, Wireshark started on each with all shown packets; at exit the exited one's file is deleted and the open one's kept, the next start clears it; not found says where it looked and writes nothing; a failed launch leaves no file (`TestOpenInWireshark`); Details ends with it (`TestRenderDetails`) | D122(4)(5), D121(3) | **LOCAL**; CI |
| Export while things change: Cancel export during the dialog writes nothing and says so; a filter replaced or cleared during it still writes the old filter's packets, whose view lives until the export ends and is then released; closing the window waits and writes nothing (`TestExportWhileThingsChange`) | D122(3) | **LOCAL**; CI |
| Headless render check, dark and light: "Wireshark wasn't found in …" fits the bar at 1280×800 (`TestRenderExportNotice`) | D122(5), D16 | **LOCAL**, **CI** |
| By hand: on net-large, Export shown packets with a filter and a narrowed window, open the file in Wireshark and compare the count; Export selected packets; Cancel export midway leaves no file; Open in Wireshark from Details and the command; close PulseMap with Wireshark open, reopen, and check the hand-off folder | D122 | **HW** |
| A pane's own text field pauses Space while it has the caret, and not once the pane is closed; the command list names PageUp, PageDown, Home, End, Enter and Esc in words (`TestPaneTypingPausesShortcuts`, `TestCommandShortcutsAreUnique`) | D88, D42 | **LOCAL**; CI |
| Empty filter result: a host's filter draws bars; a window in a gap of its activity says "No matching packets in the window"; a filter matching nothing says "No packets match <filter>" and 0 in the bar; the replaced filter's view is released and answers nothing (`TestFilterEmptyResult`) | D120 | **LOCAL**; CI |
| Headless render check, dark and light: a filter matching nothing, the Timeline's note and "0 packets match" (`TestRenderFilterEmpty`) | D120, D16 | **LOCAL**, **CI** |
| Filter to selection: one endpoint is a host term and its packets; a whole subnet one net term; two conversations and four flows filter to exactly themselves with their packets; 17 conversations (34 terms) leave the filter alone with a note that an edit clears (`TestFilterToSelection`) | D89(5), D38 | **LOCAL**; CI |
| By hand: type filters on net-medium: an error while typing, Enter applies, every pane follows, Space and arrows don't leak while typing, ↑ recall, Clear filter | D120 | **HW** |
| Timeline zoom and scroll: the wheel zooms about the pointer keeping the time under it, Shift+wheel scrolls a tenth, a click seeks inside the window, the strip's bar moves, its edge resizes, a double-click shows the whole capture; ← → step a twentieth of the window, playing past the end pages the window, Home and End move it, Ctrl+= and Ctrl+0 act on the focused Timeline and leave the Graph alone (`TestTimelineZoomAndScroll`, `TestTimelineWindowFollowsPlayhead`) | D125 | **LOCAL**; CI |
| Headless render check, dark and light: the Timeline zoomed to a fifth, the bar on the strip (`TestRenderTimelineZoomed`) | D125 | **LOCAL**, **CI** |
| By hand: S27's steps on net-medium and net-large while indexing (PulseMap-notes\build\s27\HAND-CHECK.md), from master's build | D125 | **HW** |
| Command line: flags before or after the capture, two captures or an unknown flag refused (`TestParseArgs`); `--at` offsets and RFC 3339 times (no zone is local), malformed ones refused (`TestParseAt`); `--at` places the playhead, past the end clamps with a note, a clock time counts from the first packet, a bad one is in the bar; `--filter` applied, a bad one left in the field with its error and nothing filtered (`TestStartFlags`) | D120, D123 | **LOCAL**; CI |
| By hand: `pulsemap.exe net-large.pcapng --at 0:30 --filter "udp"` after "Clear index cache": the playhead lands at 0:30 once indexing reaches it, UDP only; `--filter "udp and hots 1.2.3.4"` opens with the error shown | D120, D123 | **HW** |
| Default layout and reopening: D121's default; a reopened pane joins an open default stack-mate, or takes its default side and share (the Timeline the bottom, Details the right); a saved layout lacking panes gets them the same way (`TestDockDefault`, `TestDockCloseAndReopen`, `TestLayoutSanitized`) | D121 | **LOCAL**; CI |
| Headless render check, dark and light: the default layout with a capture at 1280×800 (`TestRenderDefaultLayout`); the other window checks keep M1's two stacks | D121 | **LOCAL**, **CI** |
| Details: with nothing selected the capture (file, start as a clock time, counts) and what is shown (window as offsets and clock times, filter, traffic); one endpoint's address, subnet, traffic and ten busiest conversations, most first; a click on one selects it and shows its protocols and busiest flows; ↓ and Enter select an item, Ctrl+C copies the pane; one flow's protocol, ends, conversation, traffic each way, first and last seen; several endpoints count a conversation between two of them once, and say how many the filter or window hide; a selection outrunning the tables shows the capture; clock times in a fixed zone (`TestDetails*`, `TestTimeText`) | D121(1)(3), D89(4) | **LOCAL**; CI |
| Headless render check, dark and light: Details with the busiest endpoint selected, in the default layout (`TestRenderDetails`) | D121(3), D16 | **LOCAL**, **CI** |
| By hand: Details on net-large while it indexes and after: nothing selected, an endpoint picked in the Graph, a conversation and a flow picked from Details, several flows from the Flows pane, a filter hiding some; ↑ ↓ Enter and Ctrl+C | D121(3) | **HW** |

### M2 track C: panes

| Test | Proves | Venue |
|---|---|---|
| Flows pane: every flow with packets in the window once, most packets first; a header click sorts and turns round; every column sorts both ways with ties by ID; a click, Ctrl+click, Shift+click and a click past the columns select, toggle, take a range and clear, and the selected flow's conversation is lit; ↑ ↓ PageDown Ctrl+Home Ctrl+End move the cursor, Shift extends, Enter selects, Ctrl+C copies the rows, Home still rewinds; the wheel scrolls, the thumb dragged down shows the last row exactly, a new order keeps the cursor on its flow (`TestFlowsListsEveryFlow`, `TestFlowsSort`, `TestFlowsClickSelects`, `TestFlowsKeyboard`, `TestFlowsScroll`) | D89(1)(3)(6), D110 | **LOCAL**; CI |
| Flows' added columns: packets each way add up to the flow's and match the engine's, with a lopsided flow; first seen and duration are the flow's over the capture; every column sorts; the copy has nine columns (`TestFlowsListsEveryFlow`, `TestFlowsSort`, `TestFlowsKeyboard`) | D89(6), D124 | **LOCAL**; CI |
| Table cells from cached glyphs land where shaping the whole string puts them, at 1 and 1.5 px/dp (`TestCellTextMatchesShaping`) | D110 | **LOCAL**; CI |
| Headless render check, dark and light: the Flows pane with two rows selected and the cursor on another (`TestRenderFlows`) | D89(3)(6), D16 | **LOCAL**, **CI** |
| Selection in the Graph: a click selects the busiest endpoint and lights a partner, Ctrl+click takes it out, a click on an edge selects its conversation and lights its endpoints, a click on a subnet's name selects every endpoint of the capture in it, a drag pans and keeps the selection, a click on empty space clears (`TestGraphClickSelects`) | P5, D89(1)(3) | **LOCAL**; CI |
| Headless render check, dark and light: the Graph with the busiest endpoint selected, its partners and edges lit (`TestRenderGraphSelected`) | D89(3), D16 | **LOCAL**, **CI** |
| The Graph follows the filter: under `udp` it draws only endpoints and conversations with UDP packets, every one inside a node, their counts from the filtered view; clearing it draws the same set as before (`TestGraphFollowsFilter`; the Graph in `TestRenderFilterBar`'s `filter_applied` reference) | D120, SPEC §6 | **LOCAL**; CI |
| A changed group whose kept positions are far apart settles about as compact as a fresh layout of it (`TestLayoutRegathers`: stars filtered to a few nodes joined by a new hub) | D120, SPEC §6 | **LOCAL**; CI |
| Headless render check, dark and light: net-small (`pmgen -network -seed 1 -hosts 600 -n 6000 -rate 600 -snap 96`) laid out, then filtered to `udp`; every endpoint with UDP packets, and no other, is inside a node (`TestRenderGraphFiltered`); with a filter matching nothing the Graph says "No packets match …" (`filter_empty`) | D120, D16 | **LOCAL**, **CI** |
| Hand check: the Graph on net-large, Play, then apply `udp`: readable as unfiltered, no stretched groups | D120 | **HAND**, when the layout changes |
| Subnet folding: every endpoint with packets in the view is inside exactly one node, nodes busiest first and no more than the room; each edge sums the packets, bytes and conversations between its nodes, and those within a node are its inside traffic; folded nodes named "prefix · n" (`TestGraphFolds`, `checkFolding` in `TestGraphReadable`, `TestGraphFollowsFilter`, `TestRenderGraphFiltered`, `TestRenderGraphFolded`) | D140 | **LOCAL**; CI |
| A click on a folded node selects its endpoints and Ctrl+click takes them out; its tooltip gives its traffic with the rest and within it; a click on a summed edge selects exactly its conversations (`TestGraphFoldedSelects`) | D140, D111 | **LOCAL**; CI |
| Headless render check, dark and light: net-small folded at the fitted view, then zoomed in two notches (`TestRenderGraphFolded`) | D140, D16 | **LOCAL**, **CI** |
| A double-click opens the quietest folded node with room for 60: its busiest part where the node was, nodes the open didn't change unmoved, at most 60 drawn; "Fold (Graph)" closes it to the same folding and place (`TestGraphDoubleClickUnfolds`) | D142, D113 | **LOCAL**; CI |
| "Unfold (Graph)" on a subnet with more parts than room for 20: its busiest parts, one "· n more" node for the rest, every endpoint in one node, the note listing it (`TestGraphUnfoldTooBig`) | D142, D113(3) | **LOCAL**; CI |
| Headless render check, dark and light: net-small with a folded node opened by double-click and zoomed in on; then with room for 20 a subnet opened in part with the note (`TestRenderGraphOpened`) | D142, D16 | **LOCAL**, **CI** |
| Zooming at the quietest folded node, wheel notches over it, opens it down to its endpoints, within room on screen and the cap, every endpoint in one node, unopened nodes unmoved (`TestGraphZoomUnfoldsWhereYouLook`) | D143 | **LOCAL**; CI |
| Pulses at the capture's end: paused mid-capture with time passing they hold still; played from half a crossing before the end, they keep moving after the playhead stops at the end and none is drawn one crossing later (`TestPulsesFinishAtTheEnd`; fails on the code before #21's fix, where they froze mid-edge) | D146, #21 | **LOCAL**; CI |
| Hand check: net-large, Play to the end at 1× and at a faster speed; the pulses finish crossing and the edges go quiet; pause mid-capture and they freeze | D146, #21 | **HW** |
| The dim edges are drawn in pieces of at most 128 px that meet end to end along each edge, and their bounding area, what Gio's GPU fills, is at most two thirds of the whole edges' on net-small at the fitted view and 3 notches in (`TestGraphEdgePieces`; fails with edges drawn whole) | #23, D44 | **LOCAL**; CI |
| Pieces draw what whole edges draw: at most 10 pixels differ by more than 12 of 255, both themes, the fitted view and 3 notches in (`TestGraphEdgePiecesLookSame`; the renderer's own noise puts at most 3 there, a 1 px gap at each joint 20 or more) | #23 | **LOCAL**; CI |
| The Graph's frame on net-large with the dim edges in pieces and whole, the fitted view and 3 and 6 notches, 1280×800 and 1920×1200 at 150 %, the GPU waited on with an event query, the adapter and power logged (`spikes/frametime/zz_frametime_test.go.txt` with `spikes/gpu` and `spikes/fold/zz_qpc_test.go.txt`: `TestZZGraphPieces`) | #23, D44 | **LOCAL**, when the Graph's drawing changes |
| Zooming at every subnet folded at the fitted view opens it within 25 notches, with and without `udp`, the cap scaled to net-small (50, a tenth as for its endpoints); fails without D145 (11 and 8 of 17 never open) (`TestGraphZoomOpensEveryFolded`) | D143, D145 | **LOCAL**; CI |
| An opened subnet's parts off screen are one node for its rest: named "prefix · n more", off screen, holding exactly the parts not drawn, its tooltip saying they are off screen, a click selecting its endpoints, a pan to it drawing its busiest part on its own (`TestGraphRest`); its look in `graph_opened_part`, both themes | D145 | **LOCAL**; CI |
| net-large, Play: wheel at every subnet folded at the fitted view until it opens, with and without `udp` (`spikes/fold/zz_open_each_test.go.txt`, copied into `internal/ui` for the run) | D143, D145 | **LOCAL**, when folding changes |
| Zooming in after pans folds no node that stays in view; nodes on screen within room (`TestGraphZoomAfterPanNests`; fails with a folding that forgets the last one) | D143 | **LOCAL**; CI |
| A /64 of 600 sequential and of 600 random interface IDs opens a byte at a time with "Unfold (Graph)" down to one address, no step leaving a rest node (`TestGraphOpensBigV6StepByStep`) | D144, D142 | **LOCAL**; CI |
| Hand check: the Graph on net-large, Play; zoom in on a quiet subnet until it opens to its addresses; pan away and back; zoom out; "Fit to view" | D143 | **HAND**, when folding changes |
| Hand check: the Graph on net-large, Play; double-click a quiet folded subnet: it opens where it was, nothing else moves; zoom in on its parts; run "Fold (Graph)" with a part selected; open several and watch quiet ones fold | D142 | **HAND**, when folding changes |
| Folding measured: overlaps and node sizes on net-small and net-large, plain and `udp`, fitted and zoomed; live on net-large, the foldings cut while settling and the frame while zooming (`spikes/fold`) | D111, D44 | **LOCAL**, when folding or the layout changes |
| Hand check: the Graph on net-large, Play: folded subnets named and sized by traffic, none overlapping; zoom in on a subnet and it unfolds in place while the rest stay; zoom out and it folds back; hover and click a folded node and a summed edge; apply `udp` and clear it | D140 | **HAND**, when folding changes |
| Hand check: apply a filter from the bar, the Graph drops what it doesn't match and its legend counts only matching packets; clear it, everything returns | D120 | **HAND**, per release |
| Matrix: each drawn cell equals the packets its row sent its column by the engine's lanes, with a lopsided pair drawn; the busiest endpoints shown, in address order, the rest counted in "+k more" (`TestMatrixCells`); the same under `udp` (`TestMatrixFollowsFilter`) | D126(1)–(3), D120 | **LOCAL**; CI |
| Matrix: a click on a cell selects its conversation, Ctrl+click takes it out, a click on a row's or column's label selects its endpoint, Ctrl adds, a click on empty space clears (`TestMatrixClickSelects`); arrows move the cell cursor, Enter and Ctrl+Enter (`TestMatrixKeyboard`) | D89(1), D126 | **LOCAL**; CI |
| Headless render check, dark and light: the Matrix on small.pcap, then with its busiest endpoint selected and a cell hovered (`TestRenderMatrix`) | D126, D89(3), D16 | **LOCAL**, **CI** |
| Hand check: the Matrix on net-medium in the default layout; hover a cell and a label, click a cell and a label, apply and clear a filter, narrow the window on the Timeline | D126 | **HAND**, per release |
| Lanes: the busiest conversations, busiest first, each lane's packets each way equal to its window flows' (with a lopsided lane), buckets as the width asks, over a narrowed window too (`TestLanesCounts`); the same under `udp` (`TestLanesFollowsFilter`) | D126(4), D120 | **LOCAL**; CI |
| Lanes: the scale by chip and by command, saved as settings.json's `lanesScale` and read from it, kept across captures; each scale's heights (`TestLanesScale`); click, Ctrl+click, Page Down, ↑, Enter, the wheel (`TestLanesSelect`) | D126(4), D89(1) | **LOCAL**; CI |
| Headless render check, dark and light: Lanes on small.pcap, then with its busiest endpoint selected and a bucket hovered, times in UTC (`TestRenderLanes`) | D126(4), D89(3), D121(1), D16 | **LOCAL**, **CI** |
| The window's frame with Lanes and with the Matrix in front, playing, on net-large at 1920×1200 and 1.5 px/dp (`spikes/s28-lanes-frame`) | D44 | **LOCAL**, when either pane's drawing changes |
| Hand check: Lanes on net-medium in the default layout; play, scroll, hover a bucket, switch scales, click a lane, apply and clear a filter, narrow the window | D126(4) | **HAND**, per release |
| By hand: the Flows pane on net-large while it indexes and after: scroll with the wheel, the thumb and PageDown held; sort by each column; select by click, Ctrl, Shift and keys; Ctrl+C into a spreadsheet; apply a filter and narrow the window | D89(6), D110 | **HW** |
| By hand: select in the Graph by clicking nodes, edges and subnet names, with and without Ctrl, and see both highlight strengths in both themes; select in Flows and see the Graph light the flows' endpoints and edges | P5, D89(3) | **HW** |

### M2 close: rows the audit found missing

| Test | Proves | Venue |
|---|---|---|
| By hand: D147's export changes on `keys.pcapng`: the secrets warning, the notice staying until a key or click, "Export without decryption secrets…", refusal while another program writes the capture | D147 | **HW** |

### M3: Findings (D148, D149)

Each track adds its detailed rows when it lands a feature. The rows below are the milestone's
own and must pass before it closes.

| Test | Proves | Venue |
|---|---|---|
| Decoder: per-flow kinds of TCP packet each way, SYN-only and RST counts, TTL ranges, ICMP types, per-packet TCP flags, TCP-health counts, ARP frames and MACs, against tshark on the same captures | D148(3), (7) | **LOCAL**; CI |
| Fuzz smoke of the decoder's new fields and of the findings cache reader (short, in the gate); 10 minutes each weekly | D25 | **LOCAL**; CI |
| An index of the old format version is rebuilt once on open, and a findings cache of an old version reruns detection only | D148(3) | **LOCAL**; CI |
| One test per detector on a generated capture holding a known positive and a near-miss negative (`pmgen` grows floods, beacons, ARP spoofing, amplification, TCP retransmissions) | D148(2) | **LOCAL**; CI |
| A crafted capture that trips detectors millions of times: findings stay capped per kind, memory bounded, the pass finishes | D25, D148(3) | **LOCAL**; CI |
| Spikes at the table caps (3.1M flows, 1M endpoints, 100M packets): the detection pass, indexing with the new fields, the shared record scan; time and peak memory | D148(3), D75 | **LOCAL** (one-off, results log) |
| The `finding` filter keyword: parsing, errors at the token, the packets it selects | D148(5), §5 | **LOCAL**; CI |
| Headless render check, dark and light: the Findings pane, its search and toggles, Graph rings, Timeline marks, the detector settings pane | D148(5), D16 | **LOCAL**; CI |
| False alarms on the product owner's captures and on approved public sets: findings per kind per hour of traffic, each reviewed; defaults tuned | D148(9) | **LOCAL** (results log) |
| By hand: open a capture, find, search, select, filter to a finding, change a threshold, add a watch rule; both themes | D148 | **HW** |

### M3 track A: engine (D196)

| Test | Proves | Venue |
|---|---|---|
| The kind table: 46 names in 12 families, each `family.kind` in letters, digits and `-`, none a filter word; `KindByName` round-trips; `Context()` only for `context` (`TestKindTable`) | D192, D196 | **LOCAL**; CI |
| The findings state: phases, `Gen`, `Changes()`, a list and its `Gen` kept through a rerun, failed and stopped, `Partial` after a cancel, nothing after `Close` (`TestFindingsState`, `TestFindingsPartialAfterCancel`) | D196 | **LOCAL**; CI |
| `SetFindings` refuses each broken bound whole and keeps the list served; the kinds that may carry a rule, a protocol or frames; two watch rules on one flow set; the totals (10,000 findings, 1,000 a kind, 1,048,576 flow IDs) (`TestSetFindingsRefuses`, `TestSetFindingsTotalBounds`) | D25, D196 | **LOCAL**; CI |
| Marks per view: the capture's view, a filter through a finding's flows and a cut finding's subject, a direction with no packets, a selection view, a released view (`TestFindingsMarks`) | D196 | **LOCAL**; CI |
| The Seen bits per TCP flag set and per ICMP and ICMPv6 type and code (`TestTCPSeen`, `TestICMPSeen`) | D196 | **LOCAL**; CI |
| TCP health each way: resent and out of order, keep-alives left out, a sequence wrap, zero windows, RFC 5681 duplicate ACKs, a reused tuple starting afresh, repeats within 10 ms, TTL and RST ranges, saturation, fragments and ICMP (`TestHealth`) | D196 | **LOCAL**; CI |
| `FlowFacts`, `FlowTotals`, `Backwards` and `Repeats` from an indexed capture, nil before indexing ends, the same after a meta round-trip; meta refuses each broken fact (`TestFlowFactsIndexed`, `TestMetaRefusesBadFacts`) | D66, D196 | **LOCAL**; CI |
| `Capped` and `CappedAt` name the table that filled first and when (`TestTableCaps`) | D34, D196 | **LOCAL**; CI |

### M3 track D: detection (D196)

Unit tests on hand-built tables (`internal/detect`); the per-kind tests on pmgen captures with a manifest (PulseMap-notes\M3-pmgen-cases.md) join as track A writes them.

| Test | Proves | Venue |
|---|---|---|
| The settings table: 46 kinds in the engine's order, every family titled, every default inside its range (`TestDetectorsTable`, `TestEveryDetectorKindIsTheEngines`); `Normalize` drops unknown kinds and keys, clamps, keeps 32 rules (`TestNormalize`); the findings key moves with any setting but not with a default restated (`TestKey`) | D148(5), S2, S3 | **LOCAL**; CI |
| Scans with a positive and a near miss each: port, UDP, sweep, slow (both forms), and a slow scan never counted as a fast one; switched off or above its threshold finds nothing (`TestScans`, `TestScansOff`) | D148(2) | **LOCAL**; CI |
| The other flow-table detectors with a positive and a near miss each: repeated connections, fan-out, fan-in (graded low), beaconing (± 1 s against ± 18 s), long-lived, amplification, DNS-port volume, most one-sided, odd addresses (a DHCP discover isn't one), unusual IP protocols (IGMP isn't one) (`TestFlowTableDetectors`); two DHCP servers, one direction only grading a scan down a step, a table cap reached, and their near misses (`TestCaptureWideDetectors`) | D148(2), T3 | **LOCAL**; CI |
| The record scan: a capture-wide spike and not a 3 × one, a UDP spike and not a 5 × ICMP one, an endpoint and a conversation spike with their flows, not one under the packet floor, a broadcast storm and not steady mDNS (`TestRecordScan`); a 90 s gap and not a 20 s one (`TestGaps`) | D148(2) | **LOCAL**; CI |
| Bounds: 1,000 findings a kind keeping the heaviest, the rest counted; one identity merged; 16 spans keeping the longest; flows cut at 4,096 and kept whole in the kind's set (`TestFinishCapsAndMerges`, `TestMergeSpansKeepsTheLongest`, `TestToSetCutsFlows`) | D25, D196 | **LOCAL**; CI |
| On `net-small`: `Start` reaches done with the generator's scanner as a sweep and every finding described; `Rerun` with the sweep off drops it; `Stop` before indexing ends and `Close` during a pass end cleanly (`TestStartOnACapture`, `TestStopBeforeIndexingEnds`, `TestCloseDuringDetection`) | D148(3), D196 | **LOCAL**; CI |

### M3 track C: the Findings window

| Test | Proves | Venue |
|---|---|---|
| Findings in the default layout above Details, 60/40; a saved layout without it gets it there when Details stands alone, else the right column; Details reopens below an open Findings (`TestDockDefault`, `TestDockPlaceFindings`, `TestDockCloseAndReopen`, `TestLayoutSanitized`) | D198(2) | **LOCAL**; CI |
| What the pane says in each phase: none, waiting for indexing, detecting with a bar, nothing stood out (whole or partly read), failed, stopped (`TestFindingsStateWords`) | D148(5), D196 | **LOCAL**; CI |
| A stand-in list served through `SetFindings`: the order by strength, medium and up, a kind unticked, search by subnet, address, kind, family and words, "In window", sort by time; "Matching filter" waits for the marks and keeps context findings (`TestFindingsChoices`, `TestFindingsMatchingFilter`) | D148(5), D198(1) | **LOCAL**; CI |
| A click and Enter select the subject and move the playhead; a new list keeps the finding selected; another selection ends it; a right-click picks without moving the playhead and Copy copies the finding (`TestFindingsPick`, `TestFindingsMenu`) | D148(5), D141 | **LOCAL**; CI |
| Opening a capture starts detection at once and it reaches Done (`TestFindingsDetectionStarts`) | D190(1) | **LOCAL**; CI |
| Graph rings: each node ringed with the strongest grade of the findings whose subject holds it (endpoints, a conversation's or flow's ends), none for context findings (`TestFindingRings`) | D192(2) | **LOCAL**; CI |
| Headless render check, dark and light: the pane in the default layout with a finding selected, its subject ringed in the Graph, every finding marked on the Timeline's strip and at its start, the selected one's span tinted; and the list's end with the context finding (`TestRenderFindings`); wording from a fixed stand-in so detect's wording doesn't move the pictures | D198, D192(2), D16 | **LOCAL**; CI |

### M4 track B: release (D149)

| Test | Proves | Venue |
|---|---|---|
| A real process crashes, as the test binary run as the app (its log flags cleared first, as Gio does in the windowed build): a panic on a goroutine and a fatal runtime error are appended to the run's log under `pulsemap: crashed:` with their stack, and the crash monitor's dialog (a file in the test) names the log; a clean exit shows and logs nothing; the log's first line has its date and time and names the version (`TestCrashIsLoggedAndShown`) | D18, D160 | **LOCAL**; CI |
| Logs: one file per run named by time and pid, the 10 newest kept, a log another instance holds open doesn't stop the run (`TestOpenLogKeepsTheNewest`); past the cap one line says so and writes never fail (`TestCappedWriter`) | D160 | **LOCAL**; CI |
| Hand check: `go build -tags crashtest -ldflags=-H=windowsgui -o pm-crash.exe ./cmd/pulsemap` (windowed, as released), run `.\pm-crash.exe testdata\small.pcap`; 5 s later the window goes and a "PulseMap" message box says it stopped, with the log's path; that file under `%LOCALAPPDATA%\PulseMap\logs` ends with `pulsemap: crashed:` and `panic: crash test`. Then run the normal build, close it, and no box appears | D18, D160 | **HW**, per release |
| `scripts/package.ps1 -Version 1.0.0-rc.0`: two zips (amd64, arm64) holding `pulsemap.exe`, `LICENSE`, `README.md`, and `SHA256SUMS.txt` matching them; the exe logs `pulsemap 1.0.0-rc.0` at launch; a version that isn't one is refused | D161 | **LOCAL**, when packaging changes |
| The release workflow's dry run (`gh workflow run release.yml --ref <branch>`): the gate passes, the `dist` artifact holds both zips and the checksums, no release is made | D161 | **CI**, when the workflow changes and before each tag |
| The gate on a Windows arm64 runner (`windows-arm64` job), without `-race` (Go has none there) and, until #34 is settled, without `internal/ui`'s tests (`-NoUiTests`), whose pixel references are x64's | D5, D161 | **CI**, every push |
| The windowed build (`-H=windowsgui`), started with no standard handles from a process with a console, as a terminal starts it: `--nope` writes its error into that console and exits 2; with stderr redirected, the error goes there instead (`TestErrorReachesParentConsole`, which builds the exe and reads the console back from a windowless one) | D197(3) | **LOCAL**; CI |
| Hand check: from Explorer, double-click the released `pulsemap.exe` (from the release zip or `scripts/package.ps1`), and no console window opens beside PulseMap; from PowerShell, `.\pulsemap.exe --nope` prints the error after the prompt | D197(3) | **HW**, per release |
| Update check against a test server and a test clock: off or never asked makes no request (`TestOffNeverAsks`); at most one request in 24 hours, the stored answer meanwhile, a clock gone backwards asks again, the link built from the tag, not `html_url` (`TestOnceADay`); a 404 is stamped and not retried (`TestFailureIsStamped`); only newer releases, a release newer than its prerelease (`TestOnlyNewer`); development versions never ask (`TestDevNeverAsks`); odd tags, bad JSON and a body past 1 MB refused (`TestOddTagsRefused`); a redirect to another host refused unasked (`TestRedirectRefused`); turning it off during a request stands (`TestChoiceDuringCheckKept`); damaged and other-version files read as off (`TestStateFile`); only `User-Agent: PulseMap` sent | D19, D162, D199 | **LOCAL**; CI |
| Fuzz `tag_name`: accepted exactly when it is `v?` and three numbers of up to nine digits (`FuzzParseTag`; short in the gate) | D162, D25 | **LOCAL**; CI |
| Gate: no package other than `internal/update`, ours or a dependency's, imports `net/http` (checked to fail on a probe file importing it) | D19, D162 | **LOCAL**; CI |

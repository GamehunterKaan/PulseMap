<p align="center"><img src="scripts/icon/pulsemap-256.png" alt="" width="128"></p>

<h1 align="center">PulseMap</h1>

<p align="center"><em>Every packet, in motion</em></p>

<p align="center"><img src="docs/images/pulsemap-in-motion.webp" alt="A botnet capture's 4,241 endpoints around one busy host, packets streaming along every edge, then flattening into PulseMap's window" width="960"></p>

<p align="center"><sub>322,248 real packets from one capture. The 3D view was made for this clip; the app's Graph is flat.</sub></p>

A native Windows desktop app that shows how traffic moves in a packet capture: who talks to whom,
when, how much, and what stands out. It is for network engineers, security analysts and learners
who want the overview of a capture and a quick way around it. It points out what looks unusual
(scans, floods, beaconing, TCP trouble and more), and for packet-by-packet dissection it hands
what you pick to Wireshark.

PulseMap reads pcap and pcapng files, works offline, needs nothing else installed and has no
network listener.

**Status:** v1.0 is out; see the [Releases page](https://github.com/GamehunterKaan/PulseMap/releases).
The design is in [SPEC.md](SPEC.md) and the reasons behind it in
[docs/decisions.md](docs/decisions.md). The earlier Python version is kept at the `python-final`
tag.

![The Graph with findings ringed, Findings and Details beside it, the Timeline below](docs/images/graph-findings-dark.png)
*The Graph: who talks to whom, with findings ringed; Findings and Details on the right, the
Timeline and its window below.*

![The Matrix in the light theme](docs/images/matrix-light.png)
*The Matrix: rows send, columns receive, the selection's rows and columns marked.*

![Lanes, one row per conversation](docs/images/lanes-dark.png)
*Lanes: each busy conversation's packets over time, each direction on its own side.*

The clip and the screenshots show the Neris botnet capture from the
[CTU-13 dataset](https://www.stratosphereips.org/datasets-ctu13) (Stratosphere Laboratory, Czech
Technical University in Prague).

## Install

PulseMap runs on Windows 10 22H2 and Windows 11, x64 and arm64. Releases are on the
[Releases page](https://github.com/GamehunterKaan/PulseMap/releases); each has:

- **MSI** (`PulseMap-<version>-windows-amd64.msi` for x64, `-arm64.msi` for arm64): installs for
  all users into Program Files\PulseMap, adds it to the system PATH so `pulsemap` works in a new
  terminal, puts PulseMap in the Start menu, and adds it to right-click → Open with for `.pcap`
  and `.pcapng` files. Where no program opens those files yet, PulseMap does; it doesn't take them
  from one that does (such as Wireshark). To make PulseMap the default there, use "Make PulseMap
  the default for captures", which opens Windows' Default apps page. Installing a newer MSI upgrades the old one. It needs an administrator's
  approval.
- **Zip** (`PulseMap-<version>-windows-amd64.zip` or `-arm64.zip`): `pulsemap.exe`, to run from
  anywhere without installing or admin rights.
- **winget**, once the first release is in the winget catalogue:
  `winget install GamehunterKaan.PulseMap`.
- **From source**: `go install -tags noopengl github.com/GamehunterKaan/PulseMap/cmd/pulsemap@latest`,
  with Go 1.27 and `CGO_ENABLED=0`. Such a build calls itself `dev` and never checks for updates,
  nor asks to.
  The `noopengl` tag leaves out a graphics fallback that would load DLLs from the exe's folder.

`SHA256SUMS.txt` beside each release lists the files' checksums. PulseMap isn't code-signed yet,
so Windows SmartScreen and the installer's admin prompt name an unknown publisher. From v1.0.2,
GitHub also attests that each file was built by this repository's release workflow. To check one,
with the [GitHub CLI](https://cli.github.com/), signed in to any GitHub account:

```
gh attestation verify PulseMap-<version>-windows-amd64.msi -R GamehunterKaan/PulseMap
```

Uninstalling (Settings > Apps) removes the program and leaves your settings, layout, index cache
and logs.

## Open a capture

Open a capture with Ctrl+O, or name it on the command line. PulseMap indexes it in the background
and the panes fill in as it goes; the bar shows the progress and a Cancel, which keeps what was
indexed. The index is cached, so a capture opened before opens at once. Captures of any size open:
the index lives on disk, not in memory.

PulseMap decodes Ethernet, IPv4, IPv6, TCP, UDP and ICMP. Its endpoints are IP addresses; frames
without IP (ARP, LLDP and the like) are counted but not drawn, though ARP and IPv6 neighbour
discovery feed the MAC address findings. Malformed or truncated packets are
counted by kind and skipped, never fatal.

## Command line

```
pulsemap [--at time] [--filter expr] [capture.pcap | capture.pcapng]
```

- `--at` places the playhead once indexing reaches it: an offset since the first packet (`90`,
  `1:30`, `1:02:03.5`) or an RFC 3339 time (no zone means local time).
- `--filter` applies a filter, such as `--filter "tcp and host 10.0.0.1"`. A bad one opens with its
  error shown in the filter field, nothing filtered.
- Flags may come before or after the capture. Two captures, an unknown flag, or `--at` or `--filter`
  without a capture exit with code 2.
- `pulsemap --version` prints the version and exits.

PulseMap is a windowed program: started from a terminal it prints its start-up messages there, after
the prompt has returned, and then lets go of the terminal, which you can close; later messages are
in its log. Only a waiting start (`Start-Process -Wait`, `start /wait`) sees its exit code.

## The panes

Every pane shows the same capture through the same **window** (the time range shown), the same
**filter** and the same **selection**. A click on an item selects it, Ctrl+click adds or removes
it, and Escape clears the selection.

- **Graph**: endpoints as rings sized by their traffic and conversations as edges, with pulses
  moving along them as the playhead plays. Subnets are shaded and named; zoomed out, busy subnets
  fold into one node and unfold as you zoom in. Findings' subjects get a red ring.
- **Matrix**: the busiest endpoints against each other; each cell is what one sent the other.
- **Lanes**: the busiest conversations over time, one row each, on a linear, per-lane or log scale.
- **Timeline**: the window's activity and the playhead. Click or drag to seek, scroll to zoom the
  window, Shift+scroll to move it; the strip above it shows the whole capture, and both mark
  each finding's time.
- **Flows**: every flow in the window, sortable by any column, with each TCP flow's resent,
  zero-window and duplicate-ACK counts; Ctrl+C copies rows for a spreadsheet.
- **Details**: a summary of the selection, or of the capture and the window when nothing is
  selected; its listed endpoints, conversations and flows are selectable too.
- **Findings**: what stands out in the capture; see [Findings](#findings).

Panes dock: drag a tab onto another pane's edge or centre, close it with its ×, reopen it with
"Show … pane" in the command list, and "Reset layout" brings back the default. The layout is kept
between runs.

Times are offsets since the first packet (`1:02.345`); Details and hover text add the clock time in
local time with its UTC offset.

## Keyboard and commands

Every action is a command: Ctrl+Shift+P lists them all with their shortcuts, and typing narrows the
list. The main shortcuts:

| Key | Does |
|---|---|
| Ctrl+O | Open a capture |
| Ctrl+F | Edit the filter |
| Ctrl+Shift+F | Search the findings |
| Space | Play or pause |
| + and − | Speed up or slow down |
| Home, End | Move the playhead to the capture's start or end |
| F6, Shift+F6 | Move focus between panes |
| Ctrl+Tab | Switch tabs |
| Ctrl+=, Ctrl+−, Ctrl+0 | Zoom in, out, or fit, in the focused pane |
| Shift+F10 or the Menu key | Open the menu for the focused item (as a right-click does) |
| Ctrl+W | Close the focused pane |
| Escape | Clear the selection |

The arrows belong to the focused pane. Docking works from the keyboard too ("Move pane left",
"Grow pane" and so on).

## Filters

Ctrl+F puts the caret in the filter field. Enter applies the filter to every pane; Enter on an
empty field, or "Clear filter", removes it; ↑ and ↓ recall this session's filters. A mistake is
underlined as you type, with the reason under the field.

The language is PulseMap's own, in the style of tcpdump's:

```
tcp port 443
host 10.0.0.5 and not udp
src net 192.168.1.0/24 or dst host 2001:db8::1
icmp or (udp portrange 5000-5100)
```

- Words: `ip`, `ip6`, `tcp`, `udp`, `icmp`, `host ADDR`, `net CIDR`, `port N`,
  `portrange N-N`, each `host`, `net`, `port` and `portrange` optionally with `src` or `dst`.
- `finding` matches the flows of the findings: any (`finding`), one kind (`finding scan.port`)
  or one family (`finding scan`).
- Combine with `and` (`&&`), `or` (`||`), `not` (`!`) and parentheses; `and` binds tighter than
  `or`.
- Addresses are IPv4 or IPv6 literals: no host or service names, so nothing is looked up.
- `port 80 or 443` is an error: write `port 80 or port 443`.

"Filter to selection" turns the selection into a filter, and "Exclude from filter" adds
`and not (…)` for it.

## Export and Wireshark

- **"Export shown packets…"** ("Export selected packets…" with a selection) writes the packets that
  are selected, match the filter and lie in the window to a new file, in the capture's own format.
- **"Export without decryption secrets…"** does the same but leaves out a pcapng's decryption
  secrets; a plain export copies them and the bar warns that it did.
- **"Open in Wireshark"** writes the same packets to a temporary file and opens it in Wireshark,
  if it is installed. PulseMap deletes the file when it exits after Wireshark has, or at its next
  start.

Exports wait for indexing to finish and can be cancelled from the bar.

## Findings

When a capture has been indexed, PulseMap looks through it for what stands out and lists what it
found in the Findings pane. Detection runs on your machine, from the index, and its results are
kept in the index cache, so a capture opened again shows its findings at once.

It looks for 46 kinds of finding in 12 families:

| Family | For example |
|---|---|
| Scans | port scans, host and ping sweeps, slow scans, UDP scans, odd TCP flags |
| Connections | SYN floods, half-open, failed and reset-heavy connections, repeated short connections |
| Outliers | an endpoint talking to far more peers than the others (fan-out, fan-in) |
| Spikes | a second far busier than usual: the capture's, a protocol's, an endpoint's, a conversation's, broadcast or multicast |
| ICMP messages | ICMP bursts, many unreachable or time-exceeded messages, redirects, several routers advertising |
| Beaconing | connections to one service starting at evenly spaced times |
| Patterns | long-lived and most one-sided flows, amplification, heavy port-53 traffic, several DHCP servers |
| Headers | odd addresses, unusual IP protocols, small fragments, TTL changes |
| TCP health | resent or out-of-order segments, zero windows, duplicate ACKs |
| MAC addresses | a changed MAC, two MACs for one address, gratuitous announcements, address sweeps (from ARP and neighbour discovery) |
| Context | what to keep in mind when reading the rest: a gap in time, one direction only, out-of-order timestamps, packets captured twice, full tables |
| Watch rules | traffic matching a filter of your own (below) |

Each finding has a strength (low, medium or high, shown as a three-step meter; context findings
show an "i" instead), its subject (an endpoint, a conversation, a flow, a protocol or the capture)
and a summary in numbers, such as "reached 100 ports in 5s, 95 % unanswered or refused". A finding
is a lead, not a verdict: a busy server, a backup or a capture taken on one side of a link can
look unusual too.

- A click or Enter on a finding selects its subject and moves the playhead to its start. The Graph
  rings each finding's subject in coral red (crimson in the light theme), thicker the stronger,
  and the Timeline marks each finding's time; context findings are marked nowhere.
- Above the list: a search (Ctrl+Shift+F; a subnet such as `10.0.0.0/24` finds the findings about
  its addresses), a Strength menu, a Kinds checklist, "In window" and "Matching filter". Strength
  and Kinds also decide which findings the Graph and Timeline mark. The footer counts what shows
  and sorts by strength, time or kind.
- "Filter to this finding" applies a filter showing the flows of that kind of finding on its
  hosts, such as `finding scan.port and host 10.0.0.5`. "Copy Wireshark filter" copies a MAC
  finding's ARP frames as a Wireshark filter, and the export commands include them.

**Detection settings**, from the last entry of the Kinds menu or "Show Detection settings pane",
switches each kind on or off and changes its thresholds (how many ports make a scan, within how
many seconds, and so on). Detection runs again a second after the last change; only what differs
from the defaults is saved, and "Reset all to defaults" undoes it all.

**Watch rules** turn a filter into findings: every conversation the rule's filter matches, with at
least the packets you set, becomes a finding of the strength you choose. Add one with "Add rule"
in Detection settings, or with "Save filter as watch rule" while a filter is in effect. Rules are
saved in `settings.json` with their filters, addresses included; at most 32.

## Settings and files

| What | Where |
|---|---|
| Layout and settings (theme, Lanes scale, detection settings and watch rules) | `%APPDATA%\PulseMap\layout.json`, `settings.json` |
| Update check choice and the last release seen | `%APPDATA%\PulseMap\update.json` |
| Index cache, findings included (up to 10 GB; "Clear index cache" empties it) | `%LOCALAPPDATA%\PulseMap\index\` |
| Logs (one file per run, the last ten kept) | `%LOCALAPPDATA%\PulseMap\logs\` |

The theme follows Windows' light or dark setting unless you pick one with "Theme: dark" or
"Theme: light". A settings file PulseMap can't read is kept as `*.bad` and the defaults are used.
The index cache holds addresses, ports and times from your captures: it is as sensitive as the
captures themselves and never leaves your profile.

## Network and updates

PulseMap has no network listener, and its only network call is the update check, which is off
unless you agree to it. At first launch a strip along the window's top asks, with [Check daily]
and [No thanks]; the command "Check for updates daily" changes the answer later. Turned on, it
asks GitHub at most once a day whether a newer release exists and, if so, says so in the same
strip with [Open release page] and [Dismiss], which hides it until a newer release. It never
downloads anything, sends nothing but the request, and keeps quiet when it fails. It goes through the
proxy in the `HTTPS_PROXY` environment variable when that is set, otherwise through the proxy
script or proxy server set in Windows' proxy settings. It doesn't use "Automatically detect
settings", and it can sign in to a proxy only with a name and password written in `HTTPS_PROXY`
(`http://name:password@proxy:8080`), never with your Windows account.

## If PulseMap crashes

A message box says that PulseMap stopped and names that run's log file, where the details are.
Please attach the log to an [issue](https://github.com/GamehunterKaan/PulseMap/issues). It
contains your capture's path and what PulseMap logged about it, so look it over first.

## Accessibility in v1

- Protocol colours come from the Okabe–Ito palette, which stays distinct under the common kinds
  of colour blindness. Colour is never the only cue: each protocol's pulses also have their own
  shape (TCP circle, UDP square, ICMP diamond, other triangle), and the legend names them.
- Everything works from the keyboard. Ctrl+Shift+P lists every command with its shortcut; F6
  moves between panes, Ctrl+Tab between tabs, and the arrows go to the focused pane.
- Dark and light themes, with readable contrast, follow the Windows setting, and so do Windows
  contrast themes.
- Not in v1: screen readers get nothing from PulseMap's window.

## Not in v1

Live capture, reading a capture from stdin, host names (DNS) and locations (GeoIP), a protocol
breakdown, Linux and macOS builds, and code signing are later. Very large captures are indexed up
to about a million endpoints, 1.5 million conversations and 3 million flows; packets past those
limits are counted but not drawn.

## Building

Go 1.27, always with `CGO_ENABLED=0` on Windows, and with the `noopengl` tag:

```
go build -tags noopengl ./cmd/pulsemap
pwsh scripts/gate.ps1
```

The gate (format, vet, tests, a short fuzz run, builds for x64 and arm64) runs on GitHub's CI for
every push; run it here when you want the same checks before one.
`scripts/package.ps1` builds a release's zips and MSIs; see [CLAUDE.md](CLAUDE.md) for how the
project works.

Licence: [MIT](LICENSE).

<img src="scripts/icon/pulsemap-256.png" alt="" width="96" align="right">

# PulseMap

A native Windows desktop app that shows how traffic moves in a packet capture: who talks to whom,
when, how much, and what stands out. It is for network engineers, security analysts and learners
who want the overview of a capture and a quick way around it. For packet-by-packet dissection it
hands what you pick to Wireshark.

PulseMap reads pcap and pcapng files, works offline, needs nothing else installed and has no
network listener.

**Status:** v1.0 is not released yet; it is planned for the end of the M4 milestone. The design is
in [SPEC.md](SPEC.md) and the reasons behind it in [docs/decisions.md](docs/decisions.md). The
earlier Python version is kept at the `python-final` tag.

## Install

PulseMap runs on Windows 10 22H2 and Windows 11, x64 and arm64. Releases are on the
[Releases page](https://github.com/GamehunterKaan/PulseMap/releases); each has:

- **MSI** (`PulseMap-<version>-windows-amd64.msi` for x64, `-arm64.msi` for arm64): installs for
  all users into Program Files\PulseMap, adds it to the system PATH so `pulsemap` works in a new
  terminal, and puts PulseMap in the Start menu. Installing a newer MSI upgrades the old one. It
  needs an administrator's approval.
- **Zip** (`PulseMap-<version>-windows-amd64.zip` or `-arm64.zip`): `pulsemap.exe`, to run from
  anywhere without installing or admin rights.
- **winget**, once the first release is in the winget catalogue:
  `winget install GamehunterKaan.PulseMap`.
- **From source**: `go install github.com/GamehunterKaan/PulseMap/cmd/pulsemap@latest`, with Go 1.27
  and `CGO_ENABLED=0`. Such a build calls itself `dev` and never checks for updates.

`SHA256SUMS.txt` beside each release lists the files' checksums. PulseMap isn't code-signed yet,
so Windows SmartScreen and the installer's admin prompt name an unknown publisher.

Uninstalling (Settings > Apps) removes the program and leaves your settings, layout, index cache
and logs.

## Open a capture

Open a capture with Ctrl+O, or name it on the command line. PulseMap indexes it in the background
and the panes fill in as it goes; the bar shows the progress and a Cancel, which keeps what was
indexed. The index is cached, so a capture opened before opens at once. Captures of any size open:
the index lives on disk, not in memory.

PulseMap decodes Ethernet, IPv4, IPv6, TCP, UDP and ICMP. Its endpoints are IP addresses; frames
without IP (ARP, LLDP and the like) are counted but not drawn. Malformed or truncated packets are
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

PulseMap is a windowed program: started from a terminal it prints its messages there, after the
prompt has returned, and only a waiting start (`Start-Process -Wait`, `start /wait`) sees its exit
code.

## The panes

Every pane shows the same capture through the same **window** (the time range shown), the same
**filter** and the same **selection**. A click on an item selects it, Ctrl+click adds or removes
it, and Escape clears the selection.

- **Graph**: endpoints as rings sized by their traffic and conversations as edges, with pulses
  moving along them as the playhead plays. Subnets are shaded and named; zoomed out, busy subnets
  fold into one node and unfold as you zoom in.
- **Matrix**: the busiest endpoints against each other; each cell is what one sent the other.
- **Lanes**: the busiest conversations over time, one row each, on a linear, per-lane or log scale.
- **Timeline**: the window's activity and the playhead. Click or drag to seek, scroll to zoom the
  window, Shift+scroll to move it; the strip above it shows the whole capture.
- **Flows**: every flow in the window, sortable by any column; Ctrl+C copies rows for a
  spreadsheet.
- **Details**: a summary of the selection, or of the capture and the window when nothing is
  selected; its listed endpoints, conversations and flows are selectable too.
- **Findings**: see below.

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

*To come with M3: what the Findings pane shows and how to tune it.*

## Settings and files

| What | Where |
|---|---|
| Layout and settings (theme, Lanes scale) | `%APPDATA%\PulseMap\layout.json`, `settings.json` |
| Update check choice | `%APPDATA%\PulseMap\update.json` |
| Index cache (up to 10 GB; "Clear index cache" empties it) | `%LOCALAPPDATA%\PulseMap\index\` |
| Logs (one file per run, the last ten kept) | `%LOCALAPPDATA%\PulseMap\logs\` |

The theme follows Windows' light or dark setting unless you pick one with "Theme: dark" or
"Theme: light". A settings file PulseMap can't read is kept as `*.bad` and the defaults are used.
The index cache holds addresses, ports and times from your captures: it is as sensitive as the
captures themselves and never leaves your profile.

## Network and updates

PulseMap has no network listener, and its only network call is the update check, which is off
unless you agree to it when PulseMap first asks. Turned on, it asks GitHub at most once a day
whether a newer release exists and, if so, shows a notice with a link. It never downloads
anything, sends nothing but the request, and keeps quiet when it fails. It goes through the
proxy in the `HTTPS_PROXY` environment variable when that is set, otherwise through the proxy
script or proxy server set in Windows' proxy settings. It doesn't use "Automatically detect
settings", and it can't sign in to a proxy that asks for a password.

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
- Dark and light themes, with readable contrast, follow the Windows setting.
- Not in v1: screen readers get nothing from PulseMap's window, and Windows contrast themes are
  not followed. Contrast themes will be looked at again before v1.0 (D43).

## Not in v1

Live capture, reading a capture from stdin, host names (DNS) and locations (GeoIP), a protocol
breakdown, Linux and macOS builds, and code signing are later. Very large captures are indexed up
to about a million endpoints, 1.5 million conversations and 3 million flows; packets past those
limits are counted but not drawn.

## Building

Go 1.27, always with `CGO_ENABLED=0` on Windows:

```
go build ./cmd/pulsemap
pwsh scripts/gate.ps1
```

The gate (format, vet, tests, a short fuzz run, builds for x64 and arm64) must pass before a push.
`scripts/package.ps1` builds a release's zips and MSIs; see [CLAUDE.md](CLAUDE.md) for how the
project works.

Licence: [MIT](LICENSE).

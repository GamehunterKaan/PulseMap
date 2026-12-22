# PulseMap

A native Windows desktop app in Go (Gio UI) that shows how traffic moves in a packet capture:
who talks to whom, when, how much, and what stands out. For network engineers, security analysts
and learners; a from-scratch remake of an earlier Python version. The Python version is preserved at the
`python-final` tag (D50).

**Status:** M0 done (D57); M1 done (D87); M2 done (D195); M3, Findings (anomaly
detection), done (D212), 2026-12-18; M4, the v1.0 release, done (D254): v1.0.0 released
2026-12-19. Later work is the "After v1.0" milestone. Update this paragraph when the status
changes.

## Read first

- **[SPEC.md](SPEC.md)**: the authoritative spec. Read the sections your task touches before
  writing code.
- **[docs/decisions.md](docs/decisions.md)**: why each decision was made. Read the relevant
  entries before proposing to change one.
- **[docs/lessons.md](docs/lessons.md)**: gotchas already paid for. Read before touching Gio
  drawing, packet decoding, Go modules or timing measurements.
- **[docs/test-plan.md](docs/test-plan.md)**: which tests each feature needs, how often and where.
  Read before testing a feature, and add its rows in the same commit.

## Vocabulary

Use the SPEC glossary's words in code, UI, docs and logs: capture, packet, endpoint, conversation,
flow, pulse, timeline, playhead, window, pane, layout, selection, filter, index.

## Build and check

- Go 1.27, always `CGO_ENABLED=0` on Windows (D3, D5).
- Never import `gopacket/pcap` (D22); never add a runtime requirement (D13).
- Gate: `pwsh scripts/gate.ps1` (PowerShell 7 runs on the Windows and Linux CI runners alike).
  M0's first code commit adds a minimal gate (format, vet, test); later boxes extend it. Its
  contents are SPEC Q-4.
- One package's tests: `go test -race ./internal/engine/...`.

## How we work

- Design changes go to the product owner as a numbered question round, one recommended answer
  per question (decision-rounds skill). Record the outcome in docs/decisions.md and SPEC.md in the
  same commit.
- SPEC.md tracks behaviour: a behaviour change updates it in the same commit; a gap found in it is
  fixed or raised.
- A surprise that cost time goes into docs/lessons.md the same day.
- Small commits, pushed as work progresses: more checkpoints are better (product owner, D21).
- Self-contained or later work becomes an issue.
- Measurements go in `spikes/` (ignored by git), never in shipped code.

## Session protocols

- **Product owner:** the user. Design decisions are theirs; settled points and coordination are
  the main session's.
- **Decision log:** `docs/decisions.md`, entries `**D<n>. Title (who, date).**`. Numbers: D1–D27
  interview; D30–D39 M1 track A; D40–D49 M1 track B; D50–D89 main session; M2: D90–D99 track A,
  D100–D109 track B, D110–D119 track C (D88); the main session D120–D129; track B also D130–D139; the main session D140–D149; M3: A D150–D159, B D160–D169, C D170–D179, D D180–D189 (D149); M4: A D220–D229, C D230–D239, D D240–D249, B still D160–D169 (D213), then D260–D269; the main session D253–D259, then D270–D279; review fixes (#100): A D280–D289, B D290–D299, C D300–D309, D D310–D319, E D320–D329, F D330–D339; the main session from D340.
- **Spec:** `SPEC.md`.
- **Lessons:** `docs/lessons.md`.
- **Test plan and results:** `docs/test-plan.md`, `docs/test-results.md`.
- **Advisor session:** "Advisor" (the strongest model available; reads and advises only), from M1.
- **Main session:** "Main Session".
- **Shared notes folder:** `D:\Projects\PulseMap-notes\` (outside git).
- **Gate:** runs on GitHub's CI for every push; nobody runs it locally before pushing (D251).
  Push with `git pull --rebase && git push`, then watch that commit's CI run
  (`gh run watch <id> --interval 60 --exit-status`, in the background; the default 3 s polling
  exhausts GitHub's API limit across sessions) without waiting for it: carry on with the next
  work, and when a run fails (check `gh run view`, not just the watch's exit), fix master at once,
  before any other work. A push that changes only `*.md`, `docs/**` or LICENSE starts no CI run,
  so there is nothing to watch (D242). Run single packages' tests locally while working, as needed.
- **Push:** `git pull --rebase && git push`.
- **Build parallelism on a shared machine:** unlimited.
- **Issues:** GitHub, `GamehunterKaan/PulseMap`. Labels `type:`, `area:`, `status:`. Milestones
  are GitHub milestones ("M0: walking skeleton" … "M3: Findings", "M4: v1.0 release", and "After v1.0" for deferred work, D218); every issue is assigned to
  one (product owner, 2026-12-11).
- **Standing approvals:** push to master (CI gates it, D251); open, tick, comment on and close
  issues; run spikes in `spikes/`. Ask before releases, tags and anything outside the repo
  (issues, comments, PRs or forks on other projects): each as its own question naming the action
  and showing the text, never as an answer inside a decision round (product owner, 2026-12-11).
- **Never touch:** the `python-final` tag.

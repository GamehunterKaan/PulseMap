# Test results

One row per daily, weekly or one-off run from [test-plan.md](test-plan.md), newest first. The
before-push gate is not recorded here: the gate script enforces it. Rows are never edited
afterwards; a fix gets the row of the run that checks it.

| Date | Commit | Run | Venue | Result | Notes |
|---|---|---|---|---|---|
| 2026-12-11 | 6606d20 | **M0 index timing** (`pmgen -n 2000000 -hosts 300 -rate 50000` → 1.35 GB pcapng; `spikes/s9-timing`: `engine.Open` + `Wait`, 3 runs; uncached read with `FILE_FLAG_NO_BUFFERING`; D15) | LOCAL | Index: 1,959,971 IP packets in 0.69 s, 0.77 s, 0.77 s (2.6–2.8M packets/s); heap 126 MB; TCP/UDP/ICMP counts match the manifest in all runs. Uncached disk read of the same file: 0.29 s (4.4 GB/s) | Cold-cache opening is CPU-bound here, not disk-bound: the NVMe reads the file in under half the indexing time, so cold ≈ warm on this machine; a slower disk would not be. Heap is about 64 B per packet (24 B records plus slice growth and interning maps) |
| 2026-12-11 | none (interview) | **S8: Gio for Linux without cgo** (`GOOS=linux CGO_ENABLED=0 go build` of the S2 program, D3, D5) | LOCAL | Fails: `gioui.org/internal/vk` excluded by build constraints | Confirms D3's price: a Linux app needs cgo. Spike folder names differ from run numbers: S7 is `spikes/s5-headless` |
| 2026-12-11 | none (interview) | **S7: Gio headless render** (`gioui.org/gpu/headless`, 320×200, one ellipse, `CGO_ENABLED=0 go run`, D20) | LOCAL | Pass: centre pixel exactly the fill colour, corner exactly the background | Doesn't show whether a GPU-less CI runner can do it (SPEC Q-2) |
| 2026-12-11 | none (interview) | **S6: Gio windows/arm64 cross-build** (`GOARCH=arm64 CGO_ENABLED=0 go build`, D5) | LOCAL | Builds | Not run on arm64 hardware |
| 2026-12-11 | none (interview) | **S5: NDIS-PacketCapture ETW provider present** (`logman query providers Microsoft-Windows-NDIS-PacketCapture`, D22) | LOCAL | Present; keywords include Ethernet802.3, Native802.11, Tunnel | Not a capture test: needs admin, shell not elevated. ETW declined in D22 |
| 2026-12-11 | none (interview) | **S4: index pass speed** (generated 1.33 GB pcap, 2M packets, 200 hosts; `pcapgo` + `DecodingLayerParser`, 24-byte record per packet, D15) | LOCAL | 0.375 s and 0.381 s; 5.3M packets/s; 3.3 GB/s; heap 48 MB | Warm OS cache, so CPU-bound; no pcapng, IPv6 or real traffic; aggregates not built; nothing checked that the records were populated (M0's timing run asserts protocol counts). File deleted afterwards |
| 2026-12-11 | none (interview) | **S3: Fyne without cgo** (`CGO_ENABLED=0 go build`, Fyne v2.8.4, D3) | LOCAL | Fails: `go-gl/gl` excluded by build constraints | Fyne needs gcc; none installed |
| 2026-12-11 | none (interview) | **S2: Gio animation** (1280×800 window, 1,000 nodes, 1,500 edges, 1,500 moving dots, 5 s, Gio v0.10.3, D3) | LOCAL | Per-shape: 35.6 fps, worst frame 29 ms. Batched paths: 94.7 fps, worst frame 13 ms. Binary 9.5 MB | No text, tables or input measured |
| 2026-12-11 | none (interview) | **S1: gopacket without cgo** (gopacket v1.8.1, `CGO_ENABLED=0`, list devices, 5 s capture, D5, D22) | LOCAL | Windows builds (9.1 MB) and lists 13 devices; Ethernet 264 packets, loopback 139 packets in 5 s, not elevated. Linux and macOS builds fail without cgo | Throughput at high packet rates not measured |

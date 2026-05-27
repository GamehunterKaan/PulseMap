import os
import socket
import bisect
import tempfile
import threading
import queue
import time

from flask import Flask, render_template, request, jsonify, after_this_request, send_from_directory
from flask_socketio import SocketIO, emit

import parser as pcap_parser
import extractor as pcap_extractor
import geoip as geoip_mod

app = Flask(__name__)
app.config["SECRET_KEY"] = "netanim-secret"
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

# ---------------------------------------------------------------------------
# Shared replay state (single-user tool)
# ---------------------------------------------------------------------------
state = {
    "packets": [],
    "cursor": 0,
    "playing": False,
    "speed": 1.0,
    "mode": "idle",           # 'pcap' | 'live' | 'idle'
    "t0": None,
    "t_end": None,
    "replay_started": False,
    "live_stop": False,
    "tcp_streams": {},        # stream_id → stream dict from reassemble_tcp_streams
    # Export support — raw packets loaded lazily in background
    "pcap_path": None,        # permanent path or temp path kept for export
    "pcap_is_temp": False,    # True → delete on new load / disconnect
    "scapy_packets": [],      # populated by background task; empty until ready
}
state_lock = threading.Lock()

# Extracted HTTP file objects: id → {id, name, mime, size, src, dst, data}
extracted_files_store = {}

# ---------------------------------------------------------------------------
# HTTP file extraction
# ---------------------------------------------------------------------------
def extract_task(path):
    try:
        files = pcap_extractor.extract_http_objects(path)
    except Exception:
        files = []
    extracted_files_store.clear()
    for f in files:
        extracted_files_store[f["id"]] = f
    meta = [
        {"id": f["id"], "name": f["name"], "mime": f["mime"],
         "size": f["size"], "src": f["src"], "dst": f["dst"]}
        for f in files
    ]
    socketio.emit("files_ready", {"count": len(files), "files": meta})


# ---------------------------------------------------------------------------
# TCP stream reassembly task
# ---------------------------------------------------------------------------
def _raw_parse_task(path):
    try:
        _, raw_pkts = pcap_parser.parse_pcap_with_raw(path)
    except Exception:
        return
    with state_lock:
        if state["pcap_path"] == path:   # still the active pcap
            state["scapy_packets"] = raw_pkts


def _cleanup_pcap_path():
    """Delete temp file if one is tracked."""
    with state_lock:
        path     = state["pcap_path"]
        is_temp  = state["pcap_is_temp"]
        state["pcap_path"]    = None
        state["pcap_is_temp"] = False
        state["scapy_packets"] = []
    if is_temp and path:
        try:
            os.unlink(path)
        except Exception:
            pass


def streams_task(path):
    try:
        streams = pcap_extractor.reassemble_tcp_streams(path)
    except Exception:
        streams = {}
    with state_lock:
        state["tcp_streams"] = streams
    meta = [
        {"id": s["id"], "src": s["src"], "sport": s["sport"],
         "dst": s["dst"], "dport": s["dport"], "bytes": s["bytes"]}
        for s in streams.values()
    ]
    socketio.emit("streams_ready", {"count": len(streams), "streams": meta})


# ---------------------------------------------------------------------------
# DNS resolution
# ---------------------------------------------------------------------------
dns_cache = {}
dns_queue = queue.Queue()


def dns_worker():
    while True:
        ip = dns_queue.get()
        if ip in dns_cache:
            continue
        try:
            socket.setdefaulttimeout(0.5)
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ip
        dns_cache[ip] = hostname
        socketio.emit("dns", {"ip": ip, "name": hostname})


socketio.start_background_task(dns_worker)


def enqueue_dns(ip):
    if ip not in dns_cache:
        dns_cache[ip] = ip  # placeholder so we don't re-queue
        dns_queue.put(ip)


# ---------------------------------------------------------------------------
# GeoIP resolution
# ---------------------------------------------------------------------------
geo_cache = {}
geo_queue = queue.Queue()


def geo_worker():
    while True:
        ip = geo_queue.get()
        if ip in geo_cache:
            continue
        result = geoip_mod.lookup(ip)
        geo_cache[ip] = result  # None means "no data" — don't re-queue
        if result:
            socketio.emit("geo", {"ip": ip, **result})


socketio.start_background_task(geo_worker)


def enqueue_geo(ip):
    if ip not in geo_cache:
        geo_cache[ip] = None  # placeholder
        geo_queue.put(ip)


# ---------------------------------------------------------------------------
# Replay loop
# ---------------------------------------------------------------------------
def replay_loop():
    prev_ts = None
    progress_counter = 0

    while True:
        with state_lock:
            playing = state["playing"]
            speed   = state["speed"]
            cursor  = state["cursor"]
            packets = state["packets"]

        if not playing:
            time.sleep(0.05)
            prev_ts = None
            continue

        if cursor >= len(packets):
            with state_lock:
                state["playing"] = False
            socketio.emit("playback_ended", {})
            prev_ts = None
            time.sleep(0.1)
            continue

        pkt = packets[cursor]

        if prev_ts is not None:
            gap = (pkt["ts"] - prev_ts) / speed
            if gap > 0.001:
                time.sleep(min(gap, 2.0))
                with state_lock:
                    playing = state["playing"]
                    cursor  = state["cursor"]
                    packets = state["packets"]
                    speed   = state["speed"]
                if not playing or cursor >= len(packets):
                    prev_ts = None
                    continue
                pkt = packets[cursor]

        socketio.emit("packet", pkt)
        enqueue_dns(pkt["src"])
        enqueue_dns(pkt["dst"])
        enqueue_geo(pkt["src"])
        enqueue_geo(pkt["dst"])

        prev_ts = pkt["ts"]
        progress_counter += 1

        with state_lock:
            state["cursor"] = cursor + 1
            new_cursor = state["cursor"]

        if progress_counter >= 10:
            progress_counter = 0
            if packets:
                ts = packets[min(new_cursor, len(packets) - 1)]["ts"]
                socketio.emit("progress", {"ts": ts, "cursor": new_cursor})


# ---------------------------------------------------------------------------
# Live sniff worker
# ---------------------------------------------------------------------------
def sniff_worker(iface):
    from scapy.sendrecv import sniff as scapy_sniff

    def on_packet(pkt):
        if state["live_stop"]:
            return True  # stop_filter
        rec = pcap_parser.packet_to_record(pkt)
        if rec is None:
            return
        socketio.emit("packet", rec)
        enqueue_dns(rec["src"])
        enqueue_dns(rec["dst"])
        enqueue_geo(rec["src"])
        enqueue_geo(rec["dst"])

    def stop_filter(pkt):
        return state["live_stop"]

    try:
        scapy_sniff(iface=iface, prn=on_packet, stop_filter=stop_filter, store=False)
    except Exception as e:
        msg = str(e).lower()
        if any(k in msg for k in ("npcap", "winpcap", "no such device", "permission", "access denied", "cannot open")):
            socketio.emit("error", {"message": (
                "Live capture failed. On Windows, install Npcap (npcap.com) in "
                "WinPcap-compatible mode and run as Administrator."
            )})
        else:
            socketio.emit("error", {"message": f"Capture error: {e}"})
    socketio.emit("live_stopped", {})


# ---------------------------------------------------------------------------
# Flask routes
# ---------------------------------------------------------------------------
@app.route("/favicon.ico")
def favicon():
    return send_from_directory(os.path.dirname(__file__), "favicon.ico",
                               mimetype="image/x-icon")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/upload_pcap", methods=["POST"])
def upload_pcap():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "No file provided"}), 400

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            f.save(tmp.name)
            tmp_path = tmp.name

        # Records-only parse: fast because we don't build scapy Packet objects.
        # Raw packets are parsed in the background for export support.
        records = pcap_parser.parse_pcap(tmp_path)

    except Exception as e:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
        return jsonify({"error": str(e)}), 400

    if not records:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        return jsonify({"error": "No IP packets found in file"}), 400

    t0    = records[0]["ts"]
    t_end = records[-1]["ts"]
    nodes_set = set()
    for r in records:
        nodes_set.add(r["src"]); nodes_set.add(r["dst"])
    pps_buckets = pcap_parser._compute_pps_buckets(records, t0, t_end)

    summary = {
        "packets":     len(records),
        "t0":          t0,
        "t_end":       t_end,
        "duration":    t_end - t0,
        "node_count":  len(nodes_set),
        "pps_buckets": pps_buckets,
    }
    nodes_preview = list({r["src"] for r in records[:200]} | {r["dst"] for r in records[:200]})[:20]

    _cleanup_pcap_path()   # remove any previous temp file
    extracted_files_store.clear()

    with state_lock:
        state["packets"]        = records
        state["scapy_packets"]  = []
        state["cursor"]         = 0
        state["playing"]        = False
        state["mode"]           = "pcap"
        state["t0"]             = t0
        state["t_end"]          = t_end
        state["replay_started"] = False
        state["tcp_streams"]    = {}
        state["pcap_path"]      = tmp_path
        state["pcap_is_temp"]   = True

    # All heavy work runs in the background — response returns immediately.
    socketio.start_background_task(extract_task, tmp_path)
    socketio.start_background_task(streams_task, tmp_path)
    socketio.start_background_task(_raw_parse_task, tmp_path)

    return jsonify({**summary, "nodes_preview": nodes_preview})


@app.route("/extracted/<file_id>")
def serve_extracted(file_id):
    from flask import Response
    f = extracted_files_store.get(file_id)
    if not f:
        return "Not found", 404
    disp = "inline" if f["mime"].startswith("image/") else f'attachment; filename="{f["name"]}"'
    return Response(
        f["data"],
        mimetype=f["mime"],
        headers={"Content-Disposition": disp},
    )


@app.route("/tcp_stream/<stream_id>")
def serve_tcp_stream(stream_id):
    from flask import Response
    direction = request.args.get("dir", "ab")
    fmt = request.args.get("fmt", "text")
    try:
        offset = int(request.args.get("offset", 0))
        limit  = int(request.args.get("limit",  65536))
    except ValueError:
        offset, limit = 0, 65536

    with state_lock:
        streams = state["tcp_streams"]
    s = streams.get(stream_id)
    if not s:
        return jsonify({"error": "Stream not found"}), 404

    data = s["data_ab"] if direction == "ab" else s["data_ba"]
    chunk = data[offset:offset + limit]
    total = len(data)

    if fmt == "hex":
        hex_lines = []
        for i in range(0, len(chunk), 16):
            row = chunk[i:i+16]
            hex_part = ' '.join(f'{b:02x}' for b in row)
            asc_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
            hex_lines.append(f'{offset+i:08x}  {hex_part:<47}  {asc_part}')
        body = '\n'.join(hex_lines)
    else:
        body = chunk.decode('utf-8', errors='replace')

    return jsonify({
        "stream_id": stream_id,
        "dir": direction,
        "fmt": fmt,
        "offset": offset,
        "limit": limit,
        "total": total,
        "body": body,
        "src": s["src"], "sport": s["sport"],
        "dst": s["dst"], "dport": s["dport"],
    })


@app.route("/export_pcap", methods=["POST"])
def export_pcap():
    from flask import send_file
    data = request.get_json(force=True) or {}
    ip_filter    = (data.get("ip",    "") or "").strip().lower()
    proto_filter = (data.get("proto", "") or "").strip().upper()
    ts_min = data.get("ts_min")
    ts_max = data.get("ts_max")

    with state_lock:
        records      = state["packets"]
        scapy_pkts   = state["scapy_packets"]

    if not records:
        return jsonify({"error": "No packets loaded"}), 400

    # Build filtered indices
    indices = []
    for i, r in enumerate(records):
        if ts_min is not None and r["ts"] < ts_min:
            continue
        if ts_max is not None and r["ts"] > ts_max:
            continue
        if ip_filter and ip_filter not in r["src"].lower() and ip_filter not in r["dst"].lower():
            continue
        if proto_filter and proto_filter not in ("ALL", "") and r["proto"] != proto_filter:
            continue
        indices.append(i)

    if not indices:
        return jsonify({"error": "No packets match the current filter"}), 404

    # If background raw-parse hasn't finished yet, parse on demand from pcap_path
    if not (scapy_pkts and len(scapy_pkts) == len(records)):
        with state_lock:
            pcap_path = state["pcap_path"]
        if not pcap_path:
            return jsonify({"error": "Source pcap not available for export"}), 400
        try:
            _, scapy_pkts = pcap_parser.parse_pcap_with_raw(pcap_path)
        except Exception as e:
            return jsonify({"error": f"Could not re-parse pcap: {e}"}), 500

    # Write filtered packets to a temp file
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
    os.close(tmp_fd)
    try:
        from scapy.utils import wrpcap
        if scapy_pkts and len(scapy_pkts) == len(records):
            pkts_to_write = [scapy_pkts[i] for i in indices]
            wrpcap(tmp_path, pkts_to_write)
        else:
            return jsonify({"error": "Packet count mismatch — reload the pcap and try again"}), 400

        @after_this_request
        def cleanup(response):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
            return response

        return send_file(
            tmp_path,
            as_attachment=True,
            download_name="export.pcap",
            mimetype="application/vnd.tcpdump.pcap",
        )
    except Exception as e:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        return jsonify({"error": str(e)}), 500


def _get_interfaces():
    try:
        from scapy.config import conf
        result = []
        for name, iface in conf.ifaces.items():
            desc = getattr(iface, 'description', None)
            label = desc if desc and desc != name else name
            result.append({'id': name, 'label': label})
        return result
    except Exception:
        pass
    try:
        from scapy.arch import get_if_list
        return [{'id': i, 'label': i} for i in get_if_list()]
    except Exception:
        return []


@app.route("/interfaces")
def interfaces():
    return {"interfaces": _get_interfaces()}


# ---------------------------------------------------------------------------
# SocketIO events
# ---------------------------------------------------------------------------
@socketio.on("connect")
def on_connect():
    emit("connected", {"interfaces": _get_interfaces()})


@socketio.on("disconnect")
def on_disconnect():
    _cleanup_pcap_path()
    with state_lock:
        state["packets"] = []
        state["scapy_packets"] = []
        state["cursor"] = 0
        state["playing"] = False
        state["mode"] = "idle"
        state["t0"] = None
        state["t_end"] = None
        state["replay_started"] = False
        state["live_stop"] = True
        state["tcp_streams"] = {}
    extracted_files_store.clear()


@socketio.on("load_pcap")
def on_load_pcap(data):
    path = data.get("path", "").strip()
    if not path:
        emit("error", {"message": "No path provided"})
        return
    try:
        records = pcap_parser.parse_pcap(path)
    except Exception as e:
        emit("error", {"message": str(e)})
        return

    if not records:
        emit("error", {"message": "No IP packets found in file"})
        return

    t0    = records[0]["ts"]
    t_end = records[-1]["ts"]
    nodes_set = set()
    for r in records:
        nodes_set.add(r["src"]); nodes_set.add(r["dst"])
    pps_buckets   = pcap_parser._compute_pps_buckets(records, t0, t_end)
    nodes_preview = list({r["src"] for r in records[:200]} | {r["dst"] for r in records[:200]})[:20]

    summary = {
        "packets":     len(records),
        "t0":          t0,
        "t_end":       t_end,
        "duration":    t_end - t0,
        "node_count":  len(nodes_set),
        "pps_buckets": pps_buckets,
    }

    _cleanup_pcap_path()

    with state_lock:
        state["packets"]        = records
        state["scapy_packets"]  = []
        state["cursor"]         = 0
        state["playing"]        = False
        state["mode"]           = "pcap"
        state["t0"]             = t0
        state["t_end"]          = t_end
        state["replay_started"] = False
        state["tcp_streams"]    = {}
        state["pcap_path"]      = path
        state["pcap_is_temp"]   = False

    emit("pcap_loaded", {**summary, "nodes_preview": nodes_preview})
    socketio.start_background_task(extract_task, path)
    socketio.start_background_task(streams_task, path)
    socketio.start_background_task(_raw_parse_task, path)


@socketio.on("play")
def on_play():
    with state_lock:
        if state["mode"] != "pcap":
            return
        state["playing"] = True
        if not state["replay_started"]:
            state["replay_started"] = True
            socketio.start_background_task(replay_loop)
    emit("state_changed", {"playing": True})


@socketio.on("pause")
def on_pause():
    with state_lock:
        state["playing"] = False
    emit("state_changed", {"playing": False})


@socketio.on("set_speed")
def on_set_speed(data):
    speed = float(data.get("speed", 1.0))
    speed = max(0.25, min(20.0, speed))
    with state_lock:
        state["speed"] = speed
    emit("state_changed", {"speed": speed})


@socketio.on("seek")
def on_seek(data):
    ts = float(data.get("ts", 0))
    with state_lock:
        packets = state["packets"]
        if not packets:
            return
        timestamps = [p["ts"] for p in packets]
        cursor = bisect.bisect_left(timestamps, ts)
        cursor = max(0, min(cursor, len(packets) - 1))
        state["cursor"] = cursor
    emit("seeked", {"cursor": cursor, "ts": ts})


@socketio.on("step")
def on_step(data):
    delta = int(data.get("delta", 1))
    with state_lock:
        packets = state["packets"]
        if not packets:
            return
        cursor = max(0, min(state["cursor"] + delta, len(packets) - 1))
        state["cursor"] = cursor
        ts = packets[cursor]["ts"]
    emit("seeked", {"cursor": cursor, "ts": ts})


@socketio.on("start_live")
def on_start_live(data):
    iface = data.get("iface", "").strip()
    if not iface:
        emit("error", {"message": "No interface specified"})
        return
    with state_lock:
        state["mode"] = "live"
        state["playing"] = False
        state["live_stop"] = False
        state["packets"] = []
        state["scapy_packets"] = []
        state["cursor"] = 0
    socketio.start_background_task(sniff_worker, iface)
    emit("live_started", {"iface": iface})


@socketio.on("stop_live")
def on_stop_live():
    with state_lock:
        state["live_stop"] = True
        state["mode"] = "idle"


def _get_network_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def _copy_to_clipboard(text):
    import subprocess, sys
    _cmds = {"win32": ["clip"], "darwin": ["pbcopy"]}
    cmd = _cmds.get(sys.platform) or ["xclip", "-selection", "clipboard"]
    kw  = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    try:
        subprocess.run(cmd, input=text.encode(), check=True, **kw)
        return True
    except Exception:
        return False


def _print_banner(port):
    local_url = f"http://localhost:{port}"
    net_ip    = _get_network_ip()
    net_url   = f"http://{net_ip}:{port}" if net_ip and net_ip != "127.0.0.1" else None
    copied    = _copy_to_clipboard(local_url)

    rows = [
        "Pulsemap",
        "  kaangultekin.net",
        "",
        f"  Local:    {local_url}",
    ]
    if net_url:
        rows.append(f"  Network:  {net_url}")
    rows.append("")
    if copied:
        rows.append("  Local address copied to clipboard!")

    w   = max(len(r) for r in rows) + 4
    bar = "─" * w
    out = ["", f"   ┌{bar}┐", f"   │{'':<{w}}│"]
    for r in rows:
        out.append(f"   │  {r:<{w - 2}}│")
    out += [f"   │{'':<{w}}│", f"   └{bar}┘", ""]
    print("\n".join(out))


if __name__ == "__main__":
    import argparse, webbrowser, logging
    ap = argparse.ArgumentParser(description="Pulsemap")
    ap.add_argument("--port", type=int, default=5000, help="Port to listen on (default: 5000)")
    args = ap.parse_args()

    # Silence Werkzeug startup noise; we print our own banner
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    _print_banner(args.port)
    webbrowser.open(f"http://localhost:{args.port}")
    socketio.run(app, host="0.0.0.0", port=args.port, debug=False,
                 use_reloader=False, log_output=False)

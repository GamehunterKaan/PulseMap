from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP


def packet_to_record(pkt):
    """Convert a scapy packet to a flow record dict. Returns None for non-IP packets."""
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    if pkt.haslayer(TCP):
        proto = "TCP"
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        flags = str(pkt[TCP].flags)
    elif pkt.haslayer(UDP):
        proto = "UDP"
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        flags = None
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        sport = None
        dport = None
        flags = None
    else:
        proto = "OTHER"
        sport = None
        dport = None
        flags = None

    try:
        if proto == "TCP":
            payload_hex = bytes(pkt[TCP].payload)[:32].hex()
        elif proto == "UDP":
            payload_hex = bytes(pkt[UDP].payload)[:32].hex()
        elif proto == "ICMP":
            payload_hex = bytes(pkt[ICMP].payload)[:32].hex()
        else:
            payload_hex = ""
    except Exception:
        payload_hex = ""

    return {
        "ts": float(pkt.time),
        "src": ip.src,
        "dst": ip.dst,
        "proto": proto,
        "size": len(pkt),
        "sport": sport,
        "dport": dport,
        "ttl": ip.ttl,
        "flags": flags if proto == "TCP" else None,
        "payload_hex": payload_hex,
    }


def parse_pcap(path):
    """Stream-parse a pcap file and return a list of flow records sorted by timestamp."""
    records = []
    with PcapReader(path) as reader:
        for pkt in reader:
            rec = packet_to_record(pkt)
            if rec is not None:
                records.append(rec)
    records.sort(key=lambda r: r["ts"])
    return records


def parse_pcap_with_raw(path):
    """Stream-parse a pcap, returning (records, raw_packets) with parallel indexing."""
    records = []
    raw = []
    with PcapReader(path) as reader:
        for pkt in reader:
            rec = packet_to_record(pkt)
            if rec is not None:
                records.append(rec)
                raw.append(pkt)
    # Sort both arrays by timestamp together
    paired = sorted(zip(records, raw), key=lambda x: x[0]["ts"])
    if not paired:
        return [], []
    records, raw = zip(*paired)
    return list(records), list(raw)


def _compute_pps_buckets(records, t0, t_end, n_buckets=200):
    """Compute per-bucket packet counts across [t0, t_end] for the sparkline."""
    if not records or t_end <= t0:
        return [0] * n_buckets
    span = t_end - t0
    buckets = [0] * n_buckets
    for r in records:
        idx = int((r["ts"] - t0) / span * n_buckets)
        idx = min(idx, n_buckets - 1)
        buckets[idx] += 1
    return buckets


def summarize(path):
    """Return metadata about a pcap file without holding all records in memory."""
    records = parse_pcap(path)
    if not records:
        return {"packets": 0, "t0": 0, "t_end": 0, "duration": 0, "node_count": 0, "pps_buckets": []}
    t0 = records[0]["ts"]
    t_end = records[-1]["ts"]
    nodes = set()
    for r in records:
        nodes.add(r["src"])
        nodes.add(r["dst"])
    pps_buckets = _compute_pps_buckets(records, t0, t_end)
    return {
        "packets": len(records),
        "t0": t0,
        "t_end": t_end,
        "duration": t_end - t0,
        "node_count": len(nodes),
        "pps_buckets": pps_buckets,
        "records": records,
    }

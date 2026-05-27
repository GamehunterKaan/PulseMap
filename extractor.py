import io
import re
import uuid

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP

# ── Regex patterns ─────────────────────────────────────────────────────────
_RESP_RE   = re.compile(rb'HTTP/1\.[01] (\d{3})')
_HDR_SEP   = re.compile(rb'\r\n\r\n')
_CL_RE     = re.compile(rb'Content-Length:\s*(\d+)', re.I)
_CT_RE     = re.compile(rb'Content-Type:\s*([^\r\n;]+)', re.I)
_CD_RE     = re.compile(rb'Content-Disposition:[^\r\n]*filename\*?=["\']?(?:utf-8\'\')?([^"\';\r\n\s]+)', re.I)
_TE_RE     = re.compile(rb'Transfer-Encoding:\s*chunked', re.I)

# ── Magic byte signatures ───────────────────────────────────────────────────
MAGIC_DB = [
    (b'\xff\xd8\xff',        'image/jpeg',       '.jpg'),
    (b'\x89PNG\r\n\x1a\n',   'image/png',        '.png'),
    (b'GIF89a',              'image/gif',        '.gif'),
    (b'GIF87a',              'image/gif',        '.gif'),
    (b'%PDF',                'application/pdf',  '.pdf'),
    (b'PK\x03\x04',          'application/zip',  '.zip'),
    (b'\x1f\x8b',            'application/gzip', '.gz'),
    (b'BM',                  'image/bmp',        '.bmp'),
    (b'RIFF',                'audio/wav',        '.wav'),
    (b'ID3',                 'audio/mpeg',       '.mp3'),
    (b'\xff\xfb',            'audio/mpeg',       '.mp3'),
]

CT_EXT = {
    'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif',
    'image/bmp': '.bmp', 'image/webp': '.webp', 'image/svg+xml': '.svg',
    'application/pdf': '.pdf', 'application/zip': '.zip',
    'application/gzip': '.gz', 'application/x-tar': '.tar',
    'text/html': '.html', 'text/plain': '.txt',
    'application/json': '.json', 'application/xml': '.xml',
    'audio/mpeg': '.mp3', 'audio/wav': '.wav', 'audio/ogg': '.ogg',
    'video/mp4': '.mp4', 'video/webm': '.webm',
    'application/octet-stream': '.bin',
}

SKIP_MIME = (
    'text/javascript', 'application/javascript',
    'text/css', 'font/', 'application/x-font',
    'image/x-icon', 'image/vnd.microsoft.icon',
)

# Per-stream byte cap so reassembly doesn't OOM on huge pcaps
_STREAM_CAP = 10 * 1024 * 1024  # 10 MB per direction


def _read_streams(path):
    """Read a pcap and return two dicts keyed by (src,sport,dst,dport):
    streams_ab (forward direction bytes) and streams_ba (reverse direction bytes).
    Each stream is capped at _STREAM_CAP bytes.
    """
    streams_ab = {}
    streams_ba = {}

    with PcapReader(path) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            payload = bytes(pkt[TCP].payload)
            if not payload:
                continue
            src, sport = pkt[IP].src, pkt[TCP].sport
            dst, dport = pkt[IP].dst, pkt[TCP].dport
            key_ab = (src, sport, dst, dport)
            key_ba = (dst, dport, src, sport)
            if key_ab in streams_ab or key_ab not in streams_ba:
                buf = streams_ab.get(key_ab, b'')
                if len(buf) < _STREAM_CAP:
                    streams_ab[key_ab] = buf + payload[:_STREAM_CAP - len(buf)]
            else:
                buf = streams_ba.get(key_ba, b'')
                if len(buf) < _STREAM_CAP:
                    streams_ba[key_ba] = buf + payload[:_STREAM_CAP - len(buf)]

    return streams_ab, streams_ba


def reassemble_tcp_streams(path):
    """Reassemble TCP streams from a pcap.
    Returns dict: stream_id → {id, src, sport, dst, dport, data_ab, data_ba, bytes}.
    Capped to top-100 streams by total bytes.
    """
    # Simple single-dict reassembly per 4-tuple (forward direction only, both dirs merged)
    raw = {}
    with PcapReader(path) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            payload = bytes(pkt[TCP].payload)
            if not payload:
                continue
            src, sport = pkt[IP].src, pkt[TCP].sport
            dst, dport = pkt[IP].dst, pkt[TCP].dport
            # Canonical key: lower tuple first so both directions share a stream
            if (src, sport) <= (dst, dport):
                key = (src, sport, dst, dport)
                direction = 'ab'
            else:
                key = (dst, dport, src, sport)
                direction = 'ba'
            if key not in raw:
                raw[key] = {'ab': b'', 'ba': b''}
            buf = raw[key][direction]
            if len(buf) < _STREAM_CAP:
                raw[key][direction] = buf + payload[:_STREAM_CAP - len(buf)]

    result = {}
    for (src, sport, dst, dport), dirs in raw.items():
        total = len(dirs['ab']) + len(dirs['ba'])
        if total == 0:
            continue
        sid = str(uuid.uuid4())
        result[sid] = {
            'id': sid, 'src': src, 'sport': sport,
            'dst': dst, 'dport': dport,
            'data_ab': dirs['ab'], 'data_ba': dirs['ba'],
            'bytes': total,
        }

    # Keep top 100 by bytes
    if len(result) > 100:
        top = sorted(result.values(), key=lambda x: x['bytes'], reverse=True)[:100]
        result = {s['id']: s for s in top}

    return result


def extract_http_objects(path):
    """
    Reassemble TCP streams from a pcap and extract HTTP response bodies.
    Returns a list of dicts: {id, name, mime, size, src, dst, data}.
    """
    streams = {}  # (src_ip, sport, dst_ip, dport) -> bytes

    with PcapReader(path) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            payload = bytes(pkt[TCP].payload)
            if not payload:
                continue
            key = (pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
            streams[key] = streams.get(key, b'') + payload

    files = []
    for (src, sport, dst, dport), data in streams.items():
        _parse_http_stream(data, src, dst, dport, files)

    return files


def _parse_http_stream(data, src, dst, dport, out):
    pos = 0
    counter = 0
    while pos < len(data):
        m = _RESP_RE.search(data, pos)
        if not m:
            break

        status = int(m.group(1))
        h_start = m.start()
        sep = _HDR_SEP.search(data, h_start)
        if not sep:
            break

        hdrs       = data[h_start:sep.start()]
        body_start = sep.end()

        ct_m = _CT_RE.search(hdrs)
        cl_m = _CL_RE.search(hdrs)
        cd_m = _CD_RE.search(hdrs)
        te_m = _TE_RE.search(hdrs)

        ct = ct_m.group(1).decode(errors='replace').strip() if ct_m else ''

        # Determine body bounds
        if cl_m:
            cl   = int(cl_m.group(1))
            body = data[body_start:body_start + cl]
            next_pos = body_start + cl
        elif te_m:
            next_m   = _RESP_RE.search(data, body_start)
            raw      = data[body_start:next_m.start() if next_m else len(data)]
            body     = _decode_chunked(raw)
            next_pos = next_m.start() if next_m else len(data)
        else:
            next_m   = _RESP_RE.search(data, body_start)
            body     = data[body_start:next_m.start() if next_m else len(data)]
            next_pos = next_m.start() if next_m else len(data)

        pos = max(next_pos, pos + 1)

        if not body or status not in (200, 201, 206) or len(body) < 64:
            continue

        hdr_name   = cd_m.group(1).decode(errors='replace').strip() if cd_m else ''
        mime, ext  = _identify(body, ct)

        if _skip(mime):
            continue

        counter += 1
        name = _build_name(hdr_name, ct, mime, ext, dport, counter)

        out.append({
            'id':   str(uuid.uuid4()),
            'name': name,
            'mime': mime,
            'size': len(body),
            'src':  src,
            'dst':  dst,
            'data': body,
        })


def _identify(body, content_type):
    for magic, mime, ext in MAGIC_DB:
        if body.startswith(magic):
            return mime, ext
    if content_type:
        base = content_type.split(';')[0].strip().lower()
        ext  = CT_EXT.get(base, '')
        return base or 'application/octet-stream', ext
    return 'application/octet-stream', '.bin'


def _skip(mime):
    return any(mime.startswith(p) for p in SKIP_MIME)


def _build_name(hdr_name, content_type, mime, ext, dport, counter):
    if hdr_name:
        n = hdr_name.split('/')[-1].split('?')[0]
        if n:
            return n
    base = f'file{counter}_port{dport}'
    return base + ext if ext else base + '.bin'


def _decode_chunked(data):
    out = io.BytesIO()
    try:
        while data:
            nl = data.find(b'\r\n')
            if nl < 0:
                break
            chunk_size = int(data[:nl], 16)
            if chunk_size == 0:
                break
            out.write(data[nl + 2:nl + 2 + chunk_size])
            data = data[nl + 2 + chunk_size + 2:]
    except Exception:
        return data
    result = out.getvalue()
    return result if result else data

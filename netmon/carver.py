"""Multi-protocol file carving, entropy/YARA triage, and hash-only threat lookup.

Carves artifacts from HTTP, FTP, SMTP, SMB (magic-byte headers), and Base64/hex DNS-exfil
payloads out of the live packet ring buffer. Computes SHA-256, magic file type, Shannon
entropy, optional ``yara-python`` matches (plus built-in heuristic signatures), and supports
strictly hash-only MalwareBazaar / VirusTotal lookups (never uploads private file bytes).
"""
import base64
import hashlib
import math
import os
import re
from collections import Counter

import requests
from scapy.all import IP, IPv6, Raw, TCP

from netmon.state import monitor_data

# Optional yara-python support
try:
    import yara as _yara
except ImportError:
    _yara = None

# File magic signatures: (magic_bytes, label, extension)
MAGIC_SIGNATURES = [
    (b'MZ', 'PE/Windows Executable', 'exe'),
    (b'\x7fELF', 'ELF/Linux Executable', 'elf'),
    (b'%PDF-', 'PDF Document', 'pdf'),
    (b'PK\x03\x04', 'ZIP / Office / JAR Archive', 'zip'),
    (b'\x1f\x8b\x08', 'GZIP Archive', 'gz'),
    (b'\x89PNG\r\n\x1a\n', 'PNG Image', 'png'),
    (b'Rar!\x1a\x07', 'RAR Archive', 'rar'),
    (b'#!/bin/', 'Shell Script', 'sh'),
]

# Built-in heuristic signatures (always active even without yara-python)
HEURISTIC_SIGNATURES = [
    ('HEUR_PE_HEADER', 'high', re.compile(rb'MZ.{20,200}PE\x00\x00', re.S)),
    ('HEUR_ELF_BINARY', 'high', re.compile(rb'\x7fELF[\x01\x02][\x01\x02]')),
    ('HEUR_POWERSHELL_ENC', 'critical', re.compile(rb'(?i)powershell[^\n]{0,80}(-enc|-encodedcommand|invoke-expression|\biex\b)')),
    ('HEUR_REVERSE_SHELL', 'critical', re.compile(rb'(?i)(/dev/tcp/|bash\s+-i|nc\s+-e|ncat\s+-e|mkfifo\s+/tmp)')),
    ('HEUR_WEBSHELL', 'critical', re.compile(rb'(?i)(eval\s*\(\s*base64_decode|system\s*\(\s*\$_(GET|POST|REQUEST))')),
    ('HEUR_CRED_TOOL', 'critical', re.compile(rb'(?i)(mimikatz|sekurlsa|lsadump|procdump)')),
    ('HEUR_EXFIL_MARKER', 'medium', re.compile(rb'(?i)(exfiltrat|confidential|private key|password\s*=)')),
]

MAX_CARVED_BYTES = 2 * 1024 * 1024


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def identify_magic(data: bytes):
    for magic, label, ext in MAGIC_SIGNATURES:
        if data.startswith(magic):
            return label, ext
    # Check if mostly printable UTF-8 text
    sample = data[:256]
    if sample and sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample) / len(sample) > 0.88:
        return 'Plaintext / Script', 'txt'
    return 'Binary / Unknown', 'bin'


def scan_signatures(data: bytes, yara_rules_path=None):
    """Run built-in heuristic signatures + optional yara-python ruleset."""
    hits = []
    for name, sev, rx in HEURISTIC_SIGNATURES:
        if rx.search(data[:131072]):
            hits.append({'rule': name, 'severity': sev, 'engine': 'heuristic'})
    if _yara is not None and yara_rules_path and os.path.isfile(yara_rules_path):
        try:
            compiled = _yara.compile(filepath=yara_rules_path)
            for m in compiled.match(data=data[:MAX_CARVED_BYTES]):
                hits.append({'rule': m.rule, 'severity': 'high', 'engine': 'yara'})
        except Exception:
            pass
    return hits


def _build_artifact(proto, src_ip, dst_ip, dst_port, name, payload: bytes, note=''):
    payload = payload[:MAX_CARVED_BYTES]
    sha = hashlib.sha256(payload).hexdigest()
    ent = shannon_entropy(payload)
    ftype, ext = identify_magic(payload)
    sigs = scan_signatures(payload)
    risk = 'low'
    if any(s['severity'] == 'critical' for s in sigs):
        risk = 'critical'
    elif any(s['severity'] == 'high' for s in sigs) or (ent >= 7.3 and len(payload) >= 256):
        risk = 'high'
    elif sigs or proto == 'DNS-EXFIL':
        risk = 'medium'
    return {
        'id': sha[:12],
        'sha256': sha,
        'protocol': proto,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'dst_port': dst_port,
        'filename': name or f'carved_{proto.lower()}_{sha[:8]}.{ext}',
        'file_type': ftype,
        'size': len(payload),
        'entropy': ent,
        'packed_or_encrypted': ent >= 7.3 and len(payload) >= 256,
        'risk': risk,
        'matches': sigs,
        'note': note,
    }


def carve_live_artifacts(limit=60):
    """Carve multi-protocol artifacts from live raw packets and decoded packet metadata."""
    with monitor_data['lock']:
        raw_pkts = list(monitor_data['raw_packets'])[-1500:]
        pkt_infos = list(monitor_data['packets'])[-1500:]

    seen_sha = set()
    artifacts = []

    def _add(art):
        if art['sha256'] not in seen_sha and len(artifacts) < limit:
            seen_sha.add(art['sha256'])
            artifacts.append(art)

    # 1. DNS-exfil payload carving (Base64 / hex labels)
    for p in pkt_infos:
        dom = p.get('dns_query') or (p.get('details') or {}).get('dns_query') or ''
        if not dom or len(dom) < 28:
            continue
        label = dom.split('.')[0]
        if len(label) < 16:
            continue
        decoded = None
        note = ''
        # Try Base64
        try:
            pad = '=' * (-len(label) % 4)
            raw = base64.b64decode(label + pad, validate=False)
            if len(raw) >= 8 and sum(32 <= b <= 126 for b in raw) / len(raw) > 0.82:
                decoded = raw
                note = f'Base64 DNS label decoded: "{raw.decode("utf-8", errors="replace")[:96]}"'
        except Exception:
            pass
        # Try Hex
        if decoded is None and len(label) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]{16,}', label):
            try:
                raw = bytes.fromhex(label)
                if len(raw) >= 8:
                    decoded = raw
                    note = f'Hex DNS label decoded ({len(raw)} bytes)'
            except Exception:
                pass
        if decoded is not None:
            _add(_build_artifact(
                'DNS-EXFIL', p.get('src_ip', ''), p.get('dst_ip', ''), p.get('dst_port', 53),
                f'dns_exfil_{label[:12]}.txt', decoded, note=note,
            ))

    # 2. TCP stream carving for HTTP, FTP, SMTP, and SMB magic-byte payloads
    streams = {}
    for pkt in raw_pkts:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        ip_layer = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
        if ip_layer is None:
            continue
        tcp = pkt[TCP]
        payload = bytes(pkt[Raw].load)
        if not payload:
            continue
        key = (ip_layer.src, ip_layer.dst, int(tcp.sport), int(tcp.dport))
        buf = streams.setdefault(key, bytearray())
        if len(buf) < MAX_CARVED_BYTES:
            buf.extend(payload)

    for (src, dst, sport, dport), buf in streams.items():
        data = bytes(buf)
        if len(data) < 16:
            continue
        ports = {sport, dport}

        # HTTP response bodies
        if (80 in ports or 8080 in ports or 8000 in ports) and b'HTTP/1.' in data[:32]:
            sep = data.find(b'\r\n\r\n')
            if sep != -1 and len(data) - sep - 4 >= 16:
                body = data[sep + 4:]
                _add(_build_artifact('HTTP', src, dst, dport, f'http_obj_{src}_{dport}.bin', body,
                                     note='HTTP response payload'))
                continue

        # FTP data / file transfer commands
        if 20 in ports or 21 in ports:
            if any(data.startswith(m) for m, _, _ in MAGIC_SIGNATURES):
                _add(_build_artifact('FTP', src, dst, dport, f'ftp_transfer_{src}.bin', data,
                                     note='FTP data channel file transfer'))
                continue

        # SMTP DATA body / MIME payload
        if 25 in ports or 587 in ports:
            idx = data.find(b'\r\n\r\n')
            if idx != -1 and len(data) - idx - 4 >= 24:
                body = data[idx + 4:]
                _add(_build_artifact('SMTP', src, dst, dport, f'smtp_payload_{src}.eml', body,
                                     note='SMTP message/attachment body'))
                continue

        # SMB (445/139) or generic embedded executable/archive magic carving
        proto_tag = 'SMB' if (445 in ports or 139 in ports) else 'TCP-CARVE'
        for magic, label, ext in MAGIC_SIGNATURES[:5]:  # PE, ELF, PDF, ZIP, GZIP
            pos = data.find(magic)
            if pos != -1 and len(data) - pos >= 32:
                carved = data[pos:]
                _add(_build_artifact(proto_tag, src, dst, dport, f'carved_{proto_tag.lower()}.{ext}', carved,
                                     note=f'Embedded {label} header at offset {pos}'))
                break

    return {
        'yara_available': _yara is not None,
        'count': len(artifacts),
        'artifacts': artifacts,
    }


def lookup_hash(sha256: str):
    """Hash-only lookup against MalwareBazaar (free) and optionally VirusTotal (if VT_API_KEY set)."""
    digest = (sha256 or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('sha256 must be a 64-character hex digest')

    result = {'sha256': digest, 'sources': {}, 'malicious': False}

    # 1. Abuse.ch MalwareBazaar (free, hash-only)
    try:
        r = requests.post(
            'https://mb-api.abuse.ch/api/v1/',
            data={'query': 'get_info', 'hash': digest},
            timeout=6,
        )
        if r.status_code == 200:
            jd = r.json()
            qs = jd.get('query_status')
            if qs == 'ok' and jd.get('data'):
                sample = jd['data'][0]
                result['malicious'] = True
                result['sources']['malwarebazaar'] = {
                    'found': True,
                    'signature': sample.get('signature') or 'unknown',
                    'file_type': sample.get('file_type') or '',
                    'tags': sample.get('tags') or [],
                }
            else:
                result['sources']['malwarebazaar'] = {'found': False, 'status': qs or 'hash_not_found'}
        else:
            result['sources']['malwarebazaar'] = {'error': f'HTTP {r.status_code}'}
    except Exception as exc:
        result['sources']['malwarebazaar'] = {'error': str(exc)[:120]}

    # 2. Optional VirusTotal v3 (hash-only, requires VT_API_KEY env var)
    vt_key = os.environ.get('VT_API_KEY', '').strip()
    if vt_key:
        try:
            r = requests.get(
                f'https://www.virustotal.com/api/v3/files/{digest}',
                headers={'x-apikey': vt_key},
                timeout=6,
            )
            if r.status_code == 200:
                stats = ((r.json().get('data') or {}).get('attributes') or {}).get('last_analysis_stats') or {}
                mal = int(stats.get('malicious', 0))
                if mal > 0:
                    result['malicious'] = True
                result['sources']['virustotal'] = {'found': True, 'malicious': mal, 'suspicious': int(stats.get('suspicious', 0))}
            elif r.status_code == 404:
                result['sources']['virustotal'] = {'found': False}
            else:
                result['sources']['virustotal'] = {'error': f'HTTP {r.status_code}'}
        except Exception as exc:
            result['sources']['virustotal'] = {'error': str(exc)[:120]}

    return result

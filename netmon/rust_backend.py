"""Optional Rust fast packet parser (``wirepulse_core``) with Scapy fallback.

The Rust extension is an MVP for the capture hot path: it parses classic PCAP
and PCAPNG L2-L4 headers with ``etherparse``/``pcap-file`` and returns compact event dicts.
If the extension is missing, fails to import, or cannot parse a file (e.g.
pcapng or a non-Ethernet link type), callers transparently fall back to Scapy.
"""
from __future__ import annotations

try:  # optional compiled extension
    import wirepulse_core as _core  # type: ignore
except Exception:  # pragma: no cover - normal when Rust extension is not built
    _core = None


def available() -> bool:
    return _core is not None


def backend_info() -> dict:
    if _core is not None:
        try:
            return dict(_core.backend_info())
        except Exception:
            pass
    return {'name': 'scapy', 'version': '', 'engine': 'scapy'}


def _flags_str(tcp) -> str:
    # Scapy FlagValue ordering: F S R P A U
    bits = [('F', 0x01), ('S', 0x02), ('R', 0x04), ('P', 0x08), ('A', 0x10), ('U', 0x20)]
    return ''.join(ch for ch, bit in bits if int(tcp.flags) & bit)


def _parse_scapy_basic(path, limit=0):
    """Scapy fallback producing the same compact event schema as the Rust parser."""
    from scapy.all import ARP, Ether, ICMP, IP, IPv6, PcapReader, Raw, TCP, UDP

    events = []
    with PcapReader(str(path)) as reader:
        for idx, pkt in enumerate(reader, 1):
            if limit and idx > limit:
                break
            raw = bytes(pkt)
            ev = {
                'id': idx, 'ts': float(getattr(pkt, 'time', 0) or 0), 'size': len(raw),
                'protocol': 'OTHER', 'src_ip': '', 'dst_ip': '', 'src_mac': '', 'dst_mac': '',
                'sport': None, 'dport': None, 'tcp_flags': None, 'tcp_seq': None,
                'tcp_ack': None, 'tcp_window': None, 'ttl': None, 'payload_hex': '',
                'raw_hex': raw[:65535].hex(),
            }
            if pkt.haslayer(Ether):
                ev['src_mac'] = str(pkt[Ether].src or '')
                ev['dst_mac'] = str(pkt[Ether].dst or '')
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if ip is not None:
                ev['src_ip'], ev['dst_ip'] = str(ip.src), str(ip.dst)
                ev['ttl'] = int(getattr(ip, 'ttl', getattr(ip, 'hlim', 0)) or 0)
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                ev.update(protocol='TCP', sport=int(tcp.sport), dport=int(tcp.dport),
                          tcp_flags=_flags_str(tcp), tcp_seq=int(tcp.seq), tcp_ack=int(tcp.ack),
                          tcp_window=int(tcp.window),
                          payload_hex=bytes(tcp.payload).hex())
                if int(tcp.dport) == 443 or int(tcp.sport) == 443:
                    ev['protocol'] = 'HTTPS'
                elif int(tcp.dport) == 80 or int(tcp.sport) == 80:
                    ev['protocol'] = 'HTTP'
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                ev.update(protocol='UDP', sport=int(udp.sport), dport=int(udp.dport),
                          payload_hex=bytes(udp.payload).hex())
                if int(udp.dport) == 443 or int(udp.sport) == 443:
                    ev['protocol'] = 'QUIC'
                elif int(udp.dport) == 53 or int(udp.sport) == 53:
                    ev['protocol'] = 'DNS'
            elif pkt.haslayer(ICMP):
                ev['protocol'] = 'ICMP'
            elif pkt.haslayer(ARP):
                ev.update(protocol='ARP', src_ip=str(pkt[ARP].psrc or ''), dst_ip=str(pkt[ARP].pdst or ''))
            elif pkt.haslayer(Raw):
                ev['payload_hex'] = bytes(pkt[Raw].load).hex()
            events.append(ev)
    return events


def parse_pcap(path, limit=0):
    """Parse a classic PCAP into compact events using Rust, falling back to Scapy."""
    if _core is not None:
        try:
            return _core.parse_pcap(str(path), int(limit or 0))
        except Exception:
            pass
    return _parse_scapy_basic(path, limit)


def parse_pcap_with_engine(path, limit=0):
    """Return ``(events, engine_name)`` with automatic Scapy fallback."""
    if _core is not None:
        try:
            return _core.parse_pcap(str(path), int(limit or 0)), 'rust'
        except Exception:
            pass
    return _parse_scapy_basic(path, limit), 'scapy'


def parse_pcap_flows(path, limit=0):
    """Return Rust-reassembled TCP flow metadata (HTTP request/status + TLS SNI) when available."""
    if _core is not None and hasattr(_core, 'parse_pcap_flows'):
        try:
            return _core.parse_pcap_flows(str(path), int(limit or 0))
        except Exception:
            pass
    return []


def live_capture_available():
    """True when the compiled Rust extension exposes Linux live capture."""
    if _core is None or not hasattr(_core, 'live_capture_available'):
        return False
    try:
        return bool(_core.live_capture_available())
    except Exception:
        return False


def capture_live(interface, count=0, timeout_ms=1000, bpf=None):
    """Capture raw frames with the Rust AF_PACKET backend (Linux, CAP_NET_RAW/root required)."""
    if _core is None or not hasattr(_core, 'capture_live'):
        raise RuntimeError('Rust live capture extension is not installed')
    return _core.capture_live(str(interface), int(count or 0), int(timeout_ms or 0), bpf)


def is_rust_event(ev):
    return _core is not None and isinstance(ev, dict) and 'payload_hex' in ev


def basic_to_packet_event(ev):
    """Convert a compact Rust/Scapy basic event into the live ``PacketEvent`` shape."""
    from datetime import datetime

    ts = float(ev.get('ts') or 0)
    dt = datetime.fromtimestamp(ts) if ts else datetime.now()
    size = int(ev.get('size') or 0)
    payload = bytes.fromhex(ev.get('payload_hex') or '')
    raw_hex = ev.get('raw_hex') or ''
    text = payload[:1000].decode('utf-8', errors='ignore')
    if text and sum(1 for c in text if c.isprintable() or c in '\r\n\t') / max(len(text), 1) >= 0.7:
        preview = text
    elif payload:
        preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:1000])
    else:
        preview = None
    hex_dump = []
    for i in range(0, min(len(payload), 512), 16):
        chunk = payload[i:i + 16]
        hex_dump.append({
            'offset': f'{i:04x}',
            'hex': ' '.join(f'{b:02x}' for b in chunk),
            'ascii': ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk),
        })
    details = {}
    if ev.get('sport') is not None:
        details['sport'] = ev['sport']
    if ev.get('dport') is not None:
        details['dport'] = ev['dport']
    if ev.get('tcp_flags') is not None:
        details['flags'] = ev['tcp_flags']
        details['seq'] = ev.get('tcp_seq')
        details['ack'] = ev.get('tcp_ack')
        details['window'] = ev.get('tcp_window')
    if ev.get('protocol') == 'DNS':
        details['length'] = size
    elif ev.get('protocol') in ('UDP', 'QUIC'):
        details['length'] = size
    if ev.get('ttl') is not None:
        ttl = ev['ttl']
    else:
        ttl = None
    event = {
        'id': ev.get('id'), 'ts': round(ts, 6),
        'timestamp': dt.strftime('%H:%M:%S.%f')[:-3],
        'full_timestamp': dt.isoformat(), 'size': size,
        'protocol': ev.get('protocol') or 'OTHER', 'details': details,
        'payload': preview, 'hex_dump': hex_dump or None, 'http_info': None, 'direction': 'forwarded',
        'src_ip': ev.get('src_ip') or 'unknown', 'dst_ip': ev.get('dst_ip') or 'unknown',
        'src_mac': ev.get('src_mac') or '', 'dst_mac': ev.get('dst_mac') or '',
        'raw_hex': raw_hex, 'raw_frame_len': len(raw_hex) // 2,
        'layers': [], '_raw_payload': payload or None, '_raw_packet': None,
        '_http_infos': [],
    }
    if ttl is not None:
        event['ttl'] = ttl
    if payload:
        event['payload_size'] = len(payload)
    return event

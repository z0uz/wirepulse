"""Phase 3: Interactive PCAP Workbench sessions, NL->Display Filter compiler, Packet Explainer & Topology."""
import os
import re
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, Ether, ICMP, IP, IPv6, PcapReader, TCP, UDP

from netmon import diagnostics, dissect, display_filter, pcap_diff
from netmon.secrets_audit import REDACTED_PAYLOAD_NOTICE, scan_packet_for_leaks
from netmon.streams import StreamAssembler


# ---------------------------------------------------------------- 1. Interactive PCAP Workbench
MAX_WORKBENCH_SESSIONS = 8
MAX_WORKBENCH_PACKETS = 10000
MAX_WORKBENCH_CONCURRENT_OPENS = 2
WORKBENCH_OPEN_SEM = threading.BoundedSemaphore(MAX_WORKBENCH_CONCURRENT_OPENS)


def _decode_workbench_packet(pid, pkt, streams):
    """Lightweight isolated decoder for PCAP workbench sessions (does not touch live monitor_data)."""
    ts = float(getattr(pkt, 'time', 0) or 0)
    dt = datetime.fromtimestamp(ts) if ts > 0 else datetime.now()
    try:
        raw_bytes = bytes(pkt)
    except Exception:
        raw_bytes = b''
    info = {
        'id': pid,
        'timestamp': dt.strftime('%H:%M:%S.%f')[:-3],
        'full_timestamp': dt.isoformat(timespec='milliseconds'),
        'size': len(raw_bytes),
        'protocol': 'OTHER',
        'src_ip': '', 'dst_ip': '',
        'src_mac': '', 'dst_mac': '',
        'direction': 'captured',
        'content_type': '',
        'details': {},
        'http_info': None,
        'payload': '',
        'payload_size': 0,
        'raw_hex': raw_bytes[:65535].hex(),
        'raw_frame_len': len(raw_bytes),
        'layers': [],
    }
    if pkt.haslayer(Ether):
        eth = pkt.getlayer(Ether)
        info['src_mac'] = str(eth.src or '')
        info['dst_mac'] = str(eth.dst or '')

    if pkt.haslayer(ARP):
        arp = pkt.getlayer(ARP)
        info['protocol'] = 'ARP'
        info['src_ip'] = str(arp.psrc or '')
        info['dst_ip'] = str(arp.pdst or '')
        info['details'] = {'operation': int(arp.op), 'hwsrc': str(arp.hwsrc or ''), 'hwdst': str(arp.hwdst or '')}
    elif pkt.haslayer(IP) or pkt.haslayer(IPv6):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        info['src_ip'] = str(ip.src or '')
        info['dst_ip'] = str(ip.dst or '')
        info['ttl'] = int(getattr(ip, 'ttl', getattr(ip, 'hlim', 0)) or 0)
        if pkt.haslayer(TCP):
            tcp = pkt.getlayer(TCP)
            info['protocol'] = 'TCP'
            flags = str(tcp.flags)
            payload = bytes(tcp.payload)
            info['payload_size'] = len(payload)
            info['details'] = {
                'sport': int(tcp.sport), 'dport': int(tcp.dport),
                'flags': flags, 'seq': int(tcp.seq), 'ack': int(tcp.ack), 'window': int(tcp.window),
            }
            if payload:
                heads, sni = streams.feed((info['src_ip'], int(tcp.sport), info['dst_ip'], int(tcp.dport)),
                                          int(tcp.seq), payload, flags)
                tls = streams.last_tls
                if tls:
                    info['protocol'] = 'HTTPS'
                    info['details']['tls'] = tls
                    if tls.get('sni'):
                        info['details']['sni'] = tls['sni']
                    if tls.get('ja3'):
                        info['details']['ja3'] = tls['ja3']
                    if tls.get('ja4'):
                        info['details']['ja4'] = tls['ja4']
                    if tls.get('version'):
                        info['details']['tls_version'] = tls['version']
                elif sni:
                    info['protocol'] = 'HTTPS'
                    info['details']['sni'] = sni
                if heads:
                    info['protocol'] = 'HTTP'
                    head_txt = heads[0].decode('latin1', errors='replace')
                    first = head_txt.splitlines()[0] if head_txt else ''
                    parts = first.split()
                    if first.startswith('HTTP/'):
                        info['http_info'] = {'type': 'response', 'status': parts[1] if len(parts) > 1 else ''}
                    elif len(parts) >= 2:
                        host = ''
                        for ln in head_txt.splitlines()[1:]:
                            if ln.lower().startswith('host:'):
                                host = ln.split(':', 1)[1].strip()
                                break
                        info['http_info'] = {'type': 'request', 'method': parts[0], 'path': parts[1], 'host': host}
                elif payload.startswith(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'):
                    info['protocol'] = 'HTTP2'
                if scan_packet_for_leaks(info, payload):
                    info['frame_redacted'] = True
                    info['payload_redacted'] = True
                    info['raw_hex'] = None
                    info['payload'] = REDACTED_PAYLOAD_NOTICE
                    if info.get('http_info') and 'path' in info['http_info']:
                        info['http_info']['path'] = '[REDACTED]'
                else:
                    info['payload'] = payload[:1024].decode('utf-8', errors='ignore')
        elif pkt.haslayer(UDP):
            udp = pkt.getlayer(UDP)
            info['protocol'] = 'UDP'
            payload = bytes(udp.payload)
            info['payload_size'] = len(payload)
            info['details'] = {'sport': int(udp.sport), 'dport': int(udp.dport), 'length': int(udp.len or len(payload))}
            if pkt.haslayer(DNS):
                dns = pkt.getlayer(DNS)
                info['protocol'] = 'DNS'
                info['details']['rcode'] = int(dns.rcode)
                if dns.qd and pkt.haslayer(DNSQR):
                    qr = pkt.getlayer(DNSQR)
                    qname = qr.qname.decode('utf-8', errors='ignore').rstrip('.') if isinstance(qr.qname, bytes) else str(qr.qname)
                    info['details']['query'] = qname
                    info['details']['qtype'] = int(qr.qtype)
            elif 443 in (int(udp.sport), int(udp.dport)) and len(payload) > 5 and (payload[0] & 0x80):
                info['protocol'] = 'QUIC'
            if payload and scan_packet_for_leaks(info, payload):
                info['frame_redacted'] = True
                info['payload_redacted'] = True
                info['raw_hex'] = None
                info['payload'] = REDACTED_PAYLOAD_NOTICE
        elif pkt.haslayer(ICMP):
            icmp = pkt.getlayer(ICMP)
            info['protocol'] = 'ICMP'
            info['details'] = {'type': int(icmp.type), 'code': int(icmp.code)}

    # Lightweight layer name list for protocol hierarchy & display filters
    layer = pkt
    seen = 0
    while layer is not None and layer.__class__.__name__ != 'NoPayload' and seen < 16:
        seen += 1
        info['layers'].append({'name': getattr(layer, 'name', layer.__class__.__name__), 'class': layer.__class__.__name__})
        layer = layer.payload
    info['color_rule'] = display_filter.classify_packet_color(info)
    return info


class WorkbenchSession:
    def __init__(self, sid, name, path):
        self.id = sid
        self.name = name
        self.path = path
        self.created = time.time()
        self.packets = []
        self.raw_by_id = {}
        self.raw_ids = []
        self.raw_pkts = []
        self.truncated = False
        self._load()

    def _load(self):
        streams = StreamAssembler()
        pid = 0
        with PcapReader(self.path) as reader:
            for pkt in reader:
                pid += 1
                if pid > MAX_WORKBENCH_PACKETS:
                    self.truncated = True
                    break
                info = _decode_workbench_packet(pid, pkt, streams)
                self.packets.append(info)
                self.raw_by_id[pid] = pkt
                self.raw_ids.append(pid)
                self.raw_pkts.append(pkt)

    def summary(self):
        return {
            'id': self.id,
            'name': self.name,
            'packets': len(self.packets),
            'truncated': self.truncated,
            'created': datetime.fromtimestamp(self.created).isoformat(timespec='seconds'),
        }

    def public_packets(self, filter_expr='', q='', protocol='', src='', dst='', port=None,
                       ts_from=None, ts_to=None, limit=500, offset=0, keylog_path=None):
        pkts = self.packets
        if ts_from is not None or ts_to is not None:
            pkts = pcap_diff.filter_packets_by_time(pkts, ts_from=ts_from, ts_to=ts_to)
        engine = 'none'
        if filter_expr:
            pkts, engine = display_filter.filter_packets(pkts, self.raw_by_id, filter_expr, keylog_path=keylog_path)
        if protocol:
            pu = protocol.upper()
            pkts = [p for p in pkts if (p.get('protocol') or '').upper() == pu]
        if src:
            pkts = [p for p in pkts if src in (p.get('src_ip') or '')]
        if dst:
            pkts = [p for p in pkts if dst in (p.get('dst_ip') or '')]
        if port is not None:
            pkts = [p for p in pkts if (p.get('details') or {}).get('sport') == port or
                    (p.get('details') or {}).get('dport') == port]
        if q:
            ql = q.lower()
            pkts = [p for p in pkts if ql in ' '.join(str(x) for x in (
                p.get('src_ip', ''), p.get('dst_ip', ''), p.get('protocol', ''),
                (p.get('details') or {}).get('sni', ''), (p.get('details') or {}).get('query', ''),
                (p.get('http_info') or {}).get('host', ''), (p.get('http_info') or {}).get('path', ''),
                p.get('payload', ''))).lower()]
        total = len(pkts)
        slice_pkts = [{k: v for k, v in p.items() if k not in ('layers', 'raw_hex', 'raw_frame_len')}
                      for p in pkts[offset:offset + limit]]
        return {'packets': slice_pkts, 'total': total, 'buffer_size': len(self.packets),
                'filter': filter_expr, 'filter_engine': engine}

    def packet_tree(self, pid, keylog_path=None):
        if pid < 1 or pid > len(self.packets):
            return None
        raw_pkt = self.raw_by_id.get(pid)
        ctx = dissect.flow_context_packets(self.raw_ids, self.raw_pkts, pid, raw_pkt) if (keylog_path and raw_pkt is not None) else []
        return dissect.dissect_packet_tree(self.packets[pid - 1], raw_pkt=raw_pkt, keylog_path=keylog_path, context_pkts=ctx)

    def expert_info(self):
        return diagnostics.analyze_expert_info(self.raw_ids, self.raw_pkts, self.packets)

    def close(self):
        if self.path and os.path.isfile(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass


class WorkbenchManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions = OrderedDict()

    def open_file(self, name, path):
        sid = f'wb-{uuid.uuid4().hex[:10]}'
        # Bound concurrent synchronous PCAP parsing so parallel uploads cannot exhaust CPU/RAM.
        with WORKBENCH_OPEN_SEM:
            sess = WorkbenchSession(sid, name, path)
        with self._lock:
            self._sessions[sid] = sess
            while len(self._sessions) > MAX_WORKBENCH_SESSIONS:
                _old_id, old = self._sessions.popitem(last=False)
                old.close()
        return sess

    def list_sessions(self):
        with self._lock:
            return [s.summary() for s in self._sessions.values()]

    def get(self, sid):
        with self._lock:
            return self._sessions.get(sid)

    def delete(self, sid):
        with self._lock:
            sess = self._sessions.pop(sid, None)
        if sess is not None:
            sess.close()
            return True
        return False


workbench_manager = WorkbenchManager()


# ---------------------------------------------------------------- 2. Natural-Language -> Display Filter
_IP_RE = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
_PORT_RE = re.compile(r'\bport\s+(\d{1,5})\b', re.I)
_DOMAIN_RE = re.compile(r'\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|io|dev|cloud|gov|edu|local|test|xyz|top|co|uk|de|fr))\b', re.I)


def nl_to_display_filter_heuristic(prompt):
    """Fast deterministic Natural Language -> Wireshark display filter compiler (works offline without an LLM)."""
    text = (prompt or '').strip()
    low = text.lower()
    clauses = []

    # Protocols
    if any(w in low for w in ('http error', '4xx', '5xx', 'failed http', 'http fail')):
        clauses.append('http.response.code >= 400')
    elif 'http' in low and 'https' not in low:
        clauses.append('http')
    if any(w in low for w in ('nxdomain', 'failed dns', 'dns error', 'dns fail')):
        clauses.append('dns.flags.rcode != 0')
    elif 'dns' in low:
        clauses.append('dns')
    if any(w in low for w in ('tls', 'https', 'ssl', 'sni')):
        clauses.append('tls')
    if 'arp' in low:
        clauses.append('arp')
    if 'icmp' in low or 'ping' in low:
        clauses.append('icmp')
    if 'quic' in low:
        clauses.append('quic')

    # TCP flags
    if any(w in low for w in ('reset', 'rst')):
        clauses.append('tcp.flags.reset == 1')
    if any(w in low for w in ('syn', 'port scan', 'handshake')):
        clauses.append('tcp.flags.syn == 1')
    if 'fin' in low:
        clauses.append('tcp.flags.fin == 1')

    # HTTP methods
    for method in ('POST', 'GET', 'PUT', 'DELETE'):
        if re.search(rf'\b{method.lower()}\b', low) and ('http' in low or 'request' in low or 'post ' in low):
            clauses.append(f'http.request.method == "{method}"')

    # Ports
    ports = [int(p) for p in _PORT_RE.findall(text) if 1 <= int(p) <= 65535]
    if len(ports) == 1:
        clauses.append(f'(tcp.port == {ports[0]} || udp.port == {ports[0]})')
    elif len(ports) > 1:
        pset = ' '.join(str(p) for p in ports)
        clauses.append(f'(tcp.port in {{{pset}}} || udp.port in {{{pset}}})')

    # IPs
    ips = _IP_RE.findall(text)
    if len(ips) == 1:
        if any(w in low for w in ('from ', 'source ', 'src ')):
            clauses.append(f'ip.src == {ips[0]}')
        elif any(w in low for w in ('to ', 'dest ', 'destination ', 'dst ')):
            clauses.append(f'ip.dst == {ips[0]}')
        else:
            clauses.append(f'ip.addr == {ips[0]}')
    elif len(ips) >= 2:
        clauses.append(f'ip.addr == {ips[0]} && ip.addr == {ips[1]}')

    # Domains
    doms = _DOMAIN_RE.findall(text)
    if doms:
        d = doms[0]
        clauses.append(f'(http.host contains "{d}" || dns.qry.name contains "{d}" || tls.handshake.extensions_server_name contains "{d}")')

    # Large packets
    if any(w in low for w in ('large', 'big', 'jumbo')):
        clauses.append('frame.len >= 1000')

    if not clauses:
        return '', 'Could not map prompt to a known Wireshark field — try naming a protocol (http, dns, tls, arp), IP, port, or TCP flag.'
    expr = ' && '.join(dict.fromkeys(clauses))
    return expr, 'Generated via built-in Wireshark filter compiler.'


def explain_packet_deterministic(pkt_info):
    """Deterministic packet explainer (always available even without an LLM; never exposes raw secrets)."""
    proto = pkt_info.get('protocol') or 'UNKNOWN'
    src = pkt_info.get('src_ip') or pkt_info.get('src_mac') or 'unknown'
    dst = pkt_info.get('dst_ip') or pkt_info.get('dst_mac') or 'unknown'
    d = pkt_info.get('details') or {}
    h = pkt_info.get('http_info') or {}
    lines = [f"Packet #{pkt_info.get('id')} is a {pkt_info.get('size', 0)}-byte {proto} frame from {src} to {dst}."]
    if d.get('sport') and d.get('dport'):
        lines.append(f"Transport ports: {d['sport']} -> {d['dport']}.")
    if d.get('flags'):
        fmap = {'S': 'SYN (start connection)', 'A': 'ACK', 'P': 'PSH (push data)', 'R': 'RST (abrupt reset)', 'F': 'FIN (graceful close)'}
        desc = ', '.join(fmap[c] for c in str(d['flags']) if c in fmap)
        lines.append(f"TCP flags [{d['flags']}]: {desc}.")
    if h.get('type') == 'request':
        lines.append(f"Cleartext HTTP {h.get('method')} request to {h.get('host')}{h.get('path')}.")
    elif h.get('type') == 'response':
        lines.append(f"Cleartext HTTP response with status {h.get('status')} ({h.get('content_type') or 'unknown type'}).")
    if d.get('sni'):
        lines.append(f"TLS ClientHello targeting SNI '{d['sni']}' (version: {d.get('tls_version') or 'unknown'}).")
    if d.get('ja4'):
        lines.append(f"Client TLS fingerprint JA4={d['ja4']} (JA3={d.get('ja3', 'n/a')}).")
    if d.get('query'):
        lines.append(f"DNS query for '{d['query']}' (qtype={d.get('qtype', '?')}, rcode={d.get('rcode', 0)}).")
    if pkt_info.get('frame_redacted'):
        lines.append("Security warning: cleartext credential material was detected in this frame and automatically redacted.")
    return ' '.join(lines)


# ---------------------------------------------------------------- 3. Live Network Topology
def build_topology(devices, connections, alerts_list, max_nodes=40, max_edges=80):
    """Build node/edge graph for interactive Network Topology visualization."""
    alerted_ips = set()
    alert_counts = {}
    for a in alerts_list:
        for key in ('src', 'dst', 'src_ip', 'dst_ip'):
            ip = a.get(key) or (a.get('evidence') or {}).get(key)
            if ip:
                alerted_ips.add(ip)
                alert_counts[ip] = alert_counts.get(ip, 0) + 1

    # Rank nodes by total bytes
    scored = []
    for ip, dev in devices.items():
        tb = int(dev.get('bytes_sent', 0)) + int(dev.get('bytes_received', 0))
        tp = int(dev.get('packets_sent', 0)) + int(dev.get('packets_received', 0))
        scored.append((tb + alert_counts.get(ip, 0) * 100000, ip, dev, tb, tp))
    scored.sort(reverse=True)
    kept_ips = set()
    nodes = []
    for _score, ip, dev, tb, tp in scored[:max_nodes]:
        kept_ips.add(ip)
        is_private = ip.startswith(('10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.', '172.2', '172.30.', '172.31.', '127.', 'fe80:'))
        nodes.append({
            'id': ip,
            'label': dev.get('name') or ip,
            'mac': dev.get('mac') or '',
            'scope': 'internal' if is_private else 'external',
            'bytes': tb,
            'packets': tp,
            'alerts': alert_counts.get(ip, 0),
        })

    edges = []
    sorted_conns = sorted(connections.items(), key=lambda kv: kv[1].get('bytes', 0), reverse=True)
    for conn_key, conn in sorted_conns:
        parts = conn_key.split(':', 1) if str(conn_key).count(':') == 1 else str(conn_key).rsplit(':', 1)
        src = conn.get('src') or (parts[0] if len(parts) > 0 else '')
        dst = conn.get('dst') or (parts[1] if len(parts) > 1 else '')
        if not src or not dst or src == dst:
            continue
        if src not in kept_ips or dst not in kept_ips:
            continue
        edges.append({
            'src': src,
            'dst': dst,
            'bytes': int(conn.get('bytes', 0)),
            'packets': int(conn.get('packets', 0)),
            'protocols': list(conn.get('protocols', ()))[:5],
            'alerted': src in alerted_ips or dst in alerted_ips,
        })
        if len(edges) >= max_edges:
            break

    return {'nodes': nodes, 'edges': edges, 'total_devices': len(devices), 'total_connections': len(connections)}

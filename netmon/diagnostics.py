"""Wireshark-grade deep diagnostics: TCP Expert Info, Export Objects, Protocol Hierarchy, IO Graphs & Flow Diagrams."""
import hashlib
import os
import re
import zlib
from collections import defaultdict

from scapy.all import IP, IPv6, TCP

from netmon import display_filter, pcap_analyzer
from netmon.secrets_audit import scan_packet_for_leaks


# ---------------------------------------------------------------- 1. TCP Expert Info
def analyze_expert_info(raw_ids, raw_pkts, packets_info=None):
    """Compute Wireshark-style Expert Info (retransmissions, dup ACKs, out-of-order,
    zero window, RSTs, SYN handshake RTT, HTTP/DNS errors) across buffered packets.
    """
    items = []
    # flow_key = (client_ip, client_port, server_ip, server_port) canonicalized
    flows = {}
    dir_state = defaultdict(lambda: {
        'seen_seqs': set(),
        'max_next_seq': None,
        'last_ack': None,
        'dup_ack_count': 0,
    })
    syn_ts = {}
    synack_ts = {}

    for pid, pkt in zip(raw_ids, raw_pkts):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        tcp = pkt.getlayer(TCP)
        if ip is None or tcp is None:
            continue
        src, dst = str(ip.src), str(ip.dst)
        sp, dp = int(tcp.sport), int(tcp.dport)
        a, b = (src, sp), (dst, dp)
        fkey = (a, b) if a <= b else (b, a)
        flow_label = f'{fkey[0][0]}:{fkey[0][1]} ↔ {fkey[1][0]}:{fkey[1][1]}'
        fstat = flows.get(fkey)
        if fstat is None:
            fstat = flows[fkey] = {
                'flow': flow_label,
                'src': fkey[0][0], 'sport': fkey[0][1],
                'dst': fkey[1][0], 'dport': fkey[1][1],
                'packets': 0, 'bytes': 0,
                'retransmits': 0, 'out_of_order': 0, 'dup_acks': 0,
                'zero_windows': 0, 'rsts': 0, 'handshake_rtt_ms': None,
            }
        fstat['packets'] += 1
        try:
            fstat['bytes'] += len(bytes(pkt))
        except Exception:
            pass

        flags = int(tcp.flags)
        seq = int(tcp.seq)
        ack = int(tcp.ack)
        win = int(tcp.window)
        plen = len(bytes(tcp.payload))
        ts = float(getattr(pkt, 'time', 0) or 0)
        dkey = (src, sp, dst, dp)
        st = dir_state[dkey]

        is_syn = bool(flags & 0x02)
        is_ack = bool(flags & 0x10)
        is_rst = bool(flags & 0x04)
        is_fin = bool(flags & 0x01)

        # Handshake RTT measurement
        if is_syn and not is_ack:
            syn_ts[fkey] = ts
        elif is_syn and is_ack and fkey in syn_ts and fkey not in synack_ts:
            synack_ts[fkey] = ts
            rtt = max(0.0, (ts - syn_ts[fkey]) * 1000.0)
            if rtt < 60000:
                fstat['handshake_rtt_ms'] = round(rtt, 2)

        # RST detection
        if is_rst:
            fstat['rsts'] += 1
            items.append({
                'packet_id': pid, 'severity': 'warning', 'category': 'TCP RST',
                'flow': flow_label, 'summary': f'Connection reset ({src}:{sp} → {dst}:{dp})',
            })

        # Zero window
        if win == 0 and not is_rst and not is_fin and not is_syn:
            fstat['zero_windows'] += 1
            items.append({
                'packet_id': pid, 'severity': 'warning', 'category': 'Zero Window',
                'flow': flow_label, 'summary': f'TCP ZeroWindow advertised by {src}:{sp}',
            })

        # Retransmission / Out-of-order (for segments carrying payload)
        if plen > 0:
            sig = (seq, plen)
            if sig in st['seen_seqs']:
                fstat['retransmits'] += 1
                items.append({
                    'packet_id': pid, 'severity': 'warning', 'category': 'Retransmission',
                    'flow': flow_label, 'summary': f'TCP Retransmission seq={seq} len={plen}',
                })
            elif st['max_next_seq'] is not None and seq < st['max_next_seq']:
                fstat['out_of_order'] += 1
                items.append({
                    'packet_id': pid, 'severity': 'note', 'category': 'Out-of-Order',
                    'flow': flow_label, 'summary': f'TCP Out-Of-Order seq={seq} (expected >= {st["max_next_seq"]})',
                })
            st['seen_seqs'].add(sig)
            nxt = (seq + plen) & 0xFFFFFFFF
            if st['max_next_seq'] is None or nxt > st['max_next_seq']:
                st['max_next_seq'] = nxt
        elif is_ack and not is_syn and not is_fin and not is_rst:
            if st['last_ack'] == ack:
                st['dup_ack_count'] += 1
                if st['dup_ack_count'] >= 3:
                    fstat['dup_acks'] += 1
                    items.append({
                        'packet_id': pid, 'severity': 'note', 'category': 'Duplicate ACK',
                        'flow': flow_label, 'summary': f'TCP Dup ACK #{st["dup_ack_count"]} ack={ack}',
                    })
            else:
                st['last_ack'] = ack
                st['dup_ack_count'] = 1

    # Application-layer errors (HTTP 4xx/5xx & DNS errors)
    for pkt in (packets_info or []):
        pid = pkt.get('id')
        http = pkt.get('http_info') or {}
        details = pkt.get('details') or {}
        flow_label = f"{pkt.get('src_ip', '?')} → {pkt.get('dst_ip', '?')}"
        status = http.get('status')
        if status is not None:
            try:
                code = int(str(status).split()[0])
                if code >= 500:
                    items.append({'packet_id': pid, 'severity': 'error', 'category': 'HTTP 5xx',
                                  'flow': flow_label, 'summary': f'HTTP {code} server error'})
                elif code >= 400:
                    items.append({'packet_id': pid, 'severity': 'warning', 'category': 'HTTP 4xx',
                                  'flow': flow_label, 'summary': f'HTTP {code} client error'})
            except (ValueError, IndexError):
                pass
        rcode = details.get('rcode')
        if str(pkt.get('protocol') or '').upper() == 'DNS' and rcode not in (None, '', 0, '0', 'NOERROR'):
            items.append({'packet_id': pid, 'severity': 'warning', 'category': 'DNS Error',
                          'flow': flow_label, 'summary': f"DNS rcode={rcode} for {details.get('query') or '?'}"})

    sev_counts = {'error': 0, 'warning': 0, 'note': 0, 'chat': 0}
    for it in items:
        sev_counts[it['severity']] = sev_counts.get(it['severity'], 0) + 1

    flow_list = sorted(flows.values(),
                       key=lambda f: (f['retransmits'] + f['rsts'] + f['zero_windows'], f['bytes']),
                       reverse=True)
    rtts = [f['handshake_rtt_ms'] for f in flow_list if f['handshake_rtt_ms'] is not None]
    avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None

    return {
        'summary': {
            'errors': sev_counts['error'],
            'warnings': sev_counts['warning'],
            'notes': sev_counts['note'],
            'total_items': len(items),
            'tcp_flows': len(flow_list),
            'avg_handshake_rtt_ms': avg_rtt,
        },
        'items': items[:500],
        'flows': flow_list[:200],
    }


# ---------------------------------------------------------------- 2. Export Objects (HTTP/FTP)
_CD_FILENAME_RE = re.compile(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', re.I)


def _decode_chunked_stream(data, start):
    """Parse HTTP/1.1 chunked body starting at ``start``. Returns ``(decoded_bytes, end_offset)``."""
    out = bytearray()
    pos = start
    while pos < len(data):
        nl = data.find(b'\r\n', pos)
        if nl == -1:
            break
        size_line = data[pos:nl].split(b';', 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        if chunk_len < 0:
            break
        pos = nl + 2
        if chunk_len == 0:
            # Skip optional trailer headers up to terminating CRLF
            end_tr = data.find(b'\r\n\r\n', nl)
            if end_tr != -1:
                pos = end_tr + 4
            elif data[pos:pos + 2] == b'\r\n':
                pos += 2
            break
        end_chunk = pos + chunk_len
        if end_chunk > len(data):
            out.extend(data[pos:])
            pos = len(data)
            break
        out.extend(data[pos:end_chunk])
        pos = end_chunk
        if data[pos:pos + 2] == b'\r\n':
            pos += 2
    return bytes(out), pos


def _scan_body_for_leaks(probe, body):
    """Scan the entire exported body in overlapping 64 KiB windows so no bytes go unscanned."""
    if not body:
        return False
    step = 65536
    overlap = 256
    pos = 0
    while pos < len(body):
        chunk = body[pos:pos + step]
        if scan_packet_for_leaks(probe, chunk):
            return True
        if pos + step >= len(body):
            break
        pos += step - overlap
    return False


def _parse_http_exchanges(c2s_bytes, s2c_bytes):
    """Extract (method, host, uri) requests and matching (status, content_type, filename, body) responses."""
    reqs = []
    for m in re.finditer(rb'(GET|POST|PUT|DELETE|PATCH|HEAD)\s+([^\s]+)\s+HTTP/1\.[01]\r\n(.*?)\r\n\r\n', c2s_bytes, re.S):
        method = m.group(1).decode('latin1', errors='replace')
        uri = m.group(2).decode('latin1', errors='replace')
        hdr_block = m.group(3).decode('latin1', errors='replace')
        host = ''
        for line in hdr_block.splitlines():
            if line.lower().startswith('host:'):
                host = line.split(':', 1)[1].strip()
                break
        reqs.append((method, host, uri))

    objects = []
    pos = 0
    idx = 0
    while pos < len(s2c_bytes):
        start = s2c_bytes.find(b'HTTP/1.', pos)
        if start == -1:
            break
        hdr_end = s2c_bytes.find(b'\r\n\r\n', start)
        if hdr_end == -1:
            break
        hdr_raw = s2c_bytes[start:hdr_end].decode('latin1', errors='replace')
        lines = hdr_raw.splitlines()
        if not lines:
            break
        parts = lines[0].split()
        status = parts[1] if len(parts) > 1 else '200'
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()
        req = reqs[idx] if idx < len(reqs) else ('GET', '', f'/object_{idx}')
        idx += 1
        body_start = hdr_end + 4
        no_body = (req[0].upper() == 'HEAD' or status.startswith('1') or status in ('204', '304'))
        is_chunked = 'chunked' in headers.get('transfer-encoding', '').lower()
        clen = None
        if 'content-length' in headers:
            try:
                clen = int(headers['content-length'])
            except ValueError:
                clen = None
        if no_body:
            body = b''
            pos = body_start
        elif is_chunked:
            body, pos = _decode_chunked_stream(s2c_bytes, body_start)
        elif clen is not None and clen >= 0:
            body = s2c_bytes[body_start:body_start + clen]
            pos = body_start + clen
        else:
            next_resp = s2c_bytes.find(b'HTTP/1.', body_start)
            if next_resp != -1:
                body = s2c_bytes[body_start:next_resp]
                pos = next_resp
            else:
                body = s2c_bytes[body_start:]
                pos = len(s2c_bytes)

        enc = headers.get('content-encoding', '').lower()
        max_decomp = 5 * 1024 * 1024  # 5 MB cap to defeat decompression bombs
        if enc == 'gzip' and body:
            try:
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                out = dec.decompress(body, max_decomp + 1)
                if len(out) <= max_decomp and not dec.unconsumed_tail:
                    body = out
            except Exception:
                pass
        elif enc == 'deflate' and body:
            try:
                dec = zlib.decompressobj()
                out = dec.decompress(body, max_decomp + 1)
                if len(out) <= max_decomp and not dec.unconsumed_tail:
                    body = out
            except Exception:
                pass

        ctype = headers.get('content-type', 'application/octet-stream').split(';', 1)[0].strip()
        cd = headers.get('content-disposition', '')
        fn_m = _CD_FILENAME_RE.search(cd)
        if fn_m:
            filename = os.path.basename(fn_m.group(1).strip())
        else:
            clean_uri = req[2].split('?', 1)[0].rstrip('/')
            filename = os.path.basename(clean_uri) or f'response_{idx}.bin'

        if body:
            objects.append({
                'protocol': 'HTTP',
                'hostname': req[1] or 'unknown',
                'uri': req[2],
                'status': status,
                'content_type': ctype,
                'filename': filename[:120],
                'body': body,
            })
    return objects


def extract_objects(raw_ids, raw_pkts, max_objects=100, max_object_bytes=5 * 1024 * 1024,
                    max_total_bytes=64 * 1024 * 1024):
    """Reconstruct transferred objects (HTTP responses) from buffered packets.

    Returns ``(metadata_list, blobs_by_id)``. Redacts/skips objects containing cleartext credentials.
    """
    flow_segs = defaultdict(lambda: {'c2s': [], 's2c': [], 'isn': {}, 'first_pid': None})
    for pid, pkt in zip(raw_ids, raw_pkts):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        tcp = pkt.getlayer(TCP)
        if ip is None or tcp is None:
            continue
        src, dst, sp, dp = str(ip.src), str(ip.dst), int(tcp.sport), int(tcp.dport)
        sp_srv = sp < 1024 or sp in pcap_analyzer.PORT_NAMES
        dp_srv = dp < 1024 or dp in pcap_analyzer.PORT_NAMES
        if dp_srv and not sp_srv:
            fkey, direction = (src, sp, dst, dp), 'c2s'
        elif sp_srv and not dp_srv:
            fkey, direction = (dst, dp, src, sp), 's2c'
        else:
            a, b = (src, sp), (dst, dp)
            fkey, direction = ((src, sp, dst, dp), 'c2s') if a <= b else ((dst, dp, src, sp), 's2c')
        entry = flow_segs[fkey]
        if entry['first_pid'] is None:
            entry['first_pid'] = pid
        data = bytes(tcp.payload)
        flags = int(tcp.flags)
        seq = int(tcp.seq)
        if flags & 0x02 and direction not in entry['isn']:
            entry['isn'][direction] = (seq + 1) & 0xFFFFFFFF
        if data:
            entry[direction].append((seq, data, float(getattr(pkt, 'time', 0) or 0), pid))

    metas = []
    blobs = {}
    total_bytes = 0
    for fkey, entry in flow_segs.items():
        if not entry['s2c']:
            continue
        flow = pcap_analyzer.Flow(0, 'TCP', (fkey[0], fkey[1]), (fkey[2], fkey[3]), 0.0)
        for d in ('c2s', 's2c'):
            flow.segs[d] = entry[d]
            if d in entry['isn']:
                flow.isn[d] = entry['isn'][d]
            elif entry[d]:
                flow.isn[d] = entry[d][0][0]
        c2s = flow.data('c2s')
        s2c = flow.data('s2c')
        if b'HTTP/1.' not in s2c:
            continue
        for obj in _parse_http_exchanges(c2s, s2c):
            full_body = obj['body']
            truncated = len(full_body) > max_object_bytes
            body = full_body[:max_object_bytes]
            probe = {'protocol': 'HTTP', 'src_ip': fkey[2], 'dst_ip': fkey[0],
                     'details': {'sport': fkey[3], 'dport': fkey[1]}, 'payload': None, 'content_type': obj['content_type']}
            if _scan_body_for_leaks(probe, body):
                continue
            if total_bytes + len(body) > max_total_bytes:
                return metas, blobs
            sha = hashlib.sha256(body).hexdigest()
            oid = f'obj-{len(metas) + 1}-{sha[:8]}'
            metas.append({
                'id': oid,
                'packet_id': entry['first_pid'],
                'protocol': obj['protocol'],
                'hostname': obj['hostname'] or fkey[2],
                'filename': obj['filename'],
                'content_type': obj['content_type'],
                'size': len(body),
                'original_size': len(full_body),
                'truncated': truncated,
                'sha256': sha,
                'src': f'{fkey[2]}:{fkey[3]}',
                'dst': f'{fkey[0]}:{fkey[1]}',
            })
            blobs[oid] = (obj['filename'], obj['content_type'], body)
            total_bytes += len(body)
            if len(metas) >= max_objects:
                return metas, blobs
    return metas, blobs


# ---------------------------------------------------------------- 3. Protocol Hierarchy
def build_protocol_hierarchy(packets_info):
    """Build Wireshark-style Protocol Hierarchy Statistics from buffered packets."""
    total_pkts = len(packets_info)
    total_bytes = sum(int(p.get('size') or 0) for p in packets_info) or 1
    tree = {}

    for pkt in packets_info:
        size = int(pkt.get('size') or 0)
        layers = [l.get('name') or l.get('class') for l in (pkt.get('layers') or []) if isinstance(l, dict)]
        if not layers:
            # Synthesize from src_ip / protocol
            layers = ['Ethernet']
            src_ip = str(pkt.get('src_ip') or '')
            if ':' in src_ip:
                layers.append('IPv6')
            elif src_ip and src_ip != 'N/A':
                layers.append('IP')
            proto = str(pkt.get('protocol') or 'Other')
            if proto.upper() in ('HTTP', 'HTTPS', 'TLS'):
                layers.extend(['TCP', proto.upper()])
            elif proto.upper() in ('DNS', 'QUIC'):
                layers.extend(['UDP', proto.upper()])
            elif proto.upper() not in ('IP', 'IPV6', 'ETHERNET'):
                layers.append(proto.upper())
        # Deduplicate consecutive identical names & drop Raw
        clean = []
        for lname in layers:
            if lname and lname != 'Raw' and (not clean or clean[-1] != lname):
                clean.append(lname)
        node_map = tree
        for lname in clean:
            entry = node_map.get(lname)
            if entry is None:
                entry = node_map[lname] = {'name': lname, 'packets': 0, 'bytes': 0, 'children': {}}
            entry['packets'] += 1
            entry['bytes'] += size
            node_map = entry['children']

    def _finalize(node_map):
        out = []
        for entry in sorted(node_map.values(), key=lambda x: x['packets'], reverse=True):
            out.append({
                'name': entry['name'],
                'packets': entry['packets'],
                'pct_packets': round((entry['packets'] / max(total_pkts, 1)) * 100.0, 2),
                'bytes': entry['bytes'],
                'pct_bytes': round((entry['bytes'] / total_bytes) * 100.0, 2),
                'children': _finalize(entry['children']),
            })
        return out

    return {'total_packets': total_pkts, 'total_bytes': sum(int(p.get('size') or 0) for p in packets_info),
            'hierarchy': _finalize(tree)}


# ---------------------------------------------------------------- 4. Multi-Filter IO Graphs
def _pkt_epoch(pkt, raw_by_id):
    raw = raw_by_id.get(pkt.get('id'))
    if raw is not None:
        ts = getattr(raw, 'time', None)
        if ts:
            return float(ts)
    # Fallback: monotonic packet id as pseudo-seconds
    return float(pkt.get('id') or 0)


def build_io_graph(packets_info, raw_by_id, series_specs=None, bucket_sec=1.0, keylog_path=None):
    """Build multi-series Wireshark IO Graph data over time buckets."""
    bucket_sec = max(0.1, min(float(bucket_sec or 1.0), 3600.0))
    if not series_specs:
        series_specs = [
            {'name': 'All Traffic', 'filter': ''},
            {'name': 'HTTP/TLS', 'filter': 'http || tls'},
            {'name': 'DNS', 'filter': 'dns'},
            {'name': 'TCP SYN/RST', 'filter': 'tcp.flags.syn == 1 || tcp.flags.reset == 1'},
        ]
    if not packets_info:
        return {'bucket_sec': bucket_sec, 'labels': [], 'series': []}

    epochs = {p['id']: _pkt_epoch(p, raw_by_id) for p in packets_info}
    t0 = min(epochs.values())
    t1 = max(epochs.values())
    span = max(t1 - t0, bucket_sec)
    # Auto-widen bucket if span would produce > 120 buckets
    if span / bucket_sec > 120:
        bucket_sec = round(span / 80.0, 2)
    nbuckets = max(1, min(120, int(span / bucket_sec) + 1))
    labels = [f'+{round(i * bucket_sec, 1)}s' for i in range(nbuckets)]

    out_series = []
    for spec in series_specs[:6]:
        name = spec.get('name') or spec.get('filter') or 'All'
        flt = (spec.get('filter') or '').strip()
        if flt:
            try:
                matched, _eng = display_filter.filter_packets(packets_info, raw_by_id, flt, keylog_path=keylog_path)
            except display_filter.FilterError:
                matched = []
        else:
            matched = packets_info
        pkts_b = [0] * nbuckets
        bytes_b = [0] * nbuckets
        for p in matched:
            b = min(nbuckets - 1, max(0, int((epochs[p['id']] - t0) / bucket_sec)))
            pkts_b[b] += 1
            bytes_b[b] += int(p.get('size') or 0)
        out_series.append({'name': name, 'filter': flt, 'packets': pkts_b, 'bytes': bytes_b, 'total': len(matched)})

    return {'bucket_sec': bucket_sec, 'labels': labels, 'series': out_series}


# ---------------------------------------------------------------- 5. Sequence / Flow Diagram
def build_flow_diagram(packets_info, limit=80):
    """Build Wireshark-style Sequence / Ladder Flow Diagram nodes and arrows."""
    sample = packets_info[-max(1, min(limit, 300)):]
    hosts = []
    host_idx = {}
    arrows = []
    for p in sample:
        src = p.get('src_ip') or p.get('src_mac') or 'unknown'
        dst = p.get('dst_ip') or p.get('dst_mac') or 'unknown'
        for h in (src, dst):
            if h not in host_idx:
                if len(hosts) >= 12:
                    continue
                host_idx[h] = len(hosts)
                hosts.append(h)
        if src not in host_idx or dst not in host_idx:
            continue
        d = p.get('details') or {}
        http = p.get('http_info') or {}
        label = p.get('protocol') or ''
        if http.get('type') == 'request':
            label = f"{http.get('method', '')} {http.get('path', '')}"[:42]
        elif http.get('type') == 'response':
            label = f"HTTP {http.get('status', '')}"
        elif d.get('query'):
            label = f"DNS {d['query']}"[:42]
        elif d.get('sni'):
            label = f"TLS {d['sni']}"[:42]
        elif d.get('flags'):
            label = f"TCP [{d['flags']}] {d.get('sport', '')}→{d.get('dport', '')}"
        elif d.get('operation'):
            label = f"ARP op={d['operation']}"
        arrows.append({
            'packet_id': p.get('id'),
            'time': p.get('timestamp') or '',
            'from': host_idx[src],
            'to': host_idx[dst],
            'src': src,
            'dst': dst,
            'protocol': p.get('protocol') or '',
            'label': label,
            'color_rule': display_filter.classify_packet_color(p),
        })
    return {'hosts': hosts, 'arrows': arrows}

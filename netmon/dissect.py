"""Wireshark-style packet dissection tree with byte offsets for hex linking.

Uses ``tshark -T pdml`` when ``tshark`` is available (exact Wireshark field names,
labels, and byte positions, plus optional TLS keylog decryption), with a Scapy-based
fallback that computes accurate per-layer and per-field byte offsets.
"""
import os
import shutil
import tempfile
import xml.etree.ElementTree as ET

from scapy.all import IP, IPv6, TCP, wrpcap

from netmon.tshark_limit import run_tshark

# Map (Scapy layer class, field name) -> Wireshark display filter name
_SCAPY_TO_WS_FIELD = {
    ('Ether', 'dst'): 'eth.dst',
    ('Ether', 'src'): 'eth.src',
    ('Ether', 'type'): 'eth.type',
    ('IP', 'version'): 'ip.version',
    ('IP', 'ihl'): 'ip.hdr_len',
    ('IP', 'tos'): 'ip.dsfield',
    ('IP', 'len'): 'ip.len',
    ('IP', 'id'): 'ip.id',
    ('IP', 'flags'): 'ip.flags',
    ('IP', 'frag'): 'ip.frag_offset',
    ('IP', 'ttl'): 'ip.ttl',
    ('IP', 'proto'): 'ip.proto',
    ('IP', 'chksum'): 'ip.checksum',
    ('IP', 'src'): 'ip.src',
    ('IP', 'dst'): 'ip.dst',
    ('IPv6', 'version'): 'ipv6.version',
    ('IPv6', 'tc'): 'ipv6.tclass',
    ('IPv6', 'fl'): 'ipv6.flow',
    ('IPv6', 'plen'): 'ipv6.plen',
    ('IPv6', 'nh'): 'ipv6.nxt',
    ('IPv6', 'hlim'): 'ipv6.hlim',
    ('IPv6', 'src'): 'ipv6.src',
    ('IPv6', 'dst'): 'ipv6.dst',
    ('TCP', 'sport'): 'tcp.srcport',
    ('TCP', 'dport'): 'tcp.dstport',
    ('TCP', 'seq'): 'tcp.seq',
    ('TCP', 'ack'): 'tcp.ack',
    ('TCP', 'dataofs'): 'tcp.hdr_len',
    ('TCP', 'flags'): 'tcp.flags',
    ('TCP', 'window'): 'tcp.window_size_value',
    ('TCP', 'chksum'): 'tcp.checksum',
    ('TCP', 'urgptr'): 'tcp.urgent_pointer',
    ('UDP', 'sport'): 'udp.srcport',
    ('UDP', 'dport'): 'udp.dstport',
    ('UDP', 'len'): 'udp.length',
    ('UDP', 'chksum'): 'udp.checksum',
    ('ICMP', 'type'): 'icmp.type',
    ('ICMP', 'code'): 'icmp.code',
    ('ICMP', 'chksum'): 'icmp.checksum',
    ('ICMP', 'id'): 'icmp.ident',
    ('ICMP', 'seq'): 'icmp.seq',
    ('ARP', 'hwtype'): 'arp.hw.type',
    ('ARP', 'ptype'): 'arp.proto.type',
    ('ARP', 'op'): 'arp.opcode',
    ('ARP', 'hwsrc'): 'arp.src.hw_mac',
    ('ARP', 'psrc'): 'arp.src.proto_ipv4',
    ('ARP', 'hwdst'): 'arp.dst.hw_mac',
    ('ARP', 'pdst'): 'arp.dst.proto_ipv4',
    ('DNS', 'id'): 'dns.id',
    ('DNS', 'qr'): 'dns.flags.response',
    ('DNS', 'opcode'): 'dns.flags.opcode',
    ('DNS', 'rcode'): 'dns.flags.rcode',
    ('DNS', 'qdcount'): 'dns.count.queries',
    ('DNS', 'ancount'): 'dns.count.answers',
}

_SCAPY_LAYER_PROTO = {
    'Ether': 'eth',
    'IP': 'ip',
    'IPv6': 'ipv6',
    'TCP': 'tcp',
    'UDP': 'udp',
    'ICMP': 'icmp',
    'ARP': 'arp',
    'DNS': 'dns',
    'Raw': 'data',
}


def _quote_filter_val(val):
    s = str(val)
    if s.isdigit():
        return s
    escaped = s.replace('\\', '\\\\').replace('"', '\\"')
    return f'"{escaped}"'


def _make_filter(ws_name, value):
    if not ws_name:
        return ''
    if value is None or value == '':
        return ws_name
    return f'{ws_name} == {_quote_filter_val(value)}'


def _pdml_node(elem, depth=0):
    name = elem.attrib.get('name') or ''
    showname = elem.attrib.get('showname') or ''
    show = elem.attrib.get('show') or ''
    pos = int(elem.attrib.get('pos') or 0)
    size = int(elem.attrib.get('size') or 0)
    label = showname or (f'{name}: {show}' if name and show else name or show or 'Field')
    flt = _make_filter(name, show) if (name and show and depth > 0) else name
    children = []
    if depth < 5:
        for child in elem:
            if child.tag in ('field', 'proto'):
                children.append(_pdml_node(child, depth + 1))
    node = {
        'name': name,
        'label': label,
        'value': show,
        'offset': pos,
        'length': size,
        'filter': flt,
    }
    if children:
        node['children'] = children
    return node


def flow_context_packets(raw_ids, raw_pkts, target_pid, target_pkt, max_preceding=200):
    """Return preceding frames on the same IP+TCP 4-tuple so tshark can decrypt TLS with SSLKEYLOGFILE."""
    if target_pkt is None:
        return []
    ip = target_pkt.getlayer(IP) or target_pkt.getlayer(IPv6)
    tcp = target_pkt.getlayer(TCP)
    if ip is None or tcp is None:
        return []
    ep = {(str(ip.src), int(tcp.sport)), (str(ip.dst), int(tcp.dport))}
    ctx = []
    for pid, pkt in zip(raw_ids, raw_pkts):
        if pid >= target_pid:
            break
        pip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        ptcp = pkt.getlayer(TCP)
        if pip is None or ptcp is None:
            continue
        if {(str(pip.src), int(ptcp.sport)), (str(pip.dst), int(ptcp.dport))} == ep:
            ctx.append(pkt)
    return ctx[-max_preceding:]


def _dissect_tshark_pdml(raw_pkt, keylog_path=None, context_pkts=None):
    """Run ``tshark -T pdml`` on a Scapy packet (with optional TLS handshake context) and return a byte-linked tree."""
    tshark = shutil.which('tshark')
    if not tshark or raw_pkt is None:
        return None
    fd, tmp = tempfile.mkstemp(suffix='.pcap')
    os.close(fd)
    try:
        frames = list(context_pkts or []) + [raw_pkt]
        target_num = len(frames)
        wrpcap(tmp, frames)
        cmd = [tshark, '-n', '-r', tmp, '-T', 'pdml']
        if keylog_path and os.path.isfile(keylog_path):
            cmd.extend(['-o', f'tls.keylog_file:{keylog_path}'])
        if target_num > 1:
            cmd.extend(['-Y', f'frame.number == {target_num}'])
        res = run_tshark(cmd, capture_output=True, text=True, errors='replace', timeout=20)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        root = ET.fromstring(res.stdout)
        packet_el = root.find('packet')
        if packet_el is None:
            return None
        tree = []
        for proto in packet_el.findall('proto'):
            pname = proto.attrib.get('name') or ''
            if pname == 'geninfo':
                continue
            tree.append(_pdml_node(proto, depth=0))
        return tree if tree else None
    except Exception:
        return None
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _field_byte_length(layer, desc):
    """Estimate exact encoded byte size of a Scapy field descriptor on a live layer."""
    try:
        val = layer.getfieldval(desc.name)
    except Exception:
        return 0
    try:
        raw = desc.addfield(layer, b'', desc.i2m(layer, val))
        return len(raw)
    except Exception:
        pass
    sz = getattr(desc, 'sz', None)
    if isinstance(sz, int) and sz > 0:
        return sz
    return 0


def _fmt_val(val, limit=180):
    if isinstance(val, (bytes, bytearray)):
        if len(val) <= 32:
            return val.hex()
        return f'<{len(val)} bytes>'
    s = str(val)
    return s if len(s) <= limit else s[:limit - 1] + '…'


def _dissect_scapy(raw_pkt, pkt_info):
    """Build a byte-offset protocol tree directly from a Scapy packet (or pkt_info fallback)."""
    if raw_pkt is None:
        # Fallback to pre-serialized layers without raw packet
        tree = []
        for layer in (pkt_info.get('layers') or []):
            cls = layer.get('class') or layer.get('name') or 'Layer'
            proto = _SCAPY_LAYER_PROTO.get(cls, cls.lower())
            children = []
            for f in (layer.get('fields') or []):
                ws = _SCAPY_TO_WS_FIELD.get((cls, f['name']), '')
                children.append({
                    'name': ws or f"{proto}.{f['name']}",
                    'label': f"{f['name']}: {f['value']}",
                    'value': str(f['value']),
                    'offset': 0,
                    'length': 0,
                    'filter': _make_filter(ws, f['value']) if ws else '',
                })
            tree.append({
                'name': proto,
                'label': f"{layer.get('name') or cls} ({cls})",
                'value': '',
                'offset': 0,
                'length': 0,
                'filter': proto,
                'children': children,
            })
        return tree

    try:
        full_raw = bytes(raw_pkt)
    except Exception:
        full_raw = b''
    total_len = len(full_raw)
    tree = [{
        'name': 'frame',
        'label': f"Frame {pkt_info.get('id', '?')}: {total_len} bytes on wire",
        'value': str(total_len),
        'offset': 0,
        'length': total_len,
        'filter': f"frame.number == {pkt_info.get('id', 0)}",
        'children': [
            {
                'name': 'frame.number',
                'label': f"Frame Number: {pkt_info.get('id', '?')}",
                'value': str(pkt_info.get('id', '')),
                'offset': 0,
                'length': total_len,
                'filter': f"frame.number == {pkt_info.get('id', 0)}",
            },
            {
                'name': 'frame.len',
                'label': f"Frame Length: {total_len} bytes",
                'value': str(total_len),
                'offset': 0,
                'length': total_len,
                'filter': f"frame.len == {total_len}",
            },
        ],
    }]

    layer = raw_pkt
    cursor = 0
    seen = 0
    while layer is not None and layer.__class__.__name__ != 'NoPayload' and seen < 64:
        seen += 1
        cls = layer.__class__.__name__
        name = getattr(layer, 'name', cls)
        proto = _SCAPY_LAYER_PROTO.get(cls, cls.lower())
        try:
            layer_total = len(bytes(layer))
        except Exception:
            layer_total = 0
        payload = layer.payload
        try:
            payload_len = len(bytes(payload)) if (payload is not None and payload.__class__.__name__ != 'NoPayload') else 0
        except Exception:
            payload_len = 0
        header_len = max(0, layer_total - payload_len) if cls != 'Raw' else layer_total
        layer_offset = min(cursor, total_len)

        children = []
        fcursor = layer_offset
        bit_accum = 0
        descriptors = list(getattr(layer, 'fields_desc', []) or [])
        for desc in descriptors:
            fname = getattr(desc, 'name', '')
            if not fname:
                continue
            try:
                val = getattr(layer, fname, None)
            except Exception:
                val = (getattr(layer, 'fields', {}) or {}).get(fname)
            if val is None:
                continue
            # Handle BitField descriptors cleanly (share bytes until 8 bits accumulate)
            bits = getattr(desc, 'size', None) if desc.__class__.__name__.endswith('BitField') or 'Bit' in desc.__class__.__name__ else None
            if isinstance(bits, int) and bits > 0 and bits < 64 and 'Bit' in desc.__class__.__name__:
                foff = fcursor + (bit_accum // 8)
                end_byte = (bit_accum + bits + 7) // 8
                flen = max(1, end_byte - (bit_accum // 8))
                bit_accum += bits
                if bit_accum % 8 == 0:
                    fcursor += bit_accum // 8
                    bit_accum = 0
            else:
                if bit_accum:
                    fcursor += (bit_accum + 7) // 8
                    bit_accum = 0
                flen = _field_byte_length(layer, desc)
                foff = fcursor
                if flen > 0:
                    fcursor = min(layer_offset + header_len, fcursor + flen)

            if foff + flen > total_len:
                flen = max(0, total_len - foff)

            val_str = _fmt_val(val)
            ws = _SCAPY_TO_WS_FIELD.get((cls, fname), '')
            children.append({
                'name': ws or f'{proto}.{fname}',
                'label': f'{fname}: {val_str}',
                'value': val_str,
                'offset': foff,
                'length': flen,
                'filter': _make_filter(ws, val_str) if ws else '',
            })

        # Add synthesized HTTP / TLS / DNS application details if present on the top layer
        label_extra = ''
        if cls == 'IP':
            label_extra = f", Src: {getattr(layer, 'src', '')}, Dst: {getattr(layer, 'dst', '')}"
        elif cls == 'TCP':
            label_extra = f", Src Port: {getattr(layer, 'sport', '')}, Dst Port: {getattr(layer, 'dport', '')}, Flags: {getattr(layer, 'flags', '')}"
        elif cls == 'UDP':
            label_extra = f", Src Port: {getattr(layer, 'sport', '')}, Dst Port: {getattr(layer, 'dport', '')}"
        elif cls == 'Ether':
            label_extra = f", Src: {getattr(layer, 'src', '')}, Dst: {getattr(layer, 'dst', '')}"

        tree.append({
            'name': proto,
            'label': f'{name}{label_extra} ({header_len} bytes)',
            'value': '',
            'offset': layer_offset,
            'length': header_len,
            'filter': proto,
            'children': children,
        })
        cursor = min(total_len, layer_offset + header_len)
        layer = payload

    # Append parsed HTTP / TLS / DNS virtual layer for quick filter-click even without tshark
    http_info = pkt_info.get('http_info') or {}
    if http_info:
        h_children = []
        if http_info.get('method'):
            h_children.append({'name': 'http.request.method', 'label': f"Method: {http_info['method']}",
                               'value': http_info['method'], 'offset': cursor, 'length': 0,
                               'filter': _make_filter('http.request.method', http_info['method'])})
        if http_info.get('host'):
            h_children.append({'name': 'http.host', 'label': f"Host: {http_info['host']}",
                               'value': http_info['host'], 'offset': cursor, 'length': 0,
                               'filter': _make_filter('http.host', http_info['host'])})
        if http_info.get('path'):
            h_children.append({'name': 'http.request.uri', 'label': f"URI: {http_info['path']}",
                               'value': http_info['path'], 'offset': cursor, 'length': 0,
                               'filter': _make_filter('http.request.uri', http_info['path'])})
        if http_info.get('status'):
            h_children.append({'name': 'http.response.code', 'label': f"Status: {http_info['status']}",
                               'value': str(http_info['status']), 'offset': cursor, 'length': 0,
                               'filter': _make_filter('http.response.code', http_info['status'])})
        if http_info.get('user_agent'):
            h_children.append({'name': 'http.user_agent', 'label': f"User-Agent: {http_info['user_agent']}",
                               'value': http_info['user_agent'], 'offset': cursor, 'length': 0,
                               'filter': _make_filter('http.user_agent', http_info['user_agent'])})
        if h_children:
            tree.append({
                'name': 'http',
                'label': 'Hypertext Transfer Protocol (parsed)',
                'value': '',
                'offset': max(0, total_len - (pkt_info.get('payload_size') or 0)),
                'length': pkt_info.get('payload_size') or 0,
                'filter': 'http',
                'children': h_children,
            })

    details = pkt_info.get('details') or {}
    if details.get('sni') or details.get('ja3') or details.get('ja4'):
        t_children = []
        if details.get('sni'):
            t_children.append({'name': 'tls.handshake.extensions_server_name', 'label': f"SNI: {details['sni']}",
                               'value': details['sni'], 'offset': 0, 'length': 0,
                               'filter': _make_filter('tls.handshake.extensions_server_name', details['sni'])})
        if details.get('tls_version'):
            t_children.append({'name': 'tls.handshake.version', 'label': f"Version: {details['tls_version']}",
                               'value': str(details['tls_version']), 'offset': 0, 'length': 0,
                               'filter': 'tls'})
        if details.get('ja3'):
            t_children.append({'name': 'tls.ja3', 'label': f"JA3: {details['ja3']}",
                               'value': details['ja3'], 'offset': 0, 'length': 0,
                               'filter': _make_filter('tls.ja3', details['ja3'])})
        if details.get('ja4'):
            t_children.append({'name': 'tls.ja4', 'label': f"JA4: {details['ja4']}",
                               'value': details['ja4'], 'offset': 0, 'length': 0,
                               'filter': _make_filter('tls.ja4', details['ja4'])})
        tree.append({
            'name': 'tls',
            'label': 'Transport Layer Security (parsed)',
            'value': '',
            'offset': max(0, total_len - (pkt_info.get('payload_size') or 0)),
            'length': pkt_info.get('payload_size') or 0,
            'filter': 'tls',
            'children': t_children,
        })

    return tree


def dissect_packet_tree(pkt_info, raw_pkt=None, keylog_path=None, context_pkts=None):
    """Return a JSON-serializable Wireshark-style dissection tree with byte offsets."""
    pid = pkt_info.get('id')
    if pkt_info.get('frame_redacted') or pkt_info.get('payload_redacted') or not pkt_info.get('raw_hex'):
        return {
            'packet_id': pid,
            'engine': 'redacted',
            'redacted': True,
            'frame_len': pkt_info.get('size', 0),
            'raw_hex': '',
            'tree': [],
        }

    tree = _dissect_tshark_pdml(raw_pkt, keylog_path=keylog_path, context_pkts=context_pkts)
    engine = 'tshark-pdml' if tree else 'scapy'
    if not tree:
        tree = _dissect_scapy(raw_pkt, pkt_info)

    raw_hex = pkt_info.get('raw_hex') or ''
    if not raw_hex and raw_pkt is not None:
        try:
            raw_hex = bytes(raw_pkt)[:65535].hex()
        except Exception:
            raw_hex = ''
    return {
        'packet_id': pid,
        'engine': engine,
        'redacted': False,
        'frame_len': len(raw_hex) // 2 if raw_hex else pkt_info.get('size', 0),
        'raw_hex': raw_hex,
        'tree': tree,
    }

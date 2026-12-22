"""Wire-speed external engine ingestion: Suricata EVE-JSON and Zeek JSON logs.

Allows running Suricata or Zeek at multi-Gbps on the NIC while streaming normalized
alerts, DNS queries, HTTP requests, TLS metadata, and flow stats directly into NetMon.
"""
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone

from netmon import events as event_bus
from netmon.state import monitor_data

log = logging.getLogger('netmon.ingest')

_SURICATA_SEV = {1: 'critical', 2: 'high', 3: 'medium', 4: 'low'}


def normalize_eve_record(rec):
    """Normalize a single Suricata EVE-JSON dict into a NetMon event dict (or None)."""
    if not isinstance(rec, dict) or 'event_type' not in rec:
        return None
    et = str(rec.get('event_type') or '').lower()
    ts = rec.get('timestamp') or datetime.now(timezone.utc).isoformat()
    src = rec.get('src_ip') or ''
    dst = rec.get('dest_ip') or ''
    sport = rec.get('src_port')
    dport = rec.get('dest_port')
    proto = str(rec.get('proto') or 'TCP').upper()

    if et == 'alert':
        al = rec.get('alert') or {}
        sev_num = al.get('severity', 2)
        sev = _SURICATA_SEV.get(sev_num, 'medium')
        sid = al.get('signature_id', '')
        return {
            'kind': 'alert',
            'uid': f'eve-{uuid.uuid4().hex[:10]}',
            'rule_id': f'SURICATA-{sid}' if sid else 'SURICATA',
            'title': al.get('signature') or 'Suricata Alert',
            'type': al.get('category') or 'Suricata Alert',
            'severity': sev,
            'message': f"{src}:{sport or '?'} -> {dst}:{dport or '?'} ({al.get('signature') or et})",
            'src': src,
            'dst': dst,
            'proto': proto,
            'timestamp': ts,
            'status': 'new',
            'source': 'suricata',
        }
    if et == 'dns':
        dns = rec.get('dns') or {}
        rr = dns.get('rrname') or ''
        return {
            'kind': 'dns', 'src': src, 'dst': dst, 'domain': rr,
            'qtype': dns.get('rrtype') or 'A', 'rcode': dns.get('rcode') or '',
            'timestamp': ts, 'source': 'suricata',
        }
    if et == 'http':
        http = rec.get('http') or {}
        return {
            'kind': 'http', 'src': src, 'dst': dst,
            'host': http.get('hostname') or dst,
            'path': http.get('url') or '/',
            'method': http.get('http_method') or 'GET',
            'user_agent': http.get('http_user_agent') or '',
            'status': http.get('status'),
            'timestamp': ts, 'source': 'suricata',
        }
    if et == 'tls':
        tls = rec.get('tls') or {}
        return {
            'kind': 'tls', 'src': src, 'dst': dst,
            'sni': tls.get('sni') or '',
            'version': tls.get('version') or '',
            'ja3': (tls.get('ja3') or {}).get('hash') if isinstance(tls.get('ja3'), dict) else (tls.get('ja3') or ''),
            'timestamp': ts, 'source': 'suricata',
        }
    if et == 'flow':
        fl = rec.get('flow') or {}
        pkts = int(fl.get('pkts_toserver', 0)) + int(fl.get('pkts_toclient', 0))
        byt = int(fl.get('bytes_toserver', 0)) + int(fl.get('bytes_toclient', 0))
        return {
            'kind': 'flow', 'src': src, 'dst': dst, 'sport': sport, 'dport': dport,
            'proto': proto, 'packets': pkts, 'bytes': byt, 'timestamp': ts, 'source': 'suricata',
        }
    return None


def normalize_zeek_record(rec, log_type=None):
    """Normalize a single Zeek JSON log record (conn, dns, http, ssl, notice)."""
    if not isinstance(rec, dict):
        return None
    src = rec.get('id.orig_h') or rec.get('src') or ''
    dst = rec.get('id.resp_h') or rec.get('dst') or ''
    dport = rec.get('id.resp_p')
    ts_raw = rec.get('ts')
    if isinstance(ts_raw, (int, float)):
        ts = datetime.fromtimestamp(ts_raw, tz=timezone.utc).isoformat()
    else:
        ts = str(ts_raw or datetime.now(timezone.utc).isoformat())

    kind = log_type
    if not kind:
        if 'note' in rec:
            kind = 'notice'
        elif 'query' in rec:
            kind = 'dns'
        elif 'uri' in rec or 'method' in rec:
            kind = 'http'
        elif 'server_name' in rec or 'cipher' in rec:
            kind = 'ssl'
        elif 'orig_bytes' in rec or 'proto' in rec:
            kind = 'conn'

    if kind == 'notice':
        return {
            'kind': 'alert',
            'uid': f'zeek-{uuid.uuid4().hex[:10]}',
            'rule_id': f"ZEEK-{rec.get('note', 'NOTICE')}",
            'title': str(rec.get('note') or 'Zeek Notice'),
            'type': 'Zeek Notice',
            'severity': 'high',
            'message': str(rec.get('msg') or f'{src} -> {dst}'),
            'src': src, 'dst': dst, 'timestamp': ts, 'status': 'new', 'source': 'zeek',
        }
    if kind == 'dns':
        return {
            'kind': 'dns', 'src': src, 'dst': dst, 'domain': rec.get('query') or '',
            'qtype': rec.get('qtype_name') or 'A', 'rcode': rec.get('rcode_name') or '',
            'timestamp': ts, 'source': 'zeek',
        }
    if kind == 'http':
        return {
            'kind': 'http', 'src': src, 'dst': dst,
            'host': rec.get('host') or dst, 'path': rec.get('uri') or '/',
            'method': rec.get('method') or 'GET', 'user_agent': rec.get('user_agent') or '',
            'status': rec.get('status_code'), 'timestamp': ts, 'source': 'zeek',
        }
    if kind == 'ssl':
        return {
            'kind': 'tls', 'src': src, 'dst': dst,
            'sni': rec.get('server_name') or '', 'version': rec.get('version') or '',
            'ja3': rec.get('ja3') or '', 'timestamp': ts, 'source': 'zeek',
        }
    if kind == 'conn':
        pkts = int(rec.get('orig_pkts') or 0) + int(rec.get('resp_pkts') or 0)
        byt = int(rec.get('orig_bytes') or 0) + int(rec.get('resp_bytes') or 0)
        return {
            'kind': 'flow', 'src': src, 'dst': dst, 'dport': dport,
            'proto': str(rec.get('proto') or 'TCP').upper(),
            'packets': max(1, pkts), 'bytes': byt, 'timestamp': ts, 'source': 'zeek',
        }
    return None


def apply_ingested_event(ev):
    """Apply a normalized Suricata/Zeek event into ``monitor_data`` and publish SSE updates."""
    if not ev:
        return False
    kind = ev.get('kind')
    src = ev.get('src') or ''
    dst = ev.get('dst') or ''
    ts = ev.get('timestamp') or datetime.now(timezone.utc).isoformat()

    with monitor_data['lock']:
        if src and src not in monitor_data['devices']:
            monitor_data['devices'][src] = {
                'ip': src, 'mac': 'external', 'name': src,
                'first_seen': ts, 'last_seen': ts,
                'packets_sent': 0, 'packets_received': 0, 'bytes_sent': 0, 'bytes_received': 0,
            }
        if kind == 'alert':
            monitor_data['alerts'].append(ev)
            event_bus.bus.publish('alert', ev)
        elif kind == 'dns' and ev.get('domain'):
            dom = ev['domain']
            monitor_data['dns_queries'][src or 'unknown'].append({'domain': dom, 'timestamp': ts})
            site = monitor_data['visited_sites'][dom]
            site['count'] += 1
            site['last_seen'] = ts
            site['type'] = 'DNS'
            if src:
                site['ips'].add(src)
            monitor_data['protocols']['DNS'] += 1
        elif kind == 'http':
            monitor_data['http_requests'].append({
                'timestamp': ts, 'src_ip': src, 'dst_ip': dst,
                'info': {
                    'type': 'request', 'method': ev.get('method', 'GET'),
                    'host': ev.get('host', dst), 'path': ev.get('path', '/'),
                    'user_agent': ev.get('user_agent', ''),
                },
            })
            monitor_data['protocols']['HTTP'] += 1
        elif kind == 'tls':
            if ev.get('sni'):
                site = monitor_data['visited_sites'][ev['sni']]
                site['count'] += 1
                site['last_seen'] = ts
                site['type'] = 'HTTPS'
                if src:
                    site['ips'].add(src)
            monitor_data['protocols']['HTTPS'] += 1
        elif kind == 'flow':
            pkts = int(ev.get('packets') or 1)
            byt = int(ev.get('bytes') or 0)
            proto = ev.get('proto') or 'TCP'
            monitor_data['stats']['total_packets'] += pkts
            monitor_data['stats']['total_bytes'] += byt
            monitor_data['protocols'][proto] += pkts
            if src and dst:
                key = f'{src}:{dst}'
                c = monitor_data['connections'][key]
                c['src'] = src
                c['dst'] = dst
                c['packets'] += pkts
                c['bytes'] += byt
                c['protocols'].add(proto)
                if ev.get('dport'):
                    c['ports'].add(ev['dport'])
                    monitor_data['ports'][ev['dport']] += pkts
                c['last_seen'] = ts
            if src in monitor_data['devices']:
                monitor_data['devices'][src]['packets_sent'] += pkts
                monitor_data['devices'][src]['bytes_sent'] += byt
                monitor_data['devices'][src]['last_seen'] = ts
    return True


def ingest_lines(lines, fmt='auto', log_type=None):
    """Ingest an iterable of JSONL strings or dicts. Returns ``{'ingested': int, 'errors': int}``."""
    ingested, errors = 0, 0
    for item in lines:
        if isinstance(item, str):
            item = item.strip()
            if not item:
                continue
            try:
                rec = json.loads(item)
            except ValueError:
                errors += 1
                continue
        elif isinstance(item, dict):
            rec = item
        else:
            errors += 1
            continue

        ev = None
        if fmt == 'suricata' or (fmt == 'auto' and 'event_type' in rec):
            ev = normalize_eve_record(rec)
        if ev is None and fmt in ('zeek', 'auto'):
            ev = normalize_zeek_record(rec, log_type=log_type)
        if ev and apply_ingested_event(ev):
            ingested += 1
        else:
            errors += 1
    return {'ingested': ingested, 'errors': errors}


class LogTailer:
    """Background tailer for Suricata EVE-JSON or Zeek JSON log files (handles log rotation)."""

    def __init__(self, path, fmt='auto', poll_interval=0.5):
        self.path = path
        self.fmt = fmt
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self.ingested = 0

    def start(self):
        t = threading.Thread(target=self._run, daemon=True, name=f'netmon-tail-{os.path.basename(self.path)}')
        t.start()
        return t

    def stop(self):
        self._stop.set()

    def _run(self):
        inode, pos = None, 0
        while not self._stop.is_set():
            try:
                st = os.stat(self.path)
                if inode != st.st_ino or st.st_size < pos:
                    inode, pos = st.st_ino, 0
                with open(self.path, 'r', encoding='utf-8', errors='replace') as f:
                    f.seek(pos)
                    batch = f.readlines()
                    pos = f.tell()
                if batch:
                    res = ingest_lines(batch, fmt=self.fmt)
                    self.ingested += res['ingested']
            except FileNotFoundError:
                pass
            except Exception as exc:
                log.debug('Tailer error on %s: %s', self.path, exc)
            self._stop.wait(self.poll_interval)

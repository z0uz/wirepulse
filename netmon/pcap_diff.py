"""PCAP Diff & Time-Travel Timeline Scrubber.

- ``compare_captures`` diffs any two packet collections (e.g., two uploaded
  PCAP Workbench sessions or Live Capture vs an uploaded PCAP), highlighting
  new/removed hosts, new/removed flows, protocol mix shifts, new DNS domains /
  HTTP hosts, and redacted-credential deltas.
- ``build_timeline_buckets`` slices a packet sequence into uniform time bins
  so the UI can render an interactive time-travel scrubber and filter packets
  by ``ts_from`` / ``ts_to``.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple


def _packet_epoch(p: Dict[str, Any]) -> Optional[float]:
    ts = p.get('ts')
    if isinstance(ts, (int, float)) and ts > 0:
        return float(ts)
    ft = p.get('full_timestamp')
    if isinstance(ft, str) and ft:
        try:
            return datetime.fromisoformat(ft.replace('Z', '+00:00')).timestamp()
        except ValueError:
            pass
    return None


def _summarize_capture(packets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    pkt_count = 0
    total_bytes = 0
    hosts: Dict[str, Dict[str, int]] = {}
    flows: Dict[Tuple[str, str, str, int], Dict[str, int]] = {}
    protocols: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    http_hosts: Counter[str] = Counter()
    redacted = 0
    min_ts: Optional[float] = None
    max_ts: Optional[float] = None

    for p in packets:
        pkt_count += 1
        sz = int(p.get('size') or 0)
        total_bytes += sz
        ts = _packet_epoch(p)
        if ts is not None:
            min_ts = ts if min_ts is None else min(min_ts, ts)
            max_ts = ts if max_ts is None else max(max_ts, ts)

        proto = str(p.get('protocol') or 'OTHER').upper()
        protocols[proto] += 1

        src = str(p.get('src_ip') or '')
        dst = str(p.get('dst_ip') or '')
        for ip in (src, dst):
            if ip:
                h = hosts.setdefault(ip, {'packets': 0, 'bytes': 0})
                h['packets'] += 1
                h['bytes'] += sz

        det = p.get('details') or {}
        dport = int(det.get('dport') or 0)
        if src and dst:
            fkey = (src, dst, proto, dport)
            fl = flows.setdefault(fkey, {'packets': 0, 'bytes': 0})
            fl['packets'] += 1
            fl['bytes'] += sz

        dns = p.get('dns_info') or {}
        dns_q = det.get('query') or dns.get('query')
        if dns_q:
            domains[str(dns_q).rstrip('.').lower()] += 1
        http = p.get('http_info') or {}
        if http.get('host'):
            http_hosts[str(http['host']).lower()] += 1

        if p.get('frame_redacted') or p.get('payload_redacted'):
            redacted += 1

    return {
        'packets': pkt_count,
        'bytes': total_bytes,
        'duration': round((max_ts - min_ts), 3) if (min_ts is not None and max_ts is not None) else 0.0,
        'hosts': hosts,
        'flows': flows,
        'protocols': protocols,
        'domains': domains,
        'http_hosts': http_hosts,
        'redacted_packets': redacted,
    }


def compare_captures(
    left_packets: Iterable[Dict[str, Any]],
    right_packets: Iterable[Dict[str, Any]],
    left_label: str = 'Baseline',
    right_label: str = 'Comparison',
    limit: int = 50,
) -> Dict[str, Any]:
    """Compare two captures (``left`` = baseline, ``right`` = comparison)."""
    L = _summarize_capture(left_packets)
    R = _summarize_capture(right_packets)

    left_hosts = set(L['hosts'])
    right_hosts = set(R['hosts'])
    added_hosts = [
        {'ip': ip, 'packets': R['hosts'][ip]['packets'], 'bytes': R['hosts'][ip]['bytes']}
        for ip in sorted(right_hosts - left_hosts, key=lambda x: -R['hosts'][x]['bytes'])[:limit]
    ]
    removed_hosts = [
        {'ip': ip, 'packets': L['hosts'][ip]['packets'], 'bytes': L['hosts'][ip]['bytes']}
        for ip in sorted(left_hosts - right_hosts, key=lambda x: -L['hosts'][x]['bytes'])[:limit]
    ]

    left_flows = set(L['flows'])
    right_flows = set(R['flows'])

    def _flow_row(k: Tuple[str, str, str, int], stats: Dict[str, int]) -> Dict[str, Any]:
        return {
            'src': k[0],
            'dst': k[1],
            'protocol': k[2],
            'dport': k[3],
            'packets': stats['packets'],
            'bytes': stats['bytes'],
        }

    added_flows = [
        _flow_row(k, R['flows'][k])
        for k in sorted(right_flows - left_flows, key=lambda x: -R['flows'][x]['bytes'])[:limit]
    ]
    removed_flows = [
        _flow_row(k, L['flows'][k])
        for k in sorted(left_flows - right_flows, key=lambda x: -L['flows'][x]['bytes'])[:limit]
    ]

    all_protos = sorted(set(L['protocols']) | set(R['protocols']))
    protocol_deltas = []
    for proto in all_protos:
        lc = L['protocols'].get(proto, 0)
        rc = R['protocols'].get(proto, 0)
        protocol_deltas.append({
            'protocol': proto,
            'left': lc,
            'right': rc,
            'delta': rc - lc,
        })
    protocol_deltas.sort(key=lambda x: -abs(x['delta']))

    added_domains = sorted(set(R['domains']) - set(L['domains']))[:limit]
    removed_domains = sorted(set(L['domains']) - set(R['domains']))[:limit]
    added_http_hosts = sorted(set(R['http_hosts']) - set(L['http_hosts']))[:limit]
    removed_http_hosts = sorted(set(L['http_hosts']) - set(R['http_hosts']))[:limit]

    return {
        'left': {
            'label': left_label,
            'packets': L['packets'],
            'bytes': L['bytes'],
            'duration': L['duration'],
            'unique_hosts': len(left_hosts),
            'unique_flows': len(left_flows),
            'redacted_packets': L['redacted_packets'],
        },
        'right': {
            'label': right_label,
            'packets': R['packets'],
            'bytes': R['bytes'],
            'duration': R['duration'],
            'unique_hosts': len(right_hosts),
            'unique_flows': len(right_flows),
            'redacted_packets': R['redacted_packets'],
        },
        'delta': {
            'packets': R['packets'] - L['packets'],
            'bytes': R['bytes'] - L['bytes'],
            'unique_hosts': len(right_hosts) - len(left_hosts),
            'unique_flows': len(right_flows) - len(left_flows),
            'redacted_packets': R['redacted_packets'] - L['redacted_packets'],
        },
        'added_hosts': added_hosts,
        'removed_hosts': removed_hosts,
        'added_flows': added_flows,
        'removed_flows': removed_flows,
        'protocol_deltas': protocol_deltas,
        'added_domains': added_domains,
        'removed_domains': removed_domains,
        'added_http_hosts': added_http_hosts,
        'removed_http_hosts': removed_http_hosts,
    }


def build_timeline_buckets(
    packets: List[Dict[str, Any]],
    buckets: int = 48,
) -> Dict[str, Any]:
    """Slice packets into uniform time buckets for the Time-Travel Scrubber."""
    buckets = max(4, min(200, int(buckets or 48)))
    timed = [(p, _packet_epoch(p)) for p in packets]
    epochs = [ts for _, ts in timed if ts is not None]
    if not epochs:
        return {
            'min_ts': None,
            'max_ts': None,
            'bucket_seconds': 0.0,
            'total_packets': len(packets),
            'buckets': [],
        }

    min_ts = min(epochs)
    max_ts = max(epochs)
    span = max(max_ts - min_ts, 0.001)
    # If capture is very short (e.g. instant replay), still produce clean buckets
    actual_buckets = buckets if span >= 0.01 else min(buckets, max(1, len(epochs)))
    width = span / actual_buckets

    bins: List[Dict[str, Any]] = []
    for i in range(actual_buckets):
        b_start = min_ts + i * width
        b_end = min_ts + (i + 1) * width
        bins.append({
            'index': i,
            'start': round(b_start, 6),
            'end': round(b_end, 6),
            'packets': 0,
            'bytes': 0,
            'errors': 0,
            'redacted': 0,
            'first_id': None,
            'last_id': None,
        })

    for p, ts in timed:
        if ts is None:
            continue
        idx = int((ts - min_ts) / width)
        if idx >= actual_buckets:
            idx = actual_buckets - 1
        elif idx < 0:
            idx = 0
        b = bins[idx]
        b['packets'] += 1
        b['bytes'] += int(p.get('size') or 0)
        pid = p.get('id')
        if pid is not None:
            if b['first_id'] is None:
                b['first_id'] = pid
            b['last_id'] = pid
        if p.get('frame_redacted') or p.get('payload_redacted'):
            b['redacted'] += 1
        det = p.get('details') or {}
        flags = str(det.get('flags') or '')
        http = p.get('http_info') or {}
        dns = p.get('dns_info') or {}
        dns_rcode = det.get('rcode') if det.get('rcode') is not None else dns.get('rcode')
        if 'R' in flags or (http.get('status') and int(http['status']) >= 400) or (dns_rcode is not None and int(dns_rcode) != 0):
            b['errors'] += 1

    return {
        'min_ts': round(min_ts, 6),
        'max_ts': round(max_ts, 6),
        'bucket_seconds': round(width, 6),
        'total_packets': len(packets),
        'buckets': bins,
    }


def filter_packets_by_time(
    packets: List[Dict[str, Any]],
    ts_from: Optional[float] = None,
    ts_to: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Filter a packet list to those within ``[ts_from, ts_to]`` epoch seconds."""
    if ts_from is None and ts_to is None:
        return packets
    out = []
    for p in packets:
        ts = _packet_epoch(p)
        if ts is None:
            continue
        if ts_from is not None and ts < ts_from:
            continue
        if ts_to is not None and ts > ts_to:
            continue
        out.append(p)
    return out

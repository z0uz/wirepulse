"""Per-host behavioral anomaly baseline profiler (zero-rule anomaly detection).

Learns each host's normal destination ports, peer IPs, active UTC hours, and packet/byte
size distribution (Welford online mean & variance). Once a host has at least ``min_samples``
observations, novel ports, novel active hours, or statistically anomalous transfer spikes
emit structured anomaly events for ``NETMON-020``.
"""
import json
import math
import os
import threading
import time
from datetime import datetime, timezone

from netmon import config


class BaselineProfiler:
    def __init__(self, path=None, min_samples=15, z_threshold=3.5):
        self.path = path or os.path.join(config.DATA_DIR, 'baselines.json')
        self.min_samples = max(3, int(min_samples))
        self.z_threshold = float(z_threshold)
        self._lock = threading.RLock()
        self.hosts = {}
        self._load()

    def _load(self):
        if not os.path.isfile(self.path):
            return
        try:
            with open(self.path, 'r', encoding='utf-8') as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                with self._lock:
                    for ip, rec in raw.items():
                        self.hosts[ip] = {
                            'samples': int(rec.get('samples', 0)),
                            'ports': set(rec.get('ports') or []),
                            'peers': set(rec.get('peers') or []),
                            'hours': set(rec.get('hours') or []),
                            'mean_bytes': float(rec.get('mean_bytes', 0.0)),
                            'm2_bytes': float(rec.get('m2_bytes', 0.0)),
                            'last_seen': rec.get('last_seen', ''),
                        }
        except (OSError, ValueError):
            pass

    def save(self):
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = self.path + '.tmp'
            with self._lock:
                serial = {
                    ip: {
                        'samples': h['samples'],
                        'ports': sorted(h['ports'])[:200],
                        'peers': sorted(h['peers'])[:300],
                        'hours': sorted(h['hours']),
                        'mean_bytes': round(h['mean_bytes'], 2),
                        'm2_bytes': round(h['m2_bytes'], 2),
                        'last_seen': h['last_seen'],
                    }
                    for ip, h in self.hosts.items()
                }
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(serial, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def observe(self, src_ip, dst_ip=None, dport=None, size=0, hour=None):
        """Observe a flow/packet from ``src_ip`` and return a list of anomaly event dicts."""
        if not src_ip:
            return []
        if hour is None:
            hour = datetime.now(timezone.utc).hour
        size = max(0, int(size or 0))
        anomalies = []

        with self._lock:
            h = self.hosts.get(src_ip)
            if h is None:
                if len(self.hosts) > 5000:
                    self.hosts.clear()
                h = self.hosts[src_ip] = {
                    'samples': 0, 'ports': set(), 'peers': set(), 'hours': set(),
                    'mean_bytes': 0.0, 'm2_bytes': 0.0, 'last_seen': '',
                }

            mature = h['samples'] >= self.min_samples

            # Check anomalies against established baseline BEFORE updating it
            if mature:
                if dport is not None and int(dport) not in h['ports'] and len(h['ports']) < 80:
                    anomalies.append({
                        'type': 'behavioral_anomaly',
                        'src': src_ip, 'dst': dst_ip or '',
                        'reason': f'novel destination port {dport} (not seen in {h["samples"]} baseline samples)',
                        'metric': 'novel_port', 'value': int(dport),
                    })
                if hour not in h['hours'] and len(h['hours']) <= 16:
                    anomalies.append({
                        'type': 'behavioral_anomaly',
                        'src': src_ip, 'dst': dst_ip or '',
                        'reason': f'activity during unusual UTC hour {hour:02d}:00',
                        'metric': 'unusual_hour', 'value': hour,
                    })
                if size > 0 and h['samples'] >= 5:
                    variance = h['m2_bytes'] / max(1, h['samples'] - 1)
                    std = math.sqrt(max(variance, 1.0))
                    z = (size - h['mean_bytes']) / std
                    if z >= self.z_threshold and size > max(4096, h['mean_bytes'] * 4):
                        anomalies.append({
                            'type': 'behavioral_anomaly',
                            'src': src_ip, 'dst': dst_ip or '',
                            'reason': f'anomalous transfer size {size} B (z={z:.1f}, mean={h["mean_bytes"]:.0f} B)',
                            'metric': 'volume_spike', 'value': size,
                        })

            # Welford online update
            h['samples'] += 1
            delta = size - h['mean_bytes']
            h['mean_bytes'] += delta / h['samples']
            h['m2_bytes'] += delta * (size - h['mean_bytes'])
            if dport is not None and len(h['ports']) < 200:
                h['ports'].add(int(dport))
            if dst_ip and len(h['peers']) < 300:
                h['peers'].add(str(dst_ip))
            h['hours'].add(int(hour))
            h['last_seen'] = datetime.now(timezone.utc).isoformat()
            now_ep = time.time()
            should_save = (now_ep - getattr(self, '_last_save', 0)) >= 60
            if should_save:
                self._last_save = now_ep
        if should_save:
            self.save()
        return anomalies

    def snapshot(self, limit=100):
        with self._lock:
            items = sorted(self.hosts.items(), key=lambda kv: kv[1]['samples'], reverse=True)[:limit]
            return [
                {
                    'ip': ip,
                    'samples': h['samples'],
                    'mature': h['samples'] >= self.min_samples,
                    'known_ports': len(h['ports']),
                    'known_peers': len(h['peers']),
                    'active_hours': sorted(h['hours']),
                    'mean_bytes': round(h['mean_bytes'], 1),
                    'last_seen': h['last_seen'],
                }
                for ip, h in items
            ]

    def reset(self):
        with self._lock:
            self.hosts.clear()
        self.save()


_profiler = None
_profiler_lock = threading.Lock()


def get_profiler():
    global _profiler
    with _profiler_lock:
        if _profiler is None:
            _profiler = BaselineProfiler()
        return _profiler

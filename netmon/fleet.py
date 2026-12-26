"""Multi-sensor distributed fleet hub and remote edge agent shipper.

Allows deploying lightweight NetMon edge sensors on remote Linux servers, cloud VPCs,
or branch routers that authenticate with per-sensor bearer tokens and push heartbeats,
stats, and batched alerts to one central NetMon SOC hub.
"""
import hashlib
import hmac
import json
import logging
import os
import platform
import secrets
import socket
import threading
import time
import urllib.request
from datetime import datetime, timezone

from netmon import config, events as event_bus
from netmon.state import monitor_data

log = logging.getLogger('netmon.fleet')


def _hash_key(raw_key):
    return hashlib.sha256(str(raw_key).encode('utf-8')).hexdigest()


class FleetManager:
    def __init__(self, state_path=None, stale_seconds=90):
        self.state_path = state_path or os.path.join(config.DATA_DIR, 'fleet.json')
        self.stale_seconds = int(stale_seconds)
        self._lock = threading.RLock()
        self.sensors = {}
        self._load()

    def _load(self):
        if not os.path.isfile(self.state_path):
            return
        try:
            with open(self.state_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                with self._lock:
                    self.sensors = data
        except (OSError, ValueError):
            pass

    def _save(self):
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
            tmp = self.state_path + '.tmp'
            with self._lock:
                payload = dict(self.sensors)
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(payload, f, indent=2)
            os.replace(tmp, self.state_path)
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            log.warning('Could not persist fleet state: %s', exc)

    def register_sensor(self, name, site='default', tags=None):
        """Register a new remote sensor. Plaintext ``sensor_key`` is returned ONCE."""
        sid = f'sns-{secrets.token_hex(4)}'
        raw_key = f'nms_{secrets.token_urlsafe(24)}'
        now = datetime.now(timezone.utc).isoformat()
        rec = {
            'id': sid,
            'name': str(name or sid)[:64],
            'site': str(site or 'default')[:64],
            'tags': list(tags or []),
            'key_hash': _hash_key(raw_key),
            'created_at': now,
            'last_seen': None,
            'last_seen_ts': 0,
            'hostname': '',
            'os': '',
            'interface': '',
            'stats': {},
        }
        with self._lock:
            self.sensors[sid] = rec
        self._save()
        return {'sensor_id': sid, 'name': rec['name'], 'site': rec['site'], 'sensor_key': raw_key}

    def authenticate_sensor(self, sensor_id, raw_key):
        if not sensor_id or not raw_key:
            return False
        with self._lock:
            rec = self.sensors.get(sensor_id)
            if not rec:
                return False
            return hmac.compare_digest(rec.get('key_hash', ''), _hash_key(raw_key))

    def record_heartbeat(self, sensor_id, payload):
        now_ts = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            rec = self.sensors.get(sensor_id)
            if not rec:
                return None
            rec['last_seen'] = now_iso
            rec['last_seen_ts'] = now_ts
            rec['hostname'] = str(payload.get('hostname') or rec.get('hostname') or '')[:128]
            rec['os'] = str(payload.get('os') or rec.get('os') or '')[:64]
            rec['interface'] = str(payload.get('interface') or rec.get('interface') or '')[:64]
            st = payload.get('stats') if isinstance(payload.get('stats'), dict) else {}
            def _si(k):
                try:
                    return int(st.get(k, 0))
                except (TypeError, ValueError):
                    return 0
            def _sf(k):
                try:
                    return float(st.get(k, 0.0))
                except (TypeError, ValueError):
                    return 0.0
            rec['stats'] = {
                'total_packets': _si('total_packets'),
                'total_bytes': _si('total_bytes'),
                'packets_per_second': _sf('packets_per_second'),
                'devices': _si('devices'),
                'alerts': _si('alerts'),
            }
            sensor_name = rec['name']
        self._save()

        # Merge any forwarded remote alerts into central SOC monitor_data
        forwarded = payload.get('alerts') or []
        merged_alerts = 0
        if forwarded:
            with monitor_data['lock']:
                existing_uids = {a.get('uid') for a in monitor_data['alerts']}
                for al in forwarded[:50]:
                    if not isinstance(al, dict):
                        continue
                    uid = al.get('uid') or f'{sensor_id}-{secrets.token_hex(4)}'
                    if uid in existing_uids:
                        continue
                    enriched = {**al, 'uid': uid, 'sensor_id': sensor_id, 'sensor_name': sensor_name}
                    monitor_data['alerts'].append(enriched)
                    event_bus.bus.publish('alert', enriched)
                    merged_alerts += 1
        return {'ok': True, 'sensor_id': sensor_id, 'merged_alerts': merged_alerts}

    def list_sensors(self):
        now = time.time()
        out = []
        with self._lock:
            for rec in self.sensors.values():
                age = (now - rec['last_seen_ts']) if rec.get('last_seen_ts') else None
                status = 'never' if age is None else ('online' if age <= self.stale_seconds else 'stale')
                out.append({
                    'id': rec['id'],
                    'name': rec['name'],
                    'site': rec['site'],
                    'tags': rec.get('tags', []),
                    'status': status,
                    'last_seen': rec.get('last_seen'),
                    'age_seconds': round(age, 1) if age is not None else None,
                    'hostname': rec.get('hostname', ''),
                    'os': rec.get('os', ''),
                    'interface': rec.get('interface', ''),
                    'stats': rec.get('stats', {}),
                })
        out.sort(key=lambda x: x.get('last_seen') or '', reverse=True)
        return out

    def remove_sensor(self, sensor_id):
        with self._lock:
            removed = self.sensors.pop(sensor_id, None)
        if removed:
            self._save()
        return removed is not None


class EdgeAgent:
    """Lightweight shipper that pushes local NetMon snapshots to a central hub."""

    def __init__(self, hub_url, sensor_id, sensor_key, interface='', interval=15):
        self.hub_url = hub_url.rstrip('/')
        self.sensor_id = sensor_id
        self.sensor_key = sensor_key
        self.interface = interface
        self.interval = max(5, int(interval))
        self._stop = threading.Event()

    def push_once(self, sender=None):
        with monitor_data['lock']:
            stats = dict(monitor_data['stats'])
            payload = {
                'sensor_id': self.sensor_id,
                'hostname': socket.gethostname(),
                'os': f'{platform.system()} {platform.release()}',
                'interface': self.interface,
                'stats': {
                    'total_packets': stats.get('total_packets', 0),
                    'total_bytes': stats.get('total_bytes', 0),
                    'packets_per_second': stats.get('packets_per_second', 0.0),
                    'devices': len(monitor_data['devices']),
                    'alerts': len(monitor_data['alerts']),
                },
                'alerts': list(monitor_data['alerts'])[-20:],
            }
        url = f'{self.hub_url}/api/fleet/heartbeat'
        if sender:
            return sender(url, self.sensor_key, payload)
        body = json.dumps(payload, default=str).encode('utf-8')
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                'Content-Type': 'application/json',
                'X-NetMon-Sensor-Id': self.sensor_id,
                'X-NetMon-Sensor-Key': self.sensor_key,
            },
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read(65536).decode('utf-8'))

    def start(self):
        def _loop():
            while not self._stop.is_set():
                try:
                    self.push_once()
                except Exception as exc:
                    log.debug('Edge agent heartbeat failed: %s', exc)
                self._stop.wait(self.interval)

        t = threading.Thread(target=_loop, daemon=True, name='netmon-edge-agent')
        t.start()
        return t

    def stop(self):
        self._stop.set()


_fleet = None
_fleet_lock = threading.Lock()


def get_fleet_manager():
    global _fleet
    with _fleet_lock:
        if _fleet is None:
            _fleet = FleetManager()
        return _fleet

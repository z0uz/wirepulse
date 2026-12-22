"""Flight Recorder: automatic PCAP evidence snapshotting on high/critical alerts.

Like a network dashcam: keeps zero extra RAM overhead by reusing ``monitor_data['raw_packets']``,
and automatically freezes a timestamped ``.pcap`` snapshot (plus SHA-256 + JSON manifest) into
``DATA_DIR/evidence/`` whenever a critical alert fires — or on-demand via API.
"""
import hashlib
import json
import os
import re
import threading
import time
from datetime import datetime, timezone

from scapy.all import wrpcap

from netmon import audit_log, config
from netmon.state import monitor_data

SEVERITY_ORDER = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
_SAFE_RE = re.compile(r'[^A-Za-z0-9._-]+')

CAPTURE_PROFILES = {
    'full': {
        'label': 'Full Wire Capture',
        'bpf': '',
        'description': 'Capture all packets without BPF filtering.',
    },
    'web_dns': {
        'label': 'Web & DNS',
        'bpf': 'tcp port 80 or tcp port 443 or tcp port 8080 or udp port 53 or tcp port 53',
        'description': 'Focus on HTTP, HTTPS/TLS, and DNS traffic.',
    },
    'lateral': {
        'label': 'Lateral Movement (SMB/SSH/RDP/WinRM)',
        'bpf': 'tcp port 22 or tcp port 139 or tcp port 445 or tcp port 3389 or tcp port 5985 or tcp port 5986',
        'description': 'Monitor east-west administrative and file-sharing protocols.',
    },
    'cleartext': {
        'label': 'Cleartext Credential Audit',
        'bpf': 'tcp port 21 or tcp port 23 or tcp port 25 or tcp port 80 or tcp port 110 or tcp port 143 or udp port 161 or tcp port 389',
        'description': 'Isolate legacy unencrypted protocols prone to credential leaks.',
    },
    'c2_hunt': {
        'label': 'C2 & Tunnel Hunting',
        'bpf': 'tcp port 443 or tcp port 8443 or tcp port 853 or udp port 53 or icmp or tcp port 9001 or tcp port 9050',
        'description': 'Target encrypted C2, DoH/DoT, Tor relays, DNS tunnels, and ICMP tunnels.',
    },
}


class FlightRecorder:
    def __init__(self, evidence_dir=None, min_severity=None, cooldown_seconds=30, max_snapshots=50):
        self._evidence_dir = evidence_dir
        self.min_severity = (min_severity or os.environ.get('NETMON_RECORDER_SEVERITY', 'critical')).strip().lower()
        self.cooldown_seconds = int(cooldown_seconds)
        self.max_snapshots = int(max_snapshots)
        self.enabled = str(os.environ.get('NETMON_RECORDER_ENABLED', '1')).strip().lower() not in ('0', 'false', 'no', 'off')
        self._lock = threading.Lock()
        self._last_trigger = {}  # key -> epoch

    @property
    def evidence_dir(self):
        return self._evidence_dir or os.path.join(config.DATA_DIR, 'evidence')

    def _ensure_dir(self):
        os.makedirs(self.evidence_dir, exist_ok=True)
        try:
            os.chmod(self.evidence_dir, 0o700)
        except OSError:
            pass

    def _manifest_path(self):
        return os.path.join(self.evidence_dir, 'snapshots.json')

    def _load_manifest(self):
        p = self._manifest_path()
        if not os.path.isfile(p):
            return []
        try:
            with open(p, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_manifest(self, items):
        self._ensure_dir()
        items = items[-self.max_snapshots:]
        tmp = self._manifest_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(items, f, indent=2)
        os.replace(tmp, self._manifest_path())
        try:
            os.chmod(self._manifest_path(), 0o600)
        except OSError:
            pass

    def capture_snapshot(self, reason='manual', rule_id='', severity='info', alert_uid='',
                         src_ip='', dst_ip='', max_packets=500):
        """Freeze up to ``max_packets`` recent raw packets into an evidence .pcap file."""
        with monitor_data['lock']:
            raw_pkts = list(monitor_data['raw_packets'])[-max(1, int(max_packets)):]
        if not raw_pkts:
            return None

        self._ensure_dir()
        ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        tag = _SAFE_RE.sub('_', (rule_id or reason or 'manual'))[:32].strip('_') or 'snapshot'
        filename = f'evidence_{tag}_{ts}_{int(time.time() * 1000) % 10000:04d}.pcap'
        fpath = os.path.join(self.evidence_dir, filename)
        wrpcap(fpath, raw_pkts)
        try:
            os.chmod(fpath, 0o600)
        except OSError:
            pass

        h = hashlib.sha256()
        with open(fpath, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        size = os.path.getsize(fpath)

        entry = {
            'filename': filename,
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'reason': str(reason)[:200],
            'rule_id': str(rule_id or '')[:64],
            'severity': str(severity or 'info').lower(),
            'alert_uid': str(alert_uid or '')[:64],
            'src_ip': str(src_ip or '')[:64],
            'dst_ip': str(dst_ip or '')[:64],
            'packet_count': len(raw_pkts),
            'size_bytes': size,
            'sha256': h.hexdigest(),
        }
        with self._lock:
            items = self._load_manifest()
            items.append(entry)
            # Prune oldest files beyond max_snapshots
            while len(items) > self.max_snapshots:
                old = items.pop(0)
                old_path = os.path.join(self.evidence_dir, os.path.basename(old.get('filename', '')))
                if os.path.isfile(old_path):
                    try:
                        os.remove(old_path)
                    except OSError:
                        pass
            self._save_manifest(items)

        try:
            audit_log.record('flight_recorder.snapshot', target=filename, detail={
                'rule_id': entry['rule_id'], 'severity': entry['severity'],
                'packets': entry['packet_count'], 'sha256': entry['sha256'][:16],
            })
        except Exception:
            pass
        return entry

    def maybe_trigger(self, alert):
        """Auto-capture a PCAP snapshot if alert meets min_severity and passes cooldown."""
        if not self.enabled or not isinstance(alert, dict):
            return None
        sev = str(alert.get('severity') or 'low').lower()
        if SEVERITY_ORDER.get(sev, 0) < SEVERITY_ORDER.get(self.min_severity, 4):
            return None
        key = f"{alert.get('rule_id') or alert.get('type') or 'alert'}:{alert.get('src') or ''}"
        now = time.time()
        with self._lock:
            if now - self._last_trigger.get(key, 0) < self.cooldown_seconds:
                return None
            self._last_trigger[key] = now
        try:
            return self.capture_snapshot(
                reason=alert.get('title') or alert.get('type') or 'critical_alert',
                rule_id=alert.get('rule_id') or '',
                severity=sev,
                alert_uid=alert.get('uid') or '',
                src_ip=alert.get('src') or '',
                dst_ip=alert.get('dst') or '',
            )
        except Exception:
            return None

    def list_snapshots(self):
        with self._lock:
            items = self._load_manifest()
        out = []
        for it in reversed(items):
            fpath = os.path.join(self.evidence_dir, os.path.basename(it.get('filename', '')))
            if os.path.isfile(fpath):
                out.append(it)
        return out

    def resolve_path(self, filename):
        base = os.path.basename(filename or '')
        if not base.endswith('.pcap') or base != filename:
            return None
        fpath = os.path.join(self.evidence_dir, base)
        return fpath if os.path.isfile(fpath) else None

    def delete_snapshot(self, filename):
        fpath = self.resolve_path(filename)
        if not fpath:
            return False
        try:
            os.remove(fpath)
        except OSError:
            return False
        with self._lock:
            items = [it for it in self._load_manifest() if it.get('filename') != filename]
            self._save_manifest(items)
        return True

    def status(self):
        snaps = self.list_snapshots()
        return {
            'enabled': self.enabled,
            'min_severity': self.min_severity,
            'cooldown_seconds': self.cooldown_seconds,
            'evidence_dir': self.evidence_dir,
            'snapshot_count': len(snaps),
            'snapshots': snaps,
        }


recorder = FlightRecorder()


def maybe_trigger(alert):
    return recorder.maybe_trigger(alert)

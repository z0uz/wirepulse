"""Safe one-click host containment / active response actions.

Supports three execution modes:
- ``record`` (default safe mode): tracks blocked hosts in memory + persists state and emits SSE/audit events.
- ``webhook``: dispatches a signed HMAC-SHA256 JSON payload to ``NETMON_RESPONSE_WEBHOOK_URL``
  (for UniFi, pfSense, OPNsense, Cloudflare Zero Trust, or SOAR playbooks).
- ``firewall``: executes ``nft`` or ``iptables`` drop rules ONLY when ``NETMON_ALLOW_FIREWALL=1``
  is explicitly enabled.

Loopback and unspecified addresses are strictly refused to prevent self-lockout.
"""
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import shutil
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from netmon import config

log = logging.getLogger('netmon.respond')


def _local_protected_ips():
    """Return host's own primary IP and default gateway to prevent self-lockout."""
    protected = set()
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            protected.add(s.getsockname()[0])
        finally:
            s.close()
    except OSError:
        pass
    try:
        with open('/proc/net/route', 'r', encoding='utf-8') as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == '00000000':
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        octets = [str(int(gw_hex[i:i + 2], 16)) for i in (6, 4, 2, 0)]
                        protected.add('.'.join(octets))
    except OSError:
        pass
    return protected


_RFC1918_NETS = (
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('fc00::/7'),
)


def _is_rfc1918(addr):
    return any(addr.version == net.version and addr in net for net in _RFC1918_NETS)


def _validate_target_ip(ip_str, allow_private=None):
    if not isinstance(ip_str, str):
        raise ValueError(f'IP address must be a string (got {type(ip_str).__name__})')
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise ValueError(f'invalid IP address: {ip_str!r}') from exc
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        raise ValueError(f'refusing to block protected address: {addr}')
    if str(addr) in _local_protected_ips():
        raise ValueError(f'refusing to block local host or default gateway: {addr}')
    if allow_private is None:
        allow_private = os.environ.get('NETMON_ALLOW_PRIVATE_BLOCK', '').lower() in ('1', 'true', 'yes')
    if _is_rfc1918(addr) and not allow_private:
        raise ValueError(f'refusing to block RFC1918 private address {addr} (set NETMON_ALLOW_PRIVATE_BLOCK=1 to allow)')
    return str(addr), addr.version


def _dispatch_webhook(url, secret, payload, timeout=8):
    parsed = urlparse(url)
    if parsed.scheme not in ('https', 'http'):
        raise ValueError('webhook URL must be http(s)')
    body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    headers = {'Content-Type': 'application/json', 'User-Agent': 'NetMon-Responder/4.0'}
    if secret:
        sig = hmac.new(secret.encode('utf-8'), body, hashlib.sha256).hexdigest()
        headers['X-NetMon-Signature'] = f'sha256={sig}'
    req = urllib.request.Request(url, data=body, headers=headers, method='POST')
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def _firewall_cmd(action, ip_str, ip_ver, chain='INPUT'):
    """Build a safe argv list for iptables/ip6tables (never uses shell=True)."""
    binary = 'iptables' if ip_ver == 4 else 'ip6tables'
    if not shutil.which(binary):
        return None
    flag = {'check': '-C', 'block': '-I', 'unblock': '-D'}.get(action)
    if not flag:
        return None
    return [binary, flag, chain, '-s', ip_str, '-j', 'DROP']


class ResponseManager:
    def __init__(self, state_path=None):
        self.state_path = state_path or os.path.join(config.DATA_DIR, 'blocks.json')
        self._lock = threading.RLock()
        self.blocks = {}
        self._load()

    def _load(self):
        if not os.path.isfile(self.state_path):
            return
        try:
            with open(self.state_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                with self._lock:
                    self.blocks = data
        except (OSError, ValueError):
            pass

    def _save(self):
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
            tmp = self.state_path + '.tmp'
            with self._lock:
                payload = dict(self.blocks)
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(payload, f, indent=2)
            os.replace(tmp, self.state_path)
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            log.warning('Could not persist containment blocks: %s', exc)

    def _prune_expired(self):
        now = time.time()
        changed = False
        with self._lock:
            for ip in list(self.blocks.keys()):
                until = self.blocks[ip].get('expires_ts')
                if until and now >= until:
                    del self.blocks[ip]
                    changed = True
        if changed:
            self._save()

    def block_ip(self, ip_str, reason='', duration_minutes=60, actor='admin', mode=None, webhook_fn=None):
        ip, ver = _validate_target_ip(ip_str)
        mins = max(1, min(int(duration_minutes or 60), 43200))
        now = time.time()
        expires_ts = now + mins * 60
        allow_fw = os.environ.get('NETMON_ALLOW_FIREWALL', '').lower() in ('1', 'true', 'yes')
        webhook_url = os.environ.get('NETMON_RESPONSE_WEBHOOK_URL', '').strip()
        webhook_secret = os.environ.get('NETMON_RESPONSE_WEBHOOK_SECRET', '').strip()

        chosen_mode = mode or ('firewall' if allow_fw else ('webhook' if webhook_url else 'record'))
        exec_note = 'recorded in containment list'

        if chosen_mode == 'firewall':
            if not allow_fw:
                raise PermissionError('local firewall actions require NETMON_ALLOW_FIREWALL=1')
            cmd_check = _firewall_cmd('check', ip, ver)
            cmd_block = _firewall_cmd('block', ip, ver)
            if not cmd_block:
                raise RuntimeError('no supported firewall binary (iptables/ip6tables) found')
            # Idempotent: skip insertion if identical rule already exists
            chk = subprocess.run(cmd_check, capture_output=True, text=True, timeout=10, check=False)
            if chk.returncode != 0:
                res = subprocess.run(cmd_block, capture_output=True, text=True, timeout=10, check=False)
                if res.returncode != 0:
                    raise RuntimeError(res.stderr.strip() or f'firewall exited {res.returncode}')
            exec_note = f'firewall rule applied ({cmd_block[0]})'
        elif chosen_mode == 'webhook' and webhook_url:
            dispatch = webhook_fn or _dispatch_webhook
            status = dispatch(webhook_url, webhook_secret, {
                'action': 'block', 'ip': ip, 'reason': reason, 'duration_minutes': mins, 'actor': actor,
                'ts': datetime.now(timezone.utc).isoformat(),
            })
            exec_note = f'webhook dispatched (HTTP {status})'

        entry = {
            'ip': ip,
            'reason': str(reason or 'Manual SOC containment')[:240],
            'mode': chosen_mode,
            'actor': str(actor or 'admin')[:64],
            'created_at': datetime.now(timezone.utc).isoformat(),
            'expires_ts': expires_ts,
            'expires_at': datetime.fromtimestamp(expires_ts, tz=timezone.utc).isoformat(),
            'duration_minutes': mins,
            'note': exec_note,
        }
        with self._lock:
            self.blocks[ip] = entry
        self._save()
        return entry

    def unblock_ip(self, ip_str, actor='admin', webhook_fn=None):
        ip, ver = _validate_target_ip(ip_str, allow_private=True)
        with self._lock:
            existing = self.blocks.get(ip)
        if not existing:
            return None
        allow_fw = os.environ.get('NETMON_ALLOW_FIREWALL', '').lower() in ('1', 'true', 'yes')
        webhook_url = os.environ.get('NETMON_RESPONSE_WEBHOOK_URL', '').strip()
        webhook_secret = os.environ.get('NETMON_RESPONSE_WEBHOOK_SECRET', '').strip()
        if existing.get('mode') == 'firewall' and allow_fw:
            cmd = _firewall_cmd('unblock', ip, ver)
            if cmd:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
                if res.returncode != 0:
                    raise RuntimeError(res.stderr.strip() or f'firewall unblock failed (exit {res.returncode})')
        elif existing.get('mode') == 'webhook' and webhook_url:
            dispatch = webhook_fn or _dispatch_webhook
            try:
                dispatch(webhook_url, webhook_secret, {
                    'action': 'unblock', 'ip': ip, 'actor': actor,
                    'ts': datetime.now(timezone.utc).isoformat(),
                })
            except Exception as exc:
                log.warning('Unblock webhook failed: %s', exc)
        with self._lock:
            removed = self.blocks.pop(ip, None)
        self._save()
        return removed

    def is_blocked(self, ip_str):
        self._prune_expired()
        with self._lock:
            return str(ip_str or '').strip() in self.blocks

    def list_blocks(self):
        self._prune_expired()
        with self._lock:
            return sorted(self.blocks.values(), key=lambda x: x.get('created_at', ''), reverse=True)


_responder = None
_responder_lock = threading.Lock()


def get_responder():
    global _responder
    with _responder_lock:
        if _responder is None:
            _responder = ResponseManager()
        return _responder

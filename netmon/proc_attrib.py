"""Host Process & Container Attribution for live network packets.

Maps live TCP/UDP 5-tuples to the owning host process (PID, executable name,
user, command line) and container runtime/ID (Docker, containerd, Podman, K8s)
using Linux ``/proc/net/{tcp,tcp6,udp,udp6}`` and ``/proc/<pid>/fd`` socket
inodes. Degrades gracefully to ``None`` on non-Linux hosts or when permissions
do not allow inspecting other users' ``/proc/<pid>/fd`` entries.
"""

from __future__ import annotations

import os
import pwd
import queue
import re
import socket
import struct
import threading
import time
from typing import Any, Dict, Iterable, Optional, Tuple

_SOCKET_LINK_RE = re.compile(r'^socket:\[(\d+)\]$')
_CONTAINER_PATTERNS = (
    ('docker', re.compile(r'docker[-/]([0-9a-f]{12,64})')),
    ('containerd', re.compile(r'cri-containerd[-:]([0-9a-f]{12,64})')),
    ('podman', re.compile(r'libpod-([0-9a-f]{12,64})')),
    ('kubernetes', re.compile(r'kubepods[^/\n]*/(?:[^/\n]*/)*([0-9a-f]{12,64})')),
)


def parse_proc_hex_addr(hex_addr: str) -> Tuple[str, int]:
    """Decode a ``/proc/net/{tcp,tcp6,udp,udp6}`` ``HEXIP:HEXPORT`` field."""
    ip_hex, port_hex = hex_addr.split(':', 1)
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        # Little-endian 32-bit IPv4 word on Linux /proc/net/tcp
        raw = struct.pack('<I', int(ip_hex, 16))
        return socket.inet_ntop(socket.AF_INET, raw), port
    if len(ip_hex) == 32:
        # Four little-endian 32-bit words on Linux /proc/net/tcp6
        words = [int(ip_hex[i:i + 8], 16) for i in range(0, 32, 8)]
        raw = struct.pack('<4I', *words)
        ip = socket.inet_ntop(socket.AF_INET6, raw)
        if ip.startswith('::ffff:') and '.' in ip:
            ip = ip[7:]
        return ip, port
    return ip_hex, port


def parse_cgroup_container(cgroup_text: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract ``(runtime, short_container_id)`` from ``/proc/<pid>/cgroup`` text."""
    for runtime, pat in _CONTAINER_PATTERNS:
        m = pat.search(cgroup_text or '')
        if m:
            return runtime, m.group(1)[:12]
    return None, None


def _parse_proc_net_table(
    lines: Iterable[str],
    proto: str,
) -> Dict[Tuple[str, str, int, str, int], str]:
    """Parse ``/proc/net/*`` lines into ``(proto, local_ip, local_port, rem_ip, rem_port) -> inode``."""
    out: Dict[Tuple[str, str, int, str, int], str] = {}
    first = True
    for line in lines:
        if first:
            first = False
            continue
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            lip, lport = parse_proc_hex_addr(parts[1])
            rip, rport = parse_proc_hex_addr(parts[2])
        except Exception:
            continue
        inode = parts[9]
        if inode and inode != '0':
            is_unconnected = (rip in ('0.0.0.0', '::') and rport == 0)
            if not is_unconnected:
                out[(proto, lip, lport, rip, rport)] = inode
            else:
                out.setdefault((proto, lip, lport, '*', 0), inode)
                if lip in ('0.0.0.0', '::'):
                    out.setdefault((proto, '*', lport, '*', 0), inode)
    return out


class ProcessAttributor:
    """TTL-cached mapper from packet 5-tuples to owning host process/container."""

    def __init__(self, refresh_interval: float = 1.5, proc_root: str = '/proc'):
        self.refresh_interval = max(0.2, float(refresh_interval))
        self.proc_root = proc_root
        self._lock = threading.Lock()
        self._last_refresh = 0.0
        self._sock_to_inode: Dict[Tuple[str, str, int, str, int], str] = {}
        self._inode_to_proc: Dict[str, Dict[str, Any]] = {}
        self._local_ips: set[str] = {'127.0.0.1', '::1'}
        self._available = os.path.isdir(os.path.join(proc_root, 'net'))

    @property
    def available(self) -> bool:
        return self._available

    def _read_proc_meta(self, pid: int) -> Optional[Dict[str, Any]]:
        base = os.path.join(self.proc_root, str(pid))
        try:
            with open(os.path.join(base, 'comm'), 'r', encoding='utf-8', errors='replace') as fh:
                name = fh.read().strip()
        except OSError:
            return None

        # Only keep executable basename (never retain raw CLI arguments that may carry secrets)
        cmdline = name
        try:
            with open(os.path.join(base, 'cmdline'), 'rb') as fh:
                raw = fh.read(256)
            if raw:
                argv0 = raw.split(b'\x00', 1)[0].decode('utf-8', errors='replace').strip()
                if argv0:
                    cmdline = os.path.basename(argv0) or name
        except OSError:
            pass

        user = ''
        try:
            with open(os.path.join(base, 'status'), 'r', encoding='utf-8', errors='replace') as fh:
                for ln in fh:
                    if ln.startswith('Uid:'):
                        uid = int(ln.split()[1])
                        try:
                            user = pwd.getpwuid(uid).pw_name
                        except KeyError:
                            user = str(uid)
                        break
        except (OSError, ValueError, IndexError):
            pass

        runtime, container_id = None, None
        try:
            with open(os.path.join(base, 'cgroup'), 'r', encoding='utf-8', errors='replace') as fh:
                runtime, container_id = parse_cgroup_container(fh.read(4096))
        except OSError:
            pass

        return {
            'pid': pid,
            'name': name,
            'user': user,
            'cmdline': cmdline,
            'container_id': container_id,
            'container_runtime': runtime,
        }

    def refresh(self, force: bool = False) -> None:
        if not self._available:
            return
        now = time.monotonic()
        if not force and (now - self._last_refresh) < self.refresh_interval:
            return
        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_refresh) < self.refresh_interval:
                return
            sock_map: Dict[Tuple[str, str, int, str, int], str] = {}
            seen_netns: set[str] = set()

            def _load_net_dir(net_dir: str, prefer_existing: bool = False) -> None:
                for table, proto in (('tcp', 'TCP'), ('tcp6', 'TCP'), ('udp', 'UDP'), ('udp6', 'UDP')):
                    path = os.path.join(net_dir, table)
                    try:
                        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
                            parsed = _parse_proc_net_table(fh, proto)
                            if prefer_existing:
                                for k, v in parsed.items():
                                    sock_map.setdefault(k, v)
                            else:
                                sock_map.update(parsed)
                    except OSError:
                        continue

            _load_net_dir(os.path.join(self.proc_root, 'net'))
            try:
                seen_netns.add(os.readlink(os.path.join(self.proc_root, 'self', 'ns', 'net')))
            except OSError:
                pass

            try:
                entries = os.listdir(self.proc_root)
            except OSError:
                entries = []

            # Also load socket tables for distinct container/network namespaces
            for entry in entries:
                if not entry.isdigit():
                    continue
                try:
                    ns = os.readlink(os.path.join(self.proc_root, entry, 'ns', 'net'))
                except OSError:
                    continue
                if ns not in seen_netns:
                    seen_netns.add(ns)
                    _load_net_dir(os.path.join(self.proc_root, entry, 'net'), prefer_existing=True)

            wanted_inodes = set(sock_map.values())
            inode_map: Dict[str, Dict[str, Any]] = {}
            if wanted_inodes:
                for entry in entries:
                    if not entry.isdigit():
                        continue
                    pid = int(entry)
                    fd_dir = os.path.join(self.proc_root, entry, 'fd')
                    try:
                        fds = os.listdir(fd_dir)
                    except OSError:
                        continue
                    matched_inodes = []
                    for fd in fds:
                        try:
                            target = os.readlink(os.path.join(fd_dir, fd))
                        except OSError:
                            continue
                        m = _SOCKET_LINK_RE.match(target)
                        if m and m.group(1) in wanted_inodes:
                            matched_inodes.append(m.group(1))
                    if matched_inodes:
                        meta = self._read_proc_meta(pid)
                        if meta:
                            for ino in matched_inodes:
                                inode_map[ino] = meta

            local_ips = {'127.0.0.1', '::1'}
            for _proto, lip, _lp, _rip, _rp in sock_map:
                if lip not in ('*', '0.0.0.0', '::'):
                    local_ips.add(lip)

            self._sock_to_inode = sock_map
            self._inode_to_proc = inode_map
            self._local_ips = local_ips
            self._last_refresh = time.monotonic()

    def lookup(
        self,
        proto: str,
        src_ip: str,
        sport: Optional[int],
        dst_ip: str,
        dport: Optional[int],
    ) -> Optional[Dict[str, Any]]:
        """Look up the owning process/container for a packet in either direction."""
        if not self._available or sport is None or dport is None:
            return None
        pu = (proto or '').upper()
        if pu not in ('TCP', 'UDP'):
            return None
        self.refresh()
        sock_map = self._sock_to_inode
        inode_map = self._inode_to_proc
        local_ips = self._local_ips
        if not sock_map or not inode_map:
            return None

        candidates = [
            (pu, src_ip, int(sport), dst_ip, int(dport)),
            (pu, dst_ip, int(dport), src_ip, int(sport)),
            (pu, src_ip, int(sport), '*', 0),
            (pu, dst_ip, int(dport), '*', 0),
        ]
        # Only fall back to 0.0.0.0/:: wildcard listeners when that endpoint IP belongs to this host
        if src_ip in local_ips:
            candidates.append((pu, '*', int(sport), '*', 0))
        if dst_ip in local_ips:
            candidates.append((pu, '*', int(dport), '*', 0))
        for key in candidates:
            ino = sock_map.get(key)
            if ino and ino in inode_map:
                return dict(inode_map[ino])
        return None


def summarize_processes(packets: Iterable[Dict[str, Any]], limit: int = 50) -> Dict[str, Any]:
    """Aggregate live process & container network statistics from buffered packets."""
    by_key: Dict[Tuple[int, str], Dict[str, Any]] = {}
    attributed = 0
    total = 0
    for p in packets:
        total += 1
        proc = p.get('process')
        if not isinstance(proc, dict) or not proc.get('pid'):
            continue
        attributed += 1
        pid = int(proc['pid'])
        name = str(proc.get('name') or 'unknown')
        key = (pid, name)
        entry = by_key.get(key)
        if entry is None:
            entry = {
                'pid': pid,
                'name': name,
                'user': proc.get('user') or '',
                'cmdline': proc.get('cmdline') or name,
                'container_id': proc.get('container_id'),
                'container_runtime': proc.get('container_runtime'),
                'packets': 0,
                'bytes': 0,
                'protocols': set(),
                'peers': set(),
            }
            by_key[key] = entry
        entry['packets'] += 1
        entry['bytes'] += int(p.get('size') or 0)
        if p.get('protocol'):
            entry['protocols'].add(str(p['protocol']))
        for ip in (p.get('src_ip'), p.get('dst_ip')):
            if ip:
                entry['peers'].add(str(ip))

    rows = []
    for entry in sorted(by_key.values(), key=lambda x: (-x['bytes'], -x['packets']))[:limit]:
        rows.append({
            'pid': entry['pid'],
            'name': entry['name'],
            'user': entry['user'],
            'cmdline': entry['cmdline'],
            'container_id': entry['container_id'],
            'container_runtime': entry['container_runtime'],
            'packets': entry['packets'],
            'bytes': entry['bytes'],
            'protocols': sorted(entry['protocols']),
            'peer_count': len(entry['peers']),
            'sample_peers': sorted(entry['peers'])[:5],
        })
    return {
        'processes': rows,
        'attributed_packets': attributed,
        'total_packets': total,
        'containers': sum(1 for r in rows if r.get('container_id')),
    }


class AttributionWorker:
    """Asynchronous /proc attribution worker so live capture never blocks on proc scans."""

    def __init__(self, attributor=None, max_queue=10000):
        self.attributor = attributor
        self._queue = queue.Queue(maxsize=max(1, int(max_queue)))
        self._thread = None
        self._lock = threading.Lock()
        self._dropped = 0

    def _ensure_started(self):
        if self._thread is not None and self._thread.is_alive():
            return
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, daemon=True, name='netmon-proc-attrib')
                self._thread.start()

    def submit(self, packet_info, proto, src_ip, sport, dst_ip, dport):
        self._ensure_started()
        try:
            self._queue.put_nowait((packet_info, proto, src_ip, sport, dst_ip, dport))
            return True
        except queue.Full:
            self._dropped += 1
            return False

    def _run(self):
        while True:
            item = self._queue.get()
            if item is None:
                return
            packet_info, proto, src_ip, sport, dst_ip, dport = item
            try:
                attributor = self.attributor or default_attributor
                proc = attributor.lookup(proto, src_ip, sport, dst_ip, dport)
                if proc:
                    packet_info['process'] = proc
            except Exception:
                pass

    def stop(self, timeout=2.0):
        self._ensure_started()
        try:
            self._queue.put(None, timeout=timeout)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    @property
    def dropped(self):
        return self._dropped


# Shared default attributor and async worker for live capture
default_attributor = ProcessAttributor()
_attribution_worker = AttributionWorker()


def submit_packet_attribution(packet_info, proto, src_ip, sport, dst_ip, dport):
    """Queue a packet for asynchronous host/container attribution."""
    return _attribution_worker.submit(packet_info, proto, src_ip, sport, dst_ip, dport)

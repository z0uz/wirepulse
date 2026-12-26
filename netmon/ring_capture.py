"""Phase 4: High-speed PCAP byte-offset indexer, rotating PCAP ring buffer & optional dumpcap backend."""
import glob
import os
import shutil
import struct
import subprocess
import threading
import time
from collections import deque

from scapy.all import Ether

# Libpcap global header magic numbers
_MAGIC_LE_US = b'\xd4\xc3\xb2\xa1'
_MAGIC_BE_US = b'\xa1\xb2\xc3\xd4'
_MAGIC_LE_NS = b'\x4d\x3c\xb2\xa1'
_MAGIC_BE_NS = b'\xa1\xb2\x3c\x4d'


class IndexedPcapReader:
    """Fast O(1) random-access reader for standard libpcap (.pcap) files.

    Scans only 16-byte packet headers (seeking over payloads) so indexing 100k+ frames
    takes milliseconds instead of seconds, and ``read_frame(n)`` seeks directly to frame ``n``.
    """

    def __init__(self, path):
        self.path = path
        self.endian = '<'
        self.ns = False
        self.linktype = 1
        self.offsets = []  # list of (file_offset, incl_len, ts_float)
        self._build_index()

    def _build_index(self):
        with open(self.path, 'rb') as fh:
            gh = fh.read(24)
            if len(gh) < 24:
                return
            magic = gh[:4]
            if magic == _MAGIC_LE_US:
                self.endian, self.ns = '<', False
            elif magic == _MAGIC_BE_US:
                self.endian, self.ns = '>', False
            elif magic == _MAGIC_LE_NS:
                self.endian, self.ns = '<', True
            elif magic == _MAGIC_BE_NS:
                self.endian, self.ns = '>', True
            else:
                return
            self.linktype = struct.unpack(self.endian + 'I', gh[20:24])[0]
            rec_fmt = self.endian + 'IIII'
            div = 1e9 if self.ns else 1e6
            while True:
                hdr = fh.read(16)
                if len(hdr) < 16:
                    break
                ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(rec_fmt, hdr)
                data_pos = fh.tell()
                self.offsets.append((data_pos, incl_len, ts_sec + ts_sub / div))
                fh.seek(incl_len, os.SEEK_CUR)

    def __len__(self):
        return len(self.offsets)

    def read_raw(self, frame_number):
        """Return ``(raw_bytes, ts_float)`` for 1-based ``frame_number`` in O(1) seek time."""
        idx = frame_number - 1
        if idx < 0 or idx >= len(self.offsets):
            return None, 0.0
        pos, length, ts = self.offsets[idx]
        with open(self.path, 'rb') as fh:
            fh.seek(pos)
            return fh.read(length), ts

    def read_scapy(self, frame_number):
        raw, ts = self.read_raw(frame_number)
        if raw is None:
            return None
        pkt = Ether(raw)
        pkt.time = ts
        return pkt


class IndexedPcapRing:
    """Rotating PCAP ring buffer on disk with O(1) byte-offset lookup by packet ID.

    Keeps raw frames on disk across ``max_files`` rotated files of ``max_file_bytes`` each,
    so NetMon can retain tens of thousands of raw frames without exhausting RAM.
    """

    def __init__(self, directory, max_files=5, max_file_bytes=25 * 1024 * 1024, max_index=100000):
        self.directory = directory
        self.max_files = max(2, int(max_files))
        self.max_file_bytes = max(64 * 1024, int(max_file_bytes))
        self.max_index = max(1000, int(max_index))
        self._lock = threading.Lock()
        self._file_seq = 0
        self._fh = None
        self._cur_path = None
        self._cur_bytes = 0
        self._files = deque()
        self._index = {}      # pid -> (path, offset, length, ts)
        self._order = deque()
        os.makedirs(self.directory, exist_ok=True)
        self._rotate()

    def _rotate(self):
        if self._fh is not None:
            try:
                self._fh.flush()
                self._fh.close()
            except OSError:
                pass
        self._file_seq += 1
        path = os.path.join(self.directory, f'ring_{self._file_seq:05d}.pcap')
        fh = open(path, 'wb')
        # Standard libpcap little-endian Ethernet global header
        fh.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        fh.flush()
        self._fh = fh
        self._cur_path = path
        self._cur_bytes = 24
        self._files.append(path)
        while len(self._files) > self.max_files:
            old = self._files.popleft()
            if os.path.isfile(old):
                try:
                    os.unlink(old)
                except OSError:
                    pass
            # Drop stale index entries pointing to evicted file
            for pid in [k for k, v in self._index.items() if v[0] == old]:
                self._index.pop(pid, None)

    def append(self, pid, raw_bytes, ts=None):
        """Append a raw Ethernet frame and index its exact byte offset."""
        if not raw_bytes:
            return
        ts = float(ts if ts is not None else time.time())
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1e6)
        length = len(raw_bytes)
        with self._lock:
            if self._cur_bytes + 16 + length > self.max_file_bytes:
                self._rotate()
            self._fh.write(struct.pack('<IIII', ts_sec, ts_usec, length, length))
            data_offset = self._fh.tell()
            self._fh.write(raw_bytes)
            self._fh.flush()
            self._cur_bytes += 16 + length
            self._index[pid] = (self._cur_path, data_offset, length, ts)
            self._order.append(pid)
            while len(self._order) > self.max_index:
                old_pid = self._order.popleft()
                self._index.pop(old_pid, None)

    def read_raw(self, pid):
        with self._lock:
            entry = self._index.get(pid)
        if entry is None:
            return None, 0.0
        path, offset, length, ts = entry
        if not os.path.isfile(path):
            return None, 0.0
        with open(path, 'rb') as fh:
            fh.seek(offset)
            return fh.read(length), ts

    def stats(self):
        with self._lock:
            return {
                'indexed_frames': len(self._index),
                'ring_files': len(self._files),
                'max_files': self.max_files,
                'max_file_bytes': self.max_file_bytes,
            }

    def close(self):
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.flush()
                    self._fh.close()
                except OSError:
                    pass
                self._fh = None


class DumpcapRunner:
    """Optional wire-speed capture subprocess wrapper using Wireshark's ``dumpcap``."""

    def __init__(self, interface, out_dir, bpf='', ring_files=5, file_size_kb=25600):
        self.interface = interface
        self.out_dir = out_dir
        self.bpf = bpf
        self.ring_files = ring_files
        self.file_size_kb = file_size_kb
        self.proc = None

    @staticmethod
    def available():
        return bool(shutil.which('dumpcap'))

    def build_command(self):
        exe = shutil.which('dumpcap') or 'dumpcap'
        os.makedirs(self.out_dir, exist_ok=True)
        out_file = os.path.join(self.out_dir, 'capture.pcapng')
        cmd = [
            exe, '-i', str(self.interface),
            '-b', f'filesize:{self.file_size_kb}',
            '-b', f'files:{self.ring_files}',
            '-w', out_file,
        ]
        if self.bpf:
            cmd.extend(['-f', self.bpf])
        return cmd

    def start(self):
        if not self.available():
            raise RuntimeError('dumpcap is not installed')
        self.proc = subprocess.Popen(self.build_command(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return self.proc.pid

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

class DumpcapLiveCapture:
    """Opt-in live capture backend: dumpcap writes rotating PCAPNG files, Scapy tails them.

    This is intentionally opt-in (``--capture-backend dumpcap`` or
    ``NETMON_CAPTURE_BACKEND=dumpcap``). Scapy remains the default capture backend.
    """

    def __init__(self, interface, out_dir, bpf='', ring_files=5, file_size_kb=25600,
                 on_packet=None, poll_interval=0.25):
        self.interface = interface
        self.out_dir = out_dir
        self.on_packet = on_packet
        self.poll_interval = max(0.05, float(poll_interval))
        self.runner = DumpcapRunner(interface, out_dir, bpf=bpf,
                                    ring_files=ring_files, file_size_kb=file_size_kb)
        self._stop = threading.Event()
        self._thread = None
        self._seen = {}
        self.packets = 0

    def _files(self):
        return sorted(glob.glob(os.path.join(self.out_dir, 'capture*.pcapng')))

    def poll_once(self):
        """Read newly appended packets from all current dumpcap ring files."""
        from scapy.utils import PcapNgReader

        delivered = 0
        files = self._files()
        for path in files:
            seen = self._seen.get(path, 0)
            count = 0
            try:
                with PcapNgReader(path) as reader:
                    for idx, pkt in enumerate(reader):
                        count = idx + 1
                        if idx < seen:
                            continue
                        if self._stop.is_set():
                            break
                        try:
                            if self.on_packet is not None:
                                self.on_packet(pkt)
                            self.packets += 1
                            delivered += 1
                        except Exception:
                            pass
            except Exception:
                # A live-growing PCAPNG can end with a partial block; retry next poll.
                pass
            finally:
                if count > seen:
                    self._seen[path] = count
        # Forget indexes for rotated-away files.
        current = set(files)
        for path in list(self._seen):
            if path not in current:
                self._seen.pop(path, None)
        return delivered

    def start(self):
        if not self.runner.available():
            raise RuntimeError('dumpcap is not installed')
        os.makedirs(self.out_dir, exist_ok=True)
        self.runner.start()
        self._thread = threading.Thread(target=self._loop, daemon=True, name='netmon-dumpcap-tail')
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop.wait(self.poll_interval)

    def stop(self, timeout=5):
        self._stop.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        try:
            self.runner.stop()
        except Exception:
            pass

"""Linux eBPF / TLS uprobe capability detection and bpftrace bridge.

Provides zero-keylog OpenSSL TLS inspection on Linux hosts that support BTF + ``bpftrace``
while degrading gracefully on non-Linux or unprivileged environments.
"""
import glob
import os
import platform
import re
import shutil
import subprocess
import threading

_UPROBE_LINE = re.compile(
    r'^TLS_(READ|WRITE)\s+pid=(\d+)\s+comm=(\S+)\s+len=(\d+)\s+preview=(.*)$'
)


def detect_ebpf_capabilities():
    """Inspect host OS, kernel BTF, bpftrace/bpftool binaries, and OpenSSL libssl paths."""
    is_linux = platform.system().lower() == 'linux'
    btf = is_linux and os.path.exists('/sys/kernel/btf/vmlinux')
    bpftrace = shutil.which('bpftrace')
    bpftool = shutil.which('bpftool')
    libssl_paths = []
    if is_linux:
        for pat in ('/usr/lib/*/libssl.so*', '/lib/*/libssl.so*', '/usr/lib64/libssl.so*'):
            libssl_paths.extend(glob.glob(pat))
    libssl_paths = sorted(set(libssl_paths))[:5]
    is_root = (os.geteuid() == 0) if hasattr(os, 'geteuid') else False
    ready = bool(is_linux and btf and bpftrace and libssl_paths and is_root)
    return {
        'platform': platform.system(),
        'kernel': platform.release(),
        'btf_available': btf,
        'bpftrace': bpftrace or None,
        'bpftool': bpftool or None,
        'libssl_candidates': libssl_paths,
        'privileged': is_root,
        'ready': ready,
    }


def generate_tls_uprobe_script(libssl_path='/usr/lib/x86_64-linux-gnu/libssl.so.3'):
    """Generate a safe read-only bpftrace uprobe script capturing SSL_write / SSL_read metadata."""
    safe_path = str(libssl_path).replace('"', '').replace("'", '')
    return (
        f'uprobe:{safe_path}:SSL_write {{\n'
        '  printf("TLS_WRITE pid=%d comm=%s len=%d preview=%r\\n", pid, comm, arg2, str(arg1, 96));\n'
        '}\n'
        f'uprobe:{safe_path}:SSL_read {{\n'
        '  @buf[tid] = arg1;\n'
        '}\n'
        f'uretprobe:{safe_path}:SSL_read /@buf[tid]/ {{\n'
        '  if (retval > 0) {\n'
        '    printf("TLS_READ pid=%d comm=%s len=%d preview=%r\\n", pid, comm, retval, str(@buf[tid], 96));\n'
        '  }\n'
        '  delete(@buf[tid]);\n'
        '}\n'
    )


def parse_uprobe_line(line):
    """Parse one output line from ``generate_tls_uprobe_script()`` into a structured dict."""
    m = _UPROBE_LINE.match(str(line or '').strip())
    if not m:
        return None
    direction, pid, comm, length, preview = m.groups()
    return {
        'direction': 'outbound' if direction == 'WRITE' else 'inbound',
        'pid': int(pid),
        'process': comm,
        'length': int(length),
        'preview': preview[:160],
    }

class TlsUprobeRunner:
    """Optional bpftrace runner for the generated OpenSSL TLS uprobe script.

    Execution is intentionally explicit/opt-in: the runner only starts when called
    directly (or by an operator wrapper), and emits parsed metadata lines via
    ``on_event``. It never stores raw TLS payloads beyond the short preview field.
    """

    def __init__(self, libssl_path=None, bpftrace=None):
        caps = detect_ebpf_capabilities()
        self.libssl_path = libssl_path or (caps.get('libssl_candidates') or [None])[0]
        self.bpftrace = bpftrace or caps.get('bpftrace')
        self.proc = None
        self._thread = None
        self._lock = threading.Lock()
        self.events = 0

    def build_command(self):
        return [self.bpftrace or 'bpftrace', '-e', generate_tls_uprobe_script(self.libssl_path)]

    def start(self, on_event=None):
        if not self.bpftrace:
            raise RuntimeError('bpftrace is not installed')
        if not self.libssl_path or not os.path.isfile(self.libssl_path):
            raise RuntimeError('libssl shared library not found for TLS uprobe')
        with self._lock:
            if self.proc is not None and self.proc.poll() is None:
                return self.proc.pid
            self.proc = subprocess.Popen(
                self.build_command(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, errors='replace',
            )
            self._thread = threading.Thread(
                target=self._read_events, args=(self.proc, on_event), daemon=True,
                name='netmon-ebpf-uprobe',
            )
            self._thread.start()
            return self.proc.pid

    def _read_events(self, proc, on_event):
        try:
            for line in proc.stdout:
                event = parse_uprobe_line(line)
                if not event:
                    continue
                self.events += 1
                if on_event:
                    try:
                        on_event(event)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass

    def stop(self, timeout=3):
        with self._lock:
            proc = self.proc
            thread = self._thread
            self.proc = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    @property
    def running(self):
        return bool(self.proc is not None and self.proc.poll() is None)

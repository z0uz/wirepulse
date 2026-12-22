"""Linux eBPF / TLS uprobe capability detection and bpftrace bridge.

Provides zero-keylog OpenSSL TLS inspection on Linux hosts that support BTF + ``bpftrace``
while degrading gracefully on non-Linux or unprivileged environments.
"""
import glob
import os
import platform
import re
import shutil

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

"""Tests for Rust live/stream helpers and the opt-in dumpcap capture backend."""
import subprocess
import sys

from scapy.all import Ether, IP, TCP
from scapy.utils import PcapNgWriter

from conftest import DEMO
from netmon import rust_backend
from netmon.ring_capture import DumpcapLiveCapture


def _write_pcapng(path, count, base_port=40000):
    with PcapNgWriter(str(path)) as writer:
        for i in range(count):
            writer.write(Ether() / IP(src='10.70.0.1', dst='10.70.0.2') /
                         TCP(sport=base_port + i, dport=80, flags='PA') /
                         f'GET /{i} HTTP/1.1\r\nHost: example.test\r\n\r\n'.encode())


def test_dumpcap_live_capture_polls_pcapng_without_duplicates(tmp_path):
    received = []
    cap = DumpcapLiveCapture('eth0', str(tmp_path), on_packet=received.append, poll_interval=0.05)
    first = tmp_path / 'capture_00001.pcapng'
    _write_pcapng(first, 2)
    assert cap.poll_once() == 2
    assert len(received) == 2
    assert cap.poll_once() == 0  # already-seen packets are not delivered twice
    second = tmp_path / 'capture_00002.pcapng'
    _write_pcapng(second, 1, base_port=41000)
    assert cap.poll_once() == 1
    assert len(received) == 3
    first.unlink()
    assert cap.poll_once() == 0
    assert str(first) not in cap._seen


def test_rust_backend_stream_and_live_wrappers():
    flows = rust_backend.parse_pcap_flows(DEMO)
    assert isinstance(flows, list)
    if rust_backend.available():
        assert flows
        assert any(f.get('http_host') == 'example.com' or f.get('http_path') or f.get('sni') for f in flows)
    assert isinstance(rust_backend.live_capture_available(), bool)
    try:
        rust_backend.capture_live('__wirepulse_no_such_iface__', 1, 10)
    except RuntimeError as exc:
        assert 'interface' in str(exc).lower() or 'extension' in str(exc).lower()
    else:
        raise AssertionError('expected capture_live to reject unknown interface/missing extension')


def test_cli_dumpcap_requires_interface():
    proc = subprocess.run(
        [sys.executable, 'advanced_packet_monitor.py', '--capture-backend', 'dumpcap'],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    assert 'requires --interface' in (proc.stderr + proc.stdout)

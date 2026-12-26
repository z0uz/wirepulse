"""Tests for Phase 4: PCAP byte-offset indexer, rotating ring buffer, dumpcap & cached filter engine."""
from scapy.all import Ether, IP, TCP

from conftest import DEMO
from netmon import display_filter, web
from netmon.ring_capture import DumpcapRunner, IndexedPcapReader, IndexedPcapRing


def test_indexed_pcap_reader_random_access():
    reader = IndexedPcapReader(DEMO)
    assert len(reader) == 104
    raw1, ts1 = reader.read_raw(1)
    raw50, ts50 = reader.read_raw(50)
    assert raw1 and ts1 > 0
    assert raw50 and ts50 >= ts1
    pkt2 = reader.read_scapy(2)
    assert pkt2 is not None and pkt2.haslayer(IP)
    assert reader.read_raw(9999) == (None, 0.0)


def test_indexed_pcap_ring_rotation_and_lookup(tmp_path):
    ring = IndexedPcapRing(str(tmp_path), max_files=2, max_file_bytes=64 * 1024, max_index=5000)
    try:
        frame = bytes(Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=1234, dport=80) / (b'X' * 1200))
        for pid in range(1, 160):
            ring.append(pid, frame, ts=1700000000.0 + pid)
        st = ring.stats()
        assert st['ring_files'] == 2
        assert st['indexed_frames'] > 0
        # Latest frame must still be readable in O(1)
        got, ts = ring.read_raw(159)
        assert got == frame and ts == 1700000159.0
        # Oldest evicted frame returns None
        assert ring.read_raw(1) == (None, 0.0)
    finally:
        ring.close()


def test_dumpcap_command_builder(tmp_path):
    runner = DumpcapRunner('eth0', str(tmp_path), bpf='tcp port 443', ring_files=4, file_size_kb=10240)
    cmd = runner.build_command()
    assert '-i' in cmd and 'eth0' in cmd
    assert '-f' in cmd and 'tcp port 443' in cmd
    assert 'filesize:10240' in cmd and 'files:4' in cmd


def test_filter_result_cache_and_capture_engine_endpoint():
    pkts = [
        {'id': 1, 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'protocol': 'TCP',
         'src_port': 12345, 'dst_port': 443, 'size': 100, 'details': {}},
        {'id': 2, 'src_ip': '10.0.0.2', 'dst_ip': '10.0.0.1', 'protocol': 'DNS',
         'src_port': 53, 'dst_port': 55555, 'size': 80, 'details': {'dns_query': 'example.com'}},
    ]
    m1, eng1 = display_filter.filter_packets(pkts, {}, 'dns')
    m2, eng2 = display_filter.filter_packets(pkts, {}, 'dns')
    assert len(m1) == 1 and m1 == m2 and eng1 == eng2
    assert display_filter.filter_cache_stats()['entries'] >= 1

    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    try:
        r = web.app.test_client().get('/api/capture/engine', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['ui_packets_limit'] >= 2000
        assert 'dumpcap_available' in d and 'filter_cache' in d
    finally:
        web.AUTH.clear()
        web.AUTH.update(saved)

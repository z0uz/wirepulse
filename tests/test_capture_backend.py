"""Tests for the pure dissector/ingest split and optional Rust parser backend."""
from scapy.all import Ether, IP, TCP

from conftest import DEMO
from netmon import rust_backend
from netmon.capture import AdvancedPacketMonitor
from netmon.state import monitor_data


def test_dissect_scapy_does_not_mutate_state_and_ingest_event_does():
    mon = AdvancedPacketMonitor()
    pkt = Ether() / IP(src='10.99.0.1', dst='10.99.0.2') / TCP(sport=40000, dport=80, flags='PA') / b'GET / HTTP/1.1\r\nHost: x\r\n\r\n'
    with monitor_data['lock']:
        before_packets = monitor_data['stats']['total_packets']
        before_buf = len(monitor_data['packets'])
        before_raw = len(monitor_data['raw_packets'])
    event = mon.dissect_scapy(pkt, packet_id=999999, timestamp=None)
    with monitor_data['lock']:
        assert monitor_data['stats']['total_packets'] == before_packets
        assert len(monitor_data['packets']) == before_buf
        assert len(monitor_data['raw_packets']) == before_raw
    assert event['id'] == 999999 and event['protocol'] == 'HTTP'
    assert event['details']['dport'] == 80 and event['_raw_payload'].startswith(b'GET ')
    assert event['http_info'] and event['http_info']['type'] == 'request'

    mon.ingest_event(event)
    with monitor_data['lock']:
        assert monitor_data['stats']['total_packets'] == before_packets + 1
        assert len(monitor_data['raw_packets']) == before_raw + 1
        assert monitor_data['raw_packet_ids'][-1] == 999999
        assert any(p.get('id') == 999999 for p in monitor_data['packets'])
    # clean up the synthetic packet from the global buffers
    with monitor_data['lock']:
        while monitor_data['raw_packet_ids'] and monitor_data['raw_packet_ids'][-1] == 999999:
            monitor_data['raw_packet_ids'].pop()
            monitor_data['raw_packets'].pop()
        if monitor_data['packets'] and monitor_data['packets'][-1].get('id') == 999999:
            monitor_data['packets'].pop()
        monitor_data['stats']['total_packets'] = before_packets


def test_rust_backend_parse_pcap_and_scapy_fallback():
    events, engine = rust_backend.parse_pcap_with_engine(DEMO)
    assert engine in ('rust', 'scapy')
    assert len(events) == 104
    first = events[0]
    assert first['id'] == 1 and first['protocol'] == 'HTTP'
    assert first['src_ip'] == '192.168.1.10' and first['dport'] == 80
    # Automatic Scapy fallback produces the same compact schema
    fallback = rust_backend._parse_scapy_basic(DEMO)
    assert len(fallback) == 104
    assert fallback[2]['tcp_flags'] == 'PA' and fallback[2]['size'] == 206
    assert 'payload_hex' in fallback[2] and fallback[2]['payload_hex']


def test_basic_to_packet_event_shape():
    events, _engine = rust_backend.parse_pcap_with_engine(DEMO, limit=3)
    event = rust_backend.basic_to_packet_event(events[2])
    assert event['id'] == 3 and event['protocol'] == 'HTTP'
    assert event['details']['dport'] == 80 and event['details']['flags'] == 'PA'
    assert event['payload'] and event['hex_dump']
    assert event['_raw_payload'] is not None


def test_rust_backend_supports_pcapng(tmp_path):
    from scapy.utils import PcapNgWriter
    path = tmp_path / 'one.pcapng'
    with PcapNgWriter(str(path)) as writer:
        writer.write(Ether() / IP(src='10.50.0.1', dst='10.50.0.2') /
                     TCP(sport=40001, dport=80, flags='PA') / b'GET / HTTP/1.1\r\nHost: x\r\n\r\n')
    events, engine = rust_backend.parse_pcap_with_engine(path)
    assert engine in ('rust', 'scapy')
    assert len(events) == 1
    assert events[0]['protocol'] == 'HTTP' and events[0]['dport'] == 80

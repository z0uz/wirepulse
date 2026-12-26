"""Deterministic parser fuzz smoke tests (no external fuzzing dependency)."""
import random

from netmon import diagnostics, display_filter, pcap_analyzer, secrets_audit


def test_display_filter_malformed_expressions_do_not_crash():
    rng = random.Random(1337)
    alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789. =!<>&|()[]{}"\'\\:'
    pkt = {'id': 1, 'protocol': 'TCP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2',
           'details': {'sport': 1, 'dport': 2}, 'layers': []}
    for _ in range(300):
        expr = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        try:
            display_filter.match_packet_python(pkt, expr)
        except display_filter.FilterError:
            pass


def test_decompression_malformed_inputs_are_safe():
    rng = random.Random(2026)
    for enc in ('gzip', 'deflate', 'br', 'identity', 'unknown'):
        for _ in range(50):
            blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 128)))
            out, note = pcap_analyzer.decode_body(blob, enc)
            assert isinstance(out, (bytes, bytearray))
            assert note is None or isinstance(note, str)


def test_http_and_secret_scanners_survive_random_bytes():
    rng = random.Random(42)
    for _ in range(100):
        blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 512)))
        assert isinstance(pcap_analyzer.parse_http(blob, True), list)
        assert isinstance(pcap_analyzer.parse_http(blob, False), list)
        findings = secrets_audit.scan_packet_for_leaks({
            'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2',
            'details': {'sport': 40000, 'dport': 80}, 'http_info': None,
            'payload': None, 'content_type': 'Text',
        }, blob)
        assert isinstance(findings, list)


def test_diagnostics_http_exchange_parser_survives_random_bytes():
    rng = random.Random(7)
    for _ in range(100):
        c2s = bytes(rng.randrange(256) for _ in range(rng.randint(0, 256)))
        s2c = bytes(rng.randrange(256) for _ in range(rng.randint(0, 256)))
        assert isinstance(diagnostics._parse_http_exchanges(c2s, s2c), list)

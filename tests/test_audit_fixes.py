"""Regression tests for issues found during the v3 code audit."""
from datetime import datetime, timedelta

import pytest

from netmon import auth, config, rules
from netmon.ai import AIAnalyzer
from netmon.capture import AdvancedPacketMonitor, _touch_site
from netmon.store import Store
from scapy.all import Ether, IP, TCP


# ------------------------------------------------------------------ auth
def test_verify_session_rejects_malformed_tokens_without_raising():
    for token in ('é.sig', '✂.✂', 'abc.def', '.', '...', 'abc.\u00ff'):
        assert auth.verify_session(token) is None
    # valid signature over non-UTF8 payload must fail cleanly
    body = auth._b64e(b'\xff\xfe\xfd')
    token = body + '.' + auth._sign(body)
    assert auth.verify_session(token) is None
    # valid base64 but non-object payload
    body = auth._b64e(b'[1,2,3]')
    assert auth.verify_session(body + '.' + auth._sign(body)) is None
    # exp is not a number
    import json
    body = auth._b64e(json.dumps({'u': 'admin', 'exp': 'soon'}).encode())
    assert auth.verify_session(body + '.' + auth._sign(body)) is None
    # non-string token
    assert auth.verify_session(None) is None
    assert auth.verify_session(12345) is None


# ------------------------------------------------------------------ rules
def test_rule_scalar_list_fields_are_normalized():
    rule = rules.Rule({
        'id': 'SCALAR-1', 'title': 'Scalar lists', 'severity': 'low', 'event': 'demo',
        'mitre': 'T1046', 'dedupe': 'src', 'tags': 'single', 'references': 'https://example.test',
    })
    assert rule.mitre == [{'id': 'T1046', 'technique': 'Network Service Discovery', 'tactic': 'Discovery'}]
    assert rule.dedupe == ['src']
    assert rule.tags == ['single']
    assert rule.references == ['https://example.test']
    assert rule.fingerprint({'src': '10.0.0.1'}) == 'SCALAR-1|10.0.0.1'


def test_rule_requires_mapping_and_nonempty_id():
    with pytest.raises(TypeError):
        rules.Rule(None)
    with pytest.raises(ValueError):
        rules.Rule({'id': '   '})


def test_engine_reload_swaps_ruleset(tmp_path, monkeypatch):
    from netmon.detections import DetectionEngine
    eng = DetectionEngine(rule_paths=[], custom_rules_dir=str(tmp_path), notify_alerts=False)
    before = eng.ruleset
    eng.reload_rules()
    assert eng.ruleset is not before and eng.ruleset is not None


# ------------------------------------------------------------------ AI scheduler
def test_should_analyze_uses_total_seconds():
    analyzer = AIAnalyzer(client=object())
    analyzer.last_analysis_time = datetime.now() - timedelta(days=2)
    analyzer.analysis_interval = 30
    assert analyzer.should_analyze() is True


# ------------------------------------------------------------------ input validation
def test_suppression_rejects_non_integer_minutes():
    from netmon.alerts import AlertManager
    mgr = AlertManager()
    with pytest.raises(ValueError):
        mgr.add_suppression(rule_id='R-1', minutes='soon')
    assert mgr.add_suppression(rule_id='R-1', minutes=None)['minutes'] == 60


def test_store_search_tolerates_bad_limit_and_offset(tmp_path):
    st = Store(path=str(tmp_path / 'test.db'))
    try:
        st.enqueue('dns', ('2026-01-01T00:00:00', '10.0.0.1', 'example.test'))
        st.flush()
        assert st.search('dns', 'example', limit='bad', offset='bad')[0]['domain'] == 'example.test'
        assert st.search('dns', limit=-5)[0]['domain'] == 'example.test'
    finally:
        st.db.close()


# ------------------------------------------------------------------ capture accounting/caps
def test_forwarded_packet_updates_both_devices():
    from netmon import state
    saved_devices = dict(state.monitor_data['devices'])
    saved_bandwidth = dict(state.monitor_data['bandwidth'])
    try:
        with state.monitor_data['lock']:
            state.monitor_data['devices'].clear()
            state.monitor_data['bandwidth'].clear()
        mon = AdvancedPacketMonitor()
        pkt = Ether() / IP(src='10.9.0.1', dst='10.9.0.2') / TCP(sport=12345, dport=80, flags='PA') / b'hello'
        mon.process_packet(pkt)
        with state.monitor_data['lock']:
            src = state.monitor_data['devices'].get('10.9.0.1')
            dst = state.monitor_data['devices'].get('10.9.0.2')
            assert src and dst
            assert src['packets_sent'] == 1 and src['bytes_sent'] == len(pkt)
            assert dst['packets_received'] == 1 and dst['bytes_received'] == len(pkt)
            assert src.get('last_seen') and dst.get('last_seen')
    finally:
        with state.monitor_data['lock']:
            state.monitor_data['devices'].clear()
            state.monitor_data['devices'].update(saved_devices)
            state.monitor_data['bandwidth'].clear()
            state.monitor_data['bandwidth'].update(saved_bandwidth)


def test_visited_sites_are_bounded(monkeypatch):
    from netmon import capture, state
    with state.monitor_data['lock']:
        saved = {k: dict(v) for k, v in state.monitor_data['visited_sites'].items()}
        state.monitor_data['visited_sites'].clear()
    try:
        monkeypatch.setattr(capture, 'MAX_VISITED_SITES', 20)
        with state.monitor_data['lock']:
            for i in range(60):
                _touch_site(f'host{i}.test', '10.0.0.1', f'2026-01-01T00:00:{i:02d}', 'DNS')
            assert len(state.monitor_data['visited_sites']) <= 20
    finally:
        with state.monitor_data['lock']:
            state.monitor_data['visited_sites'].clear()
            for k, v in saved.items():
                entry = state.monitor_data['visited_sites'][k]
                entry.update({**v, 'ips': set(v.get('ips', set()))})


def test_missing_explicit_config_file_is_an_error(tmp_path):
    with pytest.raises(SystemExit, match='config file not found'):
        config.apply_config_file(str(tmp_path / 'nope.yaml'))


def test_api_rejects_bad_suppression_minutes_and_non_object_json():
    from netmon import web
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    try:
        c = web.app.test_client()
        r = c.post('/api/suppressions', base_url='http://localhost', json={'rule_id': 'R', 'minutes': 'soon'})
        assert r.status_code == 400 and 'minutes' in r.get_json()['error']
        r = c.post('/api/chat', base_url='http://localhost', json=['not', 'an', 'object'])
        assert r.status_code == 400
        r = c.patch('/api/alerts/missing', base_url='http://localhost', json=['not', 'an', 'object'])
        assert r.status_code == 400
    finally:
        web.AUTH.clear()
        web.AUTH.update(saved)


def test_parsed_application_layers_capture_payload():
    from scapy.all import DNS, DNSQR, Ether, IP, UDP
    from netmon.capture import AdvancedPacketMonitor
    from netmon.state import monitor_data
    mon = AdvancedPacketMonitor()
    pkt = Ether() / IP(src='10.20.0.1', dst='10.20.0.2') / UDP(sport=53000, dport=53) / DNS(qd=DNSQR(qname='payload.test'))
    mon.process_packet(pkt)
    with monitor_data['lock']:
        captured = next(p for p in reversed(monitor_data['packets']) if p.get('id') == mon.packet_count)
    assert captured['protocol'] == 'DNS'
    assert captured['payload_size'] > 0 and captured['payload']
    assert 'payload' in captured['payload']
    assert captured['hex_dump'] and captured['details']['query'] == 'payload.test'

import base64
import json

import pytest

from conftest import DEMO
from netmon import auth, config, events, metrics, notify, web
from netmon.capture import AdvancedPacketMonitor
from netmon.llm import LLMError
from netmon.state import monitor_data


@pytest.fixture()
def client():
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    c = web.app.test_client()
    yield c
    web.AUTH.clear()
    web.AUTH.update(saved)


@pytest.fixture()
def authed_client():
    """Test client with password auth enabled (session login helper attached)."""
    saved = dict(web.AUTH)
    web.configure_auth('0.0.0.0', password='s3cret-pass')
    c = web.app.test_client()
    yield c
    web.AUTH.clear()
    web.AUTH.update(saved)


def login(client, password='s3cret-pass'):
    return client.post('/login', json={'username': 'admin', 'password': password}, base_url='http://localhost')


def test_healthz_and_metrics_public(client):
    r = client.get('/healthz', base_url='http://localhost')
    assert r.status_code == 200
    body = r.get_json()
    assert body['status'] == 'ok' and body['version'] == '4.0.0' and 'paused' in body
    r = client.get('/metrics', base_url='http://localhost')
    assert r.status_code == 200
    text = r.get_data(as_text=True)
    assert 'netmon_build_info{version="4.0.0"} 1' in text
    assert 'netmon_packets_total' in text
    assert 'netmon_http_requests_total' in text


def test_session_endpoint_no_auth(client):
    r = client.get('/api/session', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert d['auth_required'] is False and d['authenticated'] is True and d['version'] == '4.0.0'


def test_login_flow_cookie_csrf_and_logout(authed_client):
    c = authed_client
    # unauthenticated: API 401 with Basic challenge, HTML redirects to /login
    r = c.get('/api/full-stats', base_url='http://localhost')
    assert r.status_code == 401 and 'Basic realm="netmon"' in r.headers.get('WWW-Authenticate', '')
    r = c.get('/', base_url='http://localhost')
    assert r.status_code == 302 and '/login' in r.headers['Location']
    r = c.get('/login', base_url='http://localhost')
    assert r.status_code == 200 and b'Sign in' in r.data
    assert c.get('/healthz', base_url='http://localhost').status_code == 200
    assert c.get('/metrics', base_url='http://localhost').status_code == 401

    # bad credentials
    bad = login(c, 'wrong')
    assert bad.status_code == 401
    # good credentials set session cookie
    r = login(c)
    assert r.status_code == 200
    d = r.get_json()
    assert d['ok'] is True and d['csrf_token']
    csrf = d['csrf_token']
    assert any('netmon_session' in h for h in r.headers.getlist('Set-Cookie'))

    # session cookie authenticates GETs
    r = c.get('/api/session', base_url='http://localhost')
    assert r.status_code == 200
    s = r.get_json()
    assert s['via'] == 'session' and s['csrf_token'] == csrf
    assert c.get('/', base_url='http://localhost').status_code == 200
    assert c.get('/api/config', base_url='http://localhost').status_code == 200

    # CSRF required for cookie-authenticated mutations
    r = c.post('/api/capture/pause', base_url='http://localhost')
    assert r.status_code == 403
    r = c.post('/api/capture/pause', base_url='http://localhost', headers={'X-CSRF-Token': 'wrong'})
    assert r.status_code == 403
    r = c.post('/api/capture/pause', base_url='http://localhost', headers={'X-CSRF-Token': csrf})
    assert r.status_code == 200 and r.get_json()['paused'] is True
    r = c.post('/api/capture/resume', base_url='http://localhost', headers={'X-CSRF-Token': csrf})
    assert r.status_code == 200 and r.get_json()['paused'] is False

    # logout clears cookie
    r = c.post('/api/logout', base_url='http://localhost', headers={'X-CSRF-Token': csrf})
    assert r.status_code == 200
    assert c.get('/api/full-stats', base_url='http://localhost').status_code == 401


def test_login_form_post_sets_cookie_and_redirects(authed_client):
    c = authed_client
    r = c.post('/login', data={'username': 'admin', 'password': 's3cret-pass', 'next': '/settings'},
               base_url='http://localhost')
    assert r.status_code == 302 and r.headers['Location'].endswith('/settings')
    assert c.get('/api/config', base_url='http://localhost').status_code == 200
    # open redirect protection
    c.post('/logout', base_url='http://localhost')
    r = c.post('/login', data={'username': 'admin', 'password': 's3cret-pass', 'next': '//evil.example'},
               base_url='http://localhost')
    assert r.status_code == 302 and r.headers['Location'] == '/'


def test_basic_auth_still_works_with_password(authed_client):
    c = authed_client
    hdr = {'Authorization': 'Basic ' + base64.b64encode(b'admin:s3cret-pass').decode()}
    r = c.get('/api/full-stats', base_url='http://localhost', headers=hdr)
    assert r.status_code == 200
    # Basic auth is not subject to CSRF (no cookie session)
    assert c.post('/api/capture/pause', base_url='http://localhost', headers=hdr).status_code == 200
    c.post('/api/capture/resume', base_url='http://localhost', headers=hdr)
    assert c.get('/api/full-stats', base_url='http://localhost',
                 headers={'Authorization': 'Basic ' + base64.b64encode(b'admin:nope').decode()}).status_code == 401


def test_api_token_authentication(authed_client):
    c = authed_client
    rec = auth.create_api_token('web-test')
    try:
        bearer = {'Authorization': f"Bearer {rec['token']}"}
        assert c.get('/api/config', base_url='http://localhost', headers=bearer).status_code == 200
        assert c.get('/api/session', base_url='http://localhost', headers=bearer).get_json()['via'] == 'token'
        assert c.get('/api/full-stats', base_url='http://localhost',
                     headers={'X-API-Key': rec['token']}).status_code == 200
        # token auth does not require CSRF
        assert c.post('/api/capture/pause', base_url='http://localhost', headers=bearer).status_code == 200
        c.post('/api/capture/resume', base_url='http://localhost', headers=bearer)
        assert c.get('/api/config', base_url='http://localhost',
                     headers={'Authorization': 'Bearer nm_invalid'}).status_code == 401
    finally:
        auth.revoke_api_token(rec['id'])


def test_login_lockout(authed_client, monkeypatch):
    c = authed_client
    monkeypatch.setattr(auth, 'login_throttle', auth.LoginThrottle(max_failures=3, window=60))
    for _ in range(3):
        assert login(c, 'bad').status_code == 401
    r = login(c, 's3cret-pass')
    assert r.status_code == 429
    assert 'retry_after' in r.get_json() and int(r.headers['Retry-After']) >= 1


def test_hashed_password_only_auth(monkeypatch):
    saved = dict(web.AUTH)
    monkeypatch.setattr(config, 'PASSWORD', '')
    monkeypatch.setattr(config, 'PASSWORD_HASH', auth.hash_password('hashed-pass'))
    monkeypatch.setattr(config, 'NO_AUTH', False)
    try:
        web.AUTH.update(password=None, password_hash=None, hashed=False)
        pw = web.configure_auth('0.0.0.0')
        assert pw and web.AUTH['hashed'] is True
        c = web.app.test_client()
        assert login(c, 'wrong').status_code == 401
        assert login(c, 'hashed-pass').status_code == 200
    finally:
        web.AUTH.clear()
        web.AUTH.update(saved)


def test_no_auth_mode_rejects_remote_host(client):
    assert client.get('/', base_url='http://127.0.0.1:9000').status_code == 200
    assert client.get('/', base_url='http://attacker.example').status_code == 403


def test_rules_endpoints(client, tmp_path, monkeypatch):
    r = client.get('/api/rules', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert d['total'] >= 18 and len(d['rules']) >= 18
    assert any(rule['id'] == 'NETMON-001' for rule in d['rules'])
    r = client.get('/api/rules/NETMON-001', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['title']
    assert client.get('/api/rules/NOPE', base_url='http://localhost').status_code == 404
    r = client.post('/api/rules/validate', base_url='http://localhost', json={
        'id': 'CUSTOM-1', 'title': 'Test', 'severity': 'low', 'event': 'dns_query',
        'when': {'all': [{'field': 'domain', 'endswith': '.test'}]}})
    assert r.status_code == 200 and r.get_json()['valid'] is True
    r = client.post('/api/rules/validate', base_url='http://localhost', json={'id': 'BAD', 'severity': 'nope'})
    assert r.status_code == 400 and r.get_json()['valid'] is False
    r = client.post('/api/rules/reload', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['total'] >= 18

    monkeypatch.setattr(config, 'CUSTOM_RULES_DIR', str(tmp_path))
    r = client.post('/api/rules', base_url='http://localhost', json={
        'id': 'CUSTOM-2', 'title': 'Custom', 'severity': 'medium', 'event': 'dns_query',
        'when': {'all': [{'field': 'domain', 'endswith': '.custom'}]}})
    assert r.status_code == 201 and r.get_json()['rule']['id'] == 'CUSTOM-2'
    assert (tmp_path / 'custom.yml').is_file()
    assert 'CUSTOM-2' in (tmp_path / 'custom.yml').read_text()
    # update in place rather than duplicating
    r = client.post('/api/rules', base_url='http://localhost', json={
        'id': 'CUSTOM-2', 'title': 'Custom v2', 'severity': 'high', 'event': 'dns_query'})
    assert r.status_code == 201
    text = (tmp_path / 'custom.yml').read_text()
    assert text.count('CUSTOM-2') == 1 and 'Custom v2' in text


def test_alert_lifecycle_and_suppression_routes(client):
    with monitor_data['lock']:
        monitor_data['alerts'].append({
            'uid': 'webtest1', 'rule_id': 'NETMON-TEST', 'title': 'Test alert', 'type': 'Test alert',
            'severity': 'high', 'message': 'test message', 'timestamp': '2026-01-01T00:00:00',
            'status': 'new', 'note': '', 'src': '10.9.9.1', 'dst': '10.9.9.2', 'mitre': [],
        })
    r = client.get('/api/alerts?status=new&q=webtest', base_url='http://localhost')
    # q searches title/message/src/dst/rule_id, not uid
    r = client.get('/api/alerts?rule_id=NETMON-TEST', base_url='http://localhost')
    assert r.status_code == 200
    rows = r.get_json()['alerts']
    assert any(a['uid'] == 'webtest1' for a in rows)
    r = client.get('/api/alerts/webtest1', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['title'] == 'Test alert'
    assert client.get('/api/alerts/missing-uid', base_url='http://localhost').status_code == 404
    assert client.patch('/api/alerts/missing-uid', json={'status': 'acked'}, base_url='http://localhost').status_code == 404
    assert client.patch('/api/alerts/webtest1', json={}, base_url='http://localhost').status_code == 400
    assert client.patch('/api/alerts/webtest1', json={'status': 'bogus'}, base_url='http://localhost').status_code == 400
    r = client.patch('/api/alerts/webtest1', json={'status': 'acked', 'note': 'looking into it'},
                     base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert d['status'] == 'acked' and d['note'] == 'looking into it'
    # suppress from alert
    r = client.post('/api/alerts/webtest1/suppress', json={'minutes': 15}, base_url='http://localhost')
    assert r.status_code == 201
    sup = r.get_json()['suppression']
    assert sup['rule_id'] == 'NETMON-TEST' and sup['src'] == '10.9.9.1'
    assert client.post('/api/alerts/missing/suppress', base_url='http://localhost').status_code == 404
    r = client.get('/api/suppressions', base_url='http://localhost')
    assert any(s['id'] == sup['id'] for s in r.get_json())
    # create + delete via collection routes
    r = client.post('/api/suppressions', json={'rule_id': 'X', 'minutes': 5, 'note': 'nope'},
                    base_url='http://localhost')
    assert r.status_code == 201
    sid = r.get_json()['id']
    assert client.delete(f'/api/suppressions/{sid}', base_url='http://localhost').status_code == 200
    assert client.delete(f'/api/suppressions/{sid}', base_url='http://localhost').status_code == 404
    client.delete(f"/api/suppressions/{sup['id']}", base_url='http://localhost')


def test_token_routes(client):
    r = client.post('/api/tokens', json={'label': 'dashboard-ci'}, base_url='http://localhost')
    assert r.status_code == 201
    rec = r.get_json()
    assert rec['token'].startswith('nm_') and rec['label'] == 'dashboard-ci'
    r = client.get('/api/tokens', base_url='http://localhost')
    assert r.status_code == 200
    rows = r.get_json()
    mine = [t for t in rows if t['id'] == rec['id']]
    assert mine and 'token' not in mine[0]
    assert client.delete(f"/api/tokens/{rec['id']}", base_url='http://localhost').status_code == 200
    assert client.delete(f"/api/tokens/{rec['id']}", base_url='http://localhost').status_code == 404


def test_chat_endpoints(client, monkeypatch):
    calls = []

    def fake_chat(messages, **kwargs):
        calls.append(messages)
        return 'Investigate 10.0.0.5 first.'

    monkeypatch.setattr(web.ai_analyzer, 'chat', fake_chat)
    r = client.post('/api/chat', base_url='http://localhost', json={
        'messages': [{'role': 'user', 'content': 'What should I do?'}]})
    assert r.status_code == 200
    d = r.get_json()
    assert d['reply'] == 'Investigate 10.0.0.5 first.'
    assert calls and calls[0][0]['role'] == 'system' and 'WirePulse AI' in calls[0][0]['content']

    def fake_stream(messages, **kwargs):
        yield 'Hello '
        yield 'analyst'

    monkeypatch.setattr(web.ai_analyzer, 'stream_chat', fake_stream)
    r = client.post('/api/chat', base_url='http://localhost', json={
        'messages': [{'role': 'user', 'content': 'hi'}], 'stream': True})
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert '"delta": "Hello "' in body and '"delta": "analyst"' in body and '"done": true' in body

    def failing_stream(messages, **kwargs):
        raise LLMError('provider down')
        yield  # pragma: no cover

    monkeypatch.setattr(web.ai_analyzer, 'stream_chat', failing_stream)
    r = client.post('/api/chat', base_url='http://localhost', json={
        'messages': [{'role': 'user', 'content': 'hi'}], 'stream': True})
    assert 'provider down' in r.get_data(as_text=True)

    def failing_chat(messages, **kwargs):
        raise LLMError('no key')

    monkeypatch.setattr(web.ai_analyzer, 'chat', failing_chat)
    r = client.post('/api/chat', base_url='http://localhost', json={
        'messages': [{'role': 'user', 'content': 'hi'}]})
    assert r.status_code == 503 and 'no key' in r.get_json()['error']
    assert client.post('/api/chat', base_url='http://localhost', json={'messages': []}).status_code == 400
    assert client.post('/api/chat', base_url='http://localhost', json={'messages': [{'role': 'user', 'content': ''}]}).status_code == 400


def test_ai_status_and_config(client):
    r = client.get('/api/ai/status', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert 'provider' in d and 'available' in d and 'model' in d and 'stats' in d
    r = client.get('/api/config', base_url='http://localhost')
    assert r.status_code == 200
    cfg = r.get_json()
    assert cfg['version'] == '4.0.0'
    for key in ('host', 'port', 'detections', 'rules_loaded', 'llm', 'notify', 'thresholds', 'auth'):
        assert key in cfg
    assert 'api_key' not in json.dumps(cfg).lower()


def test_incident_report_endpoints(client):
    with monitor_data['lock']:
        monitor_data['alerts'].append({
            'uid': 'incweb', 'rule_id': 'NETMON-003', 'title': 'ARP Spoof', 'severity': 'critical',
            'message': 'mac changed', 'timestamp': '2026-01-01T00:00:00', 'status': 'new',
            'src': '10.0.0.5', 'dst': '10.0.0.1',
            'mitre': [{'id': 'T1557.002', 'technique': 'ARP Cache Poisoning', 'tactic': 'Collection'}],
            'remediation': 'Enable DAI',
        })
    r = client.get('/api/incident?format=md', base_url='http://localhost')
    assert r.status_code == 200 and 'text/markdown' in r.mimetype
    text = r.get_data(as_text=True)
    assert '# WirePulse Incident Report' in text and 'ARP Spoof' in text and 'T1557.002' in text
    r = client.get('/api/incident?format=html&download=1', base_url='http://localhost')
    assert r.status_code == 200 and 'text/html' in r.mimetype
    assert 'attachment; filename="netmon_incident_' in r.headers['Content-Disposition']
    assert b'<!DOCTYPE html>' in r.data
    r = client.get('/api/incident?format=json', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['version'] == '4.0.0'
    r = client.post('/api/incident', base_url='http://localhost', json={'format': 'md', 'ai': True})
    assert r.status_code == 200
    assert client.get('/api/incident?format=pdf', base_url='http://localhost').status_code == 400


def test_packet_search(client):
    with monitor_data['lock']:
        old_packets = list(monitor_data['packets'])
        monitor_data['packets'].append({
            'id': 999901, 'timestamp': '2026-01-01T00:00:00', 'protocol': 'TCP',
            'src_ip': '203.0.113.77', 'dst_ip': '198.51.100.88', 'size': 120,
            'details': {'sport': 55555, 'dport': 8080, 'sni': 'search.example.test'},
            'http_info': {'type': 'request', 'method': 'GET', 'host': 'search.example.test',
                          'path': '/secret-path', 'user_agent': 'curl/8'},
        })
    try:
        r = client.get('/api/packets/search?q=secret-path', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total'] >= 1 and any(p['id'] == 999901 for p in d['packets'])
        assert d['buffer_size'] >= 1
        r = client.get('/api/packets/search?src=203.0.113.77&port=8080&protocol=TCP', base_url='http://localhost')
        assert any(p['id'] == 999901 for p in r.get_json()['packets'])
        r = client.get('/api/packets/search?dst=198.51.100.99', base_url='http://localhost')
        assert all(p['id'] != 999901 for p in r.get_json()['packets'])
        r = client.get('/api/packets/search?q=no-such-needle-xyz', base_url='http://localhost')
        assert r.get_json()['total'] == 0
    finally:
        with monitor_data['lock']:
            monitor_data['packets'].clear()
            monitor_data['packets'].extend(old_packets)

def test_capture_pause_resume_and_full_stats(client):
    try:
        r = client.post('/api/capture/pause', base_url='http://localhost')
        assert r.status_code == 200 and r.get_json()['paused'] is True
        assert client.get('/api/capture/status', base_url='http://localhost').get_json()['paused'] is True
        full = client.get('/api/full-stats', base_url='http://localhost').get_json()
        assert full['paused'] is True and 'alert_counts' in full and 'detections' in full
        r = client.post('/api/capture/resume', base_url='http://localhost')
        assert r.status_code == 200 and r.get_json()['paused'] is False
        assert client.get('/healthz', base_url='http://localhost').get_json()['paused'] is False
    finally:
        client.post('/api/capture/resume', base_url='http://localhost')


def test_notify_test_endpoint(client, monkeypatch):
    class FakeNotifier:
        channels = [object()]
        min_severity = 'high'

        def __init__(self):
            self.sent = []

        def info(self):
            return {'enabled': True, 'channels': [{'name': 'fake', 'kind': 'fake'}], 'min_severity': 'high'}

        def send_now(self, alert):
            self.sent.append(alert)
            return [{'channel': 'fake', 'kind': 'fake', 'ok': True}]

    fake = FakeNotifier()
    monkeypatch.setattr(notify, 'get_notifier', lambda: fake)
    r = client.post('/api/notify/test', base_url='http://localhost')
    assert r.status_code == 200
    assert r.get_json()['results'][0]['ok'] is True
    assert fake.sent[0]['rule_id'] == 'TEST'

    empty = FakeNotifier()
    empty.channels = []
    monkeypatch.setattr(notify, 'get_notifier', lambda: empty)
    assert client.post('/api/notify/test', base_url='http://localhost').status_code == 400


def test_security_headers_and_cross_origin(client):
    r = client.get('/', base_url='http://localhost')
    assert r.headers['X-Content-Type-Options'] == 'nosniff'
    assert r.headers['X-Frame-Options'] == 'DENY'
    assert 'Content-Security-Policy' in r.headers
    assert "object-src 'none'" in r.headers['Content-Security-Policy']
    assert r.headers['Cross-Origin-Opener-Policy'] == 'same-origin'
    assert r.headers['Cross-Origin-Resource-Policy'] == 'same-origin'
    assert r.headers['X-Permitted-Cross-Domain-Policies'] == 'none'
    assert 'geolocation=()' in r.headers['Permissions-Policy']
    r = client.post('/api/capture/pause', base_url='http://localhost', headers={'Origin': 'http://evil.example'})
    assert r.status_code == 403


def test_origin_null_form_post_not_blocked(authed_client):
    # Browsers send `Origin: null` for form submissions under a strict Referrer-Policy;
    # this must not be mistaken for a cross-origin attack (regression for the login form).
    c = authed_client
    r = c.post('/login', base_url='http://localhost', headers={'Origin': 'null'},
               data={'username': 'admin', 'password': 'wrong'})
    assert r.status_code == 401
    assert 'Invalid username or password' in r.get_data(as_text=True)


def test_referrer_policy_is_same_origin(client):
    r = client.get('/', base_url='http://localhost')
    assert r.headers['Referrer-Policy'] == 'same-origin'


def test_event_bus_and_sse_formatting():
    q = events.bus.subscribe()
    try:
        assert events.bus.subscriber_count() >= 1
        events.bus.publish('alert', {'uid': 'x', 'title': 'T'})
        kind, data = q.get_nowait()
        assert kind == 'alert' and data['uid'] == 'x'
    finally:
        events.bus.unsubscribe(q)
    frame = web._sse('alert', {'a': 1})
    assert frame.startswith('event: alert\ndata: ') and frame.endswith('\n\n')


def test_metrics_render_engine_and_notifier():
    metrics.reset_web_requests()
    engine = AdvancedPacketMonitor().engine
    eng = engine or web.detections.get_active_engine()
    text = metrics.render(engine=eng, notifier=notify.Notifier(channels=[], min_severity='high'))
    assert 'netmon_build_info' in text
    if eng is not None:
        assert 'netmon_detections_evaluated_total' in text
    assert 'netmon_notifications_total' in text


def test_live_snapshot(client):
    snap = web._live_snapshot()
    assert 'stats' in snap and 'alerts' in snap and 'paused' in snap and 'timestamp' in snap


def test_replay_alerts_exposed_via_api(client):
    AdvancedPacketMonitor().replay_file(DEMO)
    r = client.get('/api/alerts?limit=300', base_url='http://localhost')
    assert r.status_code == 200
    alerts = r.get_json()['alerts']
    assert alerts
    a = alerts[0]
    assert a['uid'] and a['severity'] and 'title' in a and 'status' in a
    full = client.get('/api/full-stats', base_url='http://localhost').get_json()
    assert full['detections']['rules_loaded'] >= 18
    assert full['stats']['errors'] == 0

"""Tests for v3.1 capabilities: allowlists, alert grouping, retention/WAL, roles, shutdown."""
import base64
import sqlite3
from datetime import datetime

from netmon import allowlist, auth, config, store
from netmon.alerts import AlertManager
from netmon.allowlist import Allowlist
from netmon.detections import DetectionEngine
from netmon.state import monitor_data
from netmon.store import Store


# ------------------------------------------------------------------ allowlists
def test_allowlist_matching_rules():
    al = Allowlist(cidrs=['10.0.0.0/8'], domains=['internal.test'],
                   macs=['AA:BB:CC:DD:EE:FF'], rules=['NETMON-001'])
    assert al.match_event('NETMON-001', {}) == 'rule'
    assert al.match_event('X', {'domain': 'api.internal.test'}) == 'domain'
    assert al.match_event('X', {'host': 'internal.test:8443'}) == 'domain'
    assert al.match_event('X', {'sni': 'evil-external.example'}) is None
    assert al.match_event('X', {'src': '10.1.2.3', 'dst': '10.4.5.6'}) == 'ip'
    # one internal + one external endpoint is NOT hidden
    assert al.match_event('X', {'src': '10.1.2.3', 'dst': '8.8.8.8'}) is None
    assert al.match_event('X', {'src': '10.1.2.3', 'dst': '10.4.5.6:443'}) == 'ip'
    assert al.match_event('X', {'hwsrc': 'aa:bb:cc:dd:ee:ff', 'new_mac': 'AA:BB:CC:DD:EE:FF'}) == 'mac'
    assert al.match_event('X', {'hwsrc': 'aa:bb:cc:dd:ee:ff', 'new_mac': '11:22:33:44:55:66'}) is None


def test_engine_skips_allowlisted_events(monkeypatch):
    monkeypatch.setattr(config, 'ALLOWLIST_CIDRS', ['10.0.0.0/8'])
    monkeypatch.setattr(config, 'ALLOWLIST_DOMAINS', [])
    monkeypatch.setattr(config, 'ALLOWLIST_MACS', [])
    monkeypatch.setattr(config, 'ALLOWLIST_RULES', [])
    allowlist.reset_allowlist_cache()
    try:
        eng = DetectionEngine(rules=None, rule_paths=[], cooldown=0, notify_alerts=False,
                              suppression_check=lambda *a: False)
        base = {'id': 1, 'src_ip': '10.0.0.5', 'dst_ip': '10.0.0.9', 'protocol': 'TCP',
                'details': {'dport': 21, 'sport': 5555}, 'payload_size': 0}
        assert eng.evaluate(base, now=10) == []
        assert eng.stats['allowlisted'] >= 1
        external = dict(base, dst_ip='8.8.8.8')
        alerts = eng.evaluate(external, now=11)
        assert any(a['rule_id'] == 'NETMON-005' for a in alerts)
    finally:
        allowlist.reset_allowlist_cache()


# ------------------------------------------------------------------ alert grouping
def test_memory_alert_grouping():
    with monitor_data['lock']:
        saved = list(monitor_data['alerts'])
        monitor_data['alerts'].clear()
        monitor_data['alerts'].extend([
            {'uid': 'a1', 'rule_id': 'NETMON-008', 'fingerprint': 'fp-beacon', 'title': 'Beacon',
             'severity': 'high', 'message': 'first', 'timestamp': '2026-01-01T00:00:00',
             'status': 'new', 'src': '10.0.0.5', 'dst': '1.2.3.4'},
            {'uid': 'a2', 'rule_id': 'NETMON-008', 'fingerprint': 'fp-beacon', 'title': 'Beacon',
             'severity': 'high', 'message': 'second', 'timestamp': '2026-01-01T00:05:00',
             'status': 'new', 'src': '10.0.0.5', 'dst': '1.2.3.4'},
            {'uid': 'a3', 'rule_id': 'NETMON-001', 'fingerprint': 'fp-scan', 'title': 'Scan',
             'severity': 'high', 'message': 'scan', 'timestamp': '2026-01-01T00:01:00',
             'status': 'new', 'src': '10.0.0.5', 'dst': '1.2.3.9'},
        ])
    try:
        mgr = AlertManager()
        groups = mgr.list_grouped()
        assert len(groups) == 2
        beacon = next(g for g in groups if g['group_key'] == 'fp-beacon')
        assert beacon['uid'] == 'a2' and beacon['count'] == 2
        assert beacon['first_seen'] == '2026-01-01T00:00:00' and beacon['last_seen'] == '2026-01-01T00:05:00'
        one = mgr.list_grouped(limit=1)
        assert len(one) == 1
    finally:
        with monitor_data['lock']:
            monitor_data['alerts'].clear()
            monitor_data['alerts'].extend(saved)


def test_store_alert_grouping_sql(tmp_path):
    st = Store(path=str(tmp_path / 'groups.db'))
    try:
        for i, ts in enumerate(('2026-01-01T00:00:00', '2026-01-01T00:10:00')):
            st.enqueue('alert', {
                'uid': f'g{i}', 'timestamp': ts, 'title': 'Beacon', 'type': 'Beacon',
                'severity': 'high', 'message': f'msg{i}', 'rule_id': 'NETMON-008',
                'fingerprint': 'same-fp', 'status': 'new', 'src': '10.0.0.5', 'dst': '1.2.3.4',
            })
        st.enqueue('alert', {
            'uid': 'other', 'timestamp': '2026-01-01T00:03:00', 'title': 'Scan', 'type': 'Scan',
            'severity': ' medium ', 'message': 'scan', 'rule_id': 'NETMON-001',
            'fingerprint': 'other-fp', 'status': 'new', 'src': '10.0.0.5', 'dst': '1.2.3.9',
        })
        st.flush()
        groups = st.list_alert_groups()
        assert len(groups) == 2
        beacon = next(g for g in groups if g['group_key'] == 'same-fp')
        assert beacon['count'] == 2 and beacon['uid'] == 'g1'
        assert beacon['first_seen'] == '2026-01-01T00:00:00'
        assert beacon['last_seen'] == '2026-01-01T00:10:00'
    finally:
        st.close()


# ------------------------------------------------------------------ retention / WAL / shutdown
def test_store_wal_and_prune(tmp_path):
    path = tmp_path / 'retention.db'
    st = Store(path=str(path))
    try:
        mode = st.db.execute('PRAGMA journal_mode').fetchone()[0].lower()
        assert mode == 'wal'
        st.enqueue('dns', ('2020-01-01T00:00:00', '10.0.0.1', 'old.example'))
        st.enqueue('dns', ('2026-01-01T00:00:00', '10.0.0.1', 'new.example'))
        st.enqueue('alert', {
            'uid': 'oldalert', 'timestamp': '2020-01-01T00:00:00', 'title': 'Old', 'type': 'Old',
            'severity': 'low', 'message': 'old', 'rule_id': 'R', 'status': 'new', 'src': '1.1.1.1',
            'dst': '2.2.2.2', 'fingerprint': 'old',
        })
        st.flush()
        removed = st.prune(retention_days=30, now=datetime(2026, 1, 10).timestamp())
        assert removed['dns'] >= 1 and removed['alerts'] == 1
        rows = st.search('dns', '', limit=50)
        assert [r['domain'] for r in rows] == ['new.example']
        assert st.prune(retention_days=0) == {}
    finally:
        st.close()


def test_store_shutdown_flushes_and_closes(tmp_path, monkeypatch):
    path = tmp_path / 'shutdown.db'
    st = Store(path=str(path))
    monkeypatch.setattr(store, 'store', st)
    st.enqueue('dns', ('2026-01-01T00:00:00', '10.0.0.1', 'flushed.example'))
    store.shutdown()
    assert store.store is None and st.closed is True
    con = sqlite3.connect(path)
    try:
        rows = con.execute('SELECT domain FROM dns').fetchall()
    finally:
        con.close()
    assert ('flushed.example',) in rows


# ------------------------------------------------------------------ roles
def _basic(user, pw):
    return {'Authorization': 'Basic ' + base64.b64encode(f'{user}:{pw}'.encode()).decode()}


def test_alert_grouping_api_and_config_exposes_allowlist():
    from netmon import web
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    with monitor_data['lock']:
        saved_alerts = list(monitor_data['alerts'])
        monitor_data['alerts'].clear()
        for i in range(2):
            monitor_data['alerts'].append({
                'uid': f'grp{i}', 'rule_id': 'R-GRP', 'fingerprint': 'grp-fp', 'title': 'Grouped',
                'severity': 'high', 'message': 'm', 'timestamp': f'2026-01-01T00:0{i}:00',
                'status': 'new', 'src': '10.0.0.1', 'dst': '10.0.0.2',
            })
    try:
        c = web.app.test_client()
        r = c.get('/api/alerts?grouped=1&rule_id=R-GRP', base_url='http://localhost')
        d = r.get_json()
        assert r.status_code == 200 and d['grouped'] is True
        group = next(a for a in d['alerts'] if a.get('group_key') == 'grp-fp')
        assert group['count'] == 2 and group['first_seen'] == '2026-01-01T00:00:00'
        cfg = c.get('/api/config', base_url='http://localhost').get_json()
        assert 'allowlist' in cfg and 'retention_days' in cfg
    finally:
        with monitor_data['lock']:
            monitor_data['alerts'].clear()
            monitor_data['alerts'].extend(saved_alerts)
        web.AUTH.clear()
        web.AUTH.update(saved)


def test_viewer_token_is_read_only_and_cannot_manage_tokens():
    from netmon import web
    saved = dict(web.AUTH)
    web.configure_auth('0.0.0.0', password='s3cret-role-test')
    c = web.app.test_client()
    viewer = auth.create_api_token('readonly', role='viewer')
    admin = auth.create_api_token('full', role='admin')
    try:
        vh = {'Authorization': f"Bearer {viewer['token']}"}
        ah = {'Authorization': f"Bearer {admin['token']}"}
        assert c.get('/api/config', base_url='http://localhost', headers=vh).status_code == 200
        assert c.get('/api/alerts', base_url='http://localhost', headers=vh).status_code == 200
        assert c.post('/api/capture/pause', base_url='http://localhost', headers=vh).status_code == 403
        assert c.get('/api/tokens', base_url='http://localhost', headers=vh).status_code == 403
        assert c.post('/api/chat', base_url='http://localhost', headers=vh,
                      json={'messages': [{'role': 'user', 'content': 'hi'}]}).status_code == 403
        assert c.get('/api/session', base_url='http://localhost', headers=vh).get_json()['role'] == 'viewer'
        assert c.get('/api/config', base_url='http://localhost', headers=ah).status_code == 200
        assert c.get('/api/tokens', base_url='http://localhost', headers=ah).status_code == 200
        r = c.post('/api/tokens', base_url='http://localhost', headers=_basic('admin', 's3cret-role-test'),
                   json={'label': 'dashboard-viewer', 'role': 'viewer'})
        assert r.status_code == 201 and r.get_json()['role'] == 'viewer'
        bad = c.post('/api/tokens', base_url='http://localhost', headers=_basic('admin', 's3cret-role-test'),
                     json={'label': 'bad', 'role': 'root'})
        assert bad.status_code == 400
        auth.revoke_api_token(r.get_json()['id'])
    finally:
        auth.revoke_api_token(viewer['id'])
        auth.revoke_api_token(admin['id'])
        web.AUTH.clear()
        web.AUTH.update(saved)
        web.configure_auth('127.0.0.1')

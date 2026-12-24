"""Tests for granular RBAC, central route permissions and scoped/expiring API tokens."""
import base64
from datetime import datetime, timedelta, timezone

import pytest

from netmon import auth, roles, web


@pytest.fixture(autouse=True)
def _restore_auth(monkeypatch):
    saved = dict(web.AUTH)
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password='rbac-admin-password-123', no_auth=False)
    web.app.config['TESTING'] = True
    yield
    web.AUTH.clear()
    web.AUTH.update(saved)
    web.capture.set_paused(False)


def _bearer(record):
    return {'Authorization': f"Bearer {record['token']}"}


def _basic(user, password):
    raw = base64.b64encode(f'{user}:{password}'.encode()).decode()
    return {'Authorization': 'Basic ' + raw}


def test_every_route_has_an_explicit_permission_for_each_method():
    for rule in web.app.url_map.iter_rules():
        if rule.endpoint == 'static' or rule.endpoint in roles.PUBLIC_ENDPOINTS:
            continue
        assert rule.endpoint in roles.ENDPOINT_PERMISSIONS, f'missing permission mapping for {rule.endpoint} {rule.rule}'
        for method in (rule.methods or set()) - {'HEAD', 'OPTIONS'}:
            required = roles.required_permissions(rule.endpoint, method)
            assert required, f'no permission for {rule.endpoint} {method}'
            assert required.issubset(roles.PERMISSIONS), f'unknown permission for {rule.endpoint} {method}: {required}'
    assert roles.required_permissions('does-not-exist', 'GET') == frozenset()
    assert roles.required_permissions('healthz', 'GET') is None


def test_role_matrix_separation_of_duties():
    assert roles.permissions_for_role('owner') == roles.ALL_PERMISSIONS
    assert roles.permissions_for_role('admin') == roles.ALL_PERMISSIONS
    viewer = roles.permissions_for_role('viewer')
    assert 'raw:read' not in viewer and 'cases:read' not in viewer
    assert 'audit:read' not in viewer and 'tokens:read' not in viewer
    assert all(p.endswith((':view', ':read')) for p in viewer)
    analyst = roles.permissions_for_role('analyst')
    assert {'raw:read', 'workbench:use', 'cases:write', 'alerts:write', 'ai:use'} <= analyst
    assert 'response:execute' not in analyst and 'tokens:write' not in analyst and 'audit:read' not in analyst
    assert 'response:execute' in roles.permissions_for_role('responder')
    sec = roles.permissions_for_role('security_admin')
    assert {'raw:read', 'audit:export', 'tokens:read', 'capture:manage', 'response:execute'} <= sec
    assert 'tokens:write' not in sec
    auditor = roles.permissions_for_role('auditor')
    assert {'audit:read', 'audit:verify', 'audit:export', 'cases:read', 'cases:export', 'tokens:read'} <= auditor
    assert 'raw:read' not in auditor and 'cases:write' not in auditor
    integration = roles.permissions_for_role('integration')
    assert {'ingest:write', 'telemetry:read', 'alerts:read'} <= integration
    assert 'raw:read' not in integration and 'response:execute' not in integration
    with pytest.raises(ValueError):
        roles.normalize_role('root')
    assert roles.resolve_permissions('viewer', ['telemetry:read', 'alerts:read']) == {'telemetry:read', 'alerts:read'}
    assert roles.resolve_permissions('bogus') == frozenset()


def test_system_roles_enforced_by_central_route_guard():
    c = web.app.test_client()
    base = 'http://localhost'
    created = {}
    try:
        for role in roles.VALID_ROLES:
            created[role] = auth.create_api_token(f'rbac-{role}', role=role, expires_in_days=1)
        h = {role: _bearer(rec) for role, rec in created.items()}

        # Sanitized read access.
        assert c.get('/api/config', base_url=base, headers=h['viewer']).status_code == 200
        assert c.get('/api/full-stats', base_url=base, headers=h['viewer']).status_code == 200
        assert c.get('/api/alerts', base_url=base, headers=h['viewer']).status_code == 200

        # Token metadata: auditors/security_admin/admin read; viewer/analyst/integration denied.
        assert c.get('/api/tokens', base_url=base, headers=h['viewer']).status_code == 403
        assert c.get('/api/tokens', base_url=base, headers=h['analyst']).status_code == 403
        assert c.get('/api/tokens', base_url=base, headers=h['integration']).status_code == 403
        assert c.get('/api/tokens', base_url=base, headers=h['auditor']).status_code == 200
        assert c.get('/api/tokens', base_url=base, headers=h['security_admin']).status_code == 200
        assert c.get('/api/tokens', base_url=base, headers=h['admin']).status_code == 200

        # Raw packet routes: analyst/responder/security_admin/admin pass permission (404 missing packet),
        # viewer/auditor/integration are denied.
        for role in ('analyst', 'responder', 'security_admin', 'admin', 'owner'):
            assert c.get('/api/packet/999999', base_url=base, headers=h[role]).status_code == 404
        for role in ('viewer', 'auditor', 'integration'):
            assert c.get('/api/packet/999999', base_url=base, headers=h[role]).status_code == 403

        # Cases/audit separation.
        assert c.get('/api/cases', base_url=base, headers=h['viewer']).status_code == 403
        assert c.get('/api/cases', base_url=base, headers=h['analyst']).status_code == 200
        assert c.get('/api/cases', base_url=base, headers=h['auditor']).status_code == 200
        assert c.get('/api/audit-log', base_url=base, headers=h['analyst']).status_code == 403
        assert c.get('/api/audit-log', base_url=base, headers=h['auditor']).status_code == 200
        assert c.get('/api/audit-log', base_url=base, headers=h['security_admin']).status_code == 200
        assert c.get('/api/workbench/sessions', base_url=base, headers=h['viewer']).status_code == 403
        assert c.get('/api/workbench/sessions', base_url=base, headers=h['analyst']).status_code == 200

        # Capture control is not available to read-only analyst/viewer, but security_admin/admin can.
        assert c.post('/api/capture/pause', base_url=base, headers=h['viewer']).status_code == 403
        assert c.post('/api/capture/pause', base_url=base, headers=h['analyst']).status_code == 403
        assert c.post('/api/capture/pause', base_url=base, headers=h['security_admin']).status_code == 200
        assert c.post('/api/capture/resume', base_url=base, headers=h['admin']).status_code == 200

        # Response execution permission: responder reaches validation (400), analyst/viewer denied (403).
        assert c.post('/api/respond/block', base_url=base, headers=h['responder'],
                      json={'ip': 'not-an-ip'}).status_code == 400
        assert c.post('/api/respond/block', base_url=base, headers=h['analyst'],
                      json={'ip': 'not-an-ip'}).status_code == 403
        assert c.post('/api/respond/block', base_url=base, headers=h['viewer'],
                      json={'ip': 'not-an-ip'}).status_code == 403

        # Integration can ingest but not issue tokens/read audit.
        assert c.post('/api/ingest/eve?format=eve', base_url=base, headers=h['integration'],
                      json=[]).status_code == 200
        assert c.post('/api/ingest/eve?format=eve', base_url=base, headers=h['viewer'],
                      json=[]).status_code == 403

        # Only admin/owner can issue tokens; security_admin is intentionally separated.
        token_body = {'label': 'created-by-admin', 'role': 'viewer', 'expires_in_days': 7}
        assert c.post('/api/tokens', base_url=base, headers=h['security_admin'], json=token_body).status_code == 403
        resp = c.post('/api/tokens', base_url=base, headers=h['admin'], json=token_body)
        assert resp.status_code == 201
        created['created-by-admin'] = resp.get_json()
        cfg = c.get('/api/config', base_url=base, headers=h['viewer']).get_json()
        assert set(cfg['auth']['roles']) == set(roles.VALID_ROLES)
        assert 'security_admin' in cfg['auth']['role_labels']
    finally:
        for rec in created.values():
            try:
                auth.revoke_api_token(rec['id'])
            except Exception:
                pass


def test_scoped_and_expiring_api_tokens():
    c = web.app.test_client()
    base = 'http://localhost'
    created = []
    try:
        scoped = auth.create_api_token('scoped-analyst', role='analyst', scopes=['telemetry:read'])
        created.append(scoped)
        hdr = _bearer(scoped)
        assert scoped['scopes'] == ['telemetry:read']
        assert c.get('/api/full-stats', base_url=base, headers=hdr).status_code == 200
        assert c.get('/api/alerts', base_url=base, headers=hdr).status_code == 403
        assert c.get('/api/packet/999999', base_url=base, headers=hdr).status_code == 403
        assert c.get('/api/config', base_url=base, headers=hdr).status_code == 403

        narrow_admin = auth.create_api_token('narrow-admin', role='admin', scopes=['alerts:read'])
        created.append(narrow_admin)
        assert c.get('/api/alerts', base_url=base, headers=_bearer(narrow_admin)).status_code == 200
        assert c.get('/api/config', base_url=base, headers=_bearer(narrow_admin)).status_code == 403

        with pytest.raises(ValueError):
            auth.create_api_token('bad-role', role='root')
        with pytest.raises(ValueError):
            auth.create_api_token('bad-scope', role='admin', scopes=['does:not-exist'])
        with pytest.raises(ValueError):
            auth.create_api_token('outside-role', role='viewer', scopes=['raw:read'])
        with pytest.raises(ValueError):
            auth.create_api_token('empty-scope', role='admin', scopes=[])
        with pytest.raises(ValueError):
            auth.create_api_token('bad-expiry', role='admin', expires_in_days=0)
        with pytest.raises(ValueError):
            auth.create_api_token('too-long', role='admin', expires_in_days=5000)

        # API validation and creation with scopes/expiry.
        admin_hdr = _basic('admin', 'rbac-admin-password-123')
        assert c.post('/api/tokens', base_url=base, headers=admin_hdr,
                      json={'label': 'bad', 'role': 'root'}).status_code == 400
        assert c.post('/api/tokens', base_url=base, headers=admin_hdr,
                      json={'label': 'bad', 'role': 'viewer', 'scopes': ['raw:read']}).status_code == 400
        assert c.post('/api/tokens', base_url=base, headers=admin_hdr,
                      json={'label': 'bad', 'role': 'admin', 'scopes': ['nope:nope']}).status_code == 400
        assert c.post('/api/tokens', base_url=base, headers=admin_hdr,
                      json={'label': 'bad', 'role': 'admin', 'expires_in_days': -1}).status_code == 400
        r = c.post('/api/tokens', base_url=base, headers=admin_hdr,
                   json={'label': 'scoped-api', 'role': 'analyst',
                         'scopes': 'alerts:read,telemetry:read', 'expires_in_days': 7})
        assert r.status_code == 201, r.get_data(as_text=True)
        rec = r.get_json()
        created.append(rec)
        assert rec['scopes'] == ['alerts:read', 'telemetry:read'] and rec['expires_at']
        listed = c.get('/api/tokens', base_url=base, headers=admin_hdr).get_json()
        item = next(t for t in listed if t['id'] == rec['id'])
        assert item['scopes'] == ['alerts:read', 'telemetry:read'] and item['expired'] is False
        assert 'token' not in item
    finally:
        for rec in created:
            try:
                auth.revoke_api_token(rec['id'])
            except Exception:
                pass


def test_expired_api_token_is_rejected(monkeypatch):
    now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(auth, '_utcnow', lambda: now)
    rec = auth.create_api_token('expiring', role='viewer', expires_in_days=1)
    try:
        assert auth.verify_api_token(rec['token'])['id'] == rec['id']
        listed = auth.list_api_tokens()
        assert next(t for t in listed if t['id'] == rec['id'])['expired'] is False
        monkeypatch.setattr(auth, '_utcnow', lambda: now + timedelta(days=2))
        assert auth.verify_api_token(rec['token']) is None
        assert next(t for t in auth.list_api_tokens() if t['id'] == rec['id'])['expired'] is True
        c = web.app.test_client()
        assert c.get('/api/config', base_url='http://localhost',
                     headers=_bearer(rec)).status_code == 401
    finally:
        auth.revoke_api_token(rec['id'])

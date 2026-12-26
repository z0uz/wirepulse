"""Regression tests for internet-facing production hardening."""
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netmon import config, production, proxy, web

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _restore_web_state(monkeypatch):
    original_auth = dict(web.AUTH)
    monkeypatch.setattr(config, 'PRODUCTION', False)
    monkeypatch.setattr(config, 'ALLOWED_HOSTS', [])
    monkeypatch.setattr(config, 'TRUSTED_PROXIES', [])
    monkeypatch.setattr(config, 'REQUIRE_HTTPS', False)
    monkeypatch.setattr(config, 'METRICS_PUBLIC', False)
    monkeypatch.setattr(config, 'NO_AUTH', False)
    web.app.config['TESTING'] = True
    auth = sys.modules['netmon.auth']
    auth.login_throttle._failures.clear()
    yield
    web.AUTH.clear()
    web.AUTH.update(original_auth)
    auth.login_throttle._failures.clear()


def _valid_prod_cfg(**overrides):
    data = dict(
        PRODUCTION=True, NO_AUTH=False, METRICS_PUBLIC=False, REQUIRE_HTTPS=True,
        PASSWORD_HASH='pbkdf2:sha256:260000$salt$' + 'a' * 64, PASSWORD='',
        SECRET_KEY='s' * 48, ALLOWED_HOSTS=['wirepulse.example.com'],
        TRUSTED_PROXIES=['127.0.0.1', '::1'], TLS_CERT='', TLS_KEY='',
        HOST='127.0.0.1',
    )
    data.update(overrides)
    return SimpleNamespace(**data)


def test_resolve_client_only_trusts_configured_proxy_peers():
    # Untrusted direct client cannot spoof forwarded IP or HTTPS scheme.
    assert proxy.resolve_client('203.0.113.9', '198.51.100.7', 'https', trusted=['127.0.0.1']) == ('203.0.113.9', None)
    # Rightmost untrusted hop wins; forged leftmost XFF entries are ignored.
    assert proxy.resolve_client('127.0.0.1', '1.1.1.1, 198.51.100.7', 'https',
                                trusted=['127.0.0.1', '::1']) == ('198.51.100.7', 'https')
    # Multi-hop trusted proxy chain resolves to the real client.
    assert proxy.resolve_client('127.0.0.1', '198.51.100.7, 10.0.0.2', 'http',
                                trusted=['127.0.0.1', '10.0.0.2']) == ('198.51.100.7', 'http')
    # Invalid scheme tokens are ignored.
    assert proxy.resolve_client('127.0.0.1', '198.51.100.7', 'javascript',
                                trusted=['127.0.0.1']) == ('198.51.100.7', None)


def test_allowed_hosts_enforced_and_wildcard_supported(monkeypatch):
    monkeypatch.setattr(config, 'PRODUCTION', True)
    monkeypatch.setattr(config, 'ALLOWED_HOSTS', ['wirepulse.example.com', '*.internal.example.com'])
    client = web.app.test_client()
    assert client.get('/healthz', base_url='http://wirepulse.example.com').status_code == 200
    assert client.get('/healthz', base_url='http://node1.internal.example.com').status_code == 200
    assert client.get('/healthz', base_url='http://internal.example.com').status_code == 400
    assert client.get('/healthz', base_url='http://evil.example.com').status_code == 400
    # Loopback Host is only accepted for a loopback peer (health checks),
    # never when forwarded from a real external client.
    assert client.get('/healthz', base_url='http://127.0.0.1:9000',
                      environ_base={'REMOTE_ADDR': '127.0.0.1'}).status_code == 200
    monkeypatch.setattr(config, 'TRUSTED_PROXIES', ['127.0.0.1'])
    r = client.get('/healthz', base_url='http://127.0.0.1:9000',
                   headers={'X-Forwarded-For': '203.0.113.5', 'X-Forwarded-Proto': 'https'},
                   environ_base={'REMOTE_ADDR': '127.0.0.1'})
    assert r.status_code == 400
    # Empty allowlist in production fails closed.
    monkeypatch.setattr(config, 'ALLOWED_HOSTS', [])
    monkeypatch.setattr(config, 'TRUSTED_PROXIES', [])
    assert client.get('/healthz', base_url='http://127.0.0.1:9000',
                      environ_base={'REMOTE_ADDR': '127.0.0.1'}).status_code == 400


def test_https_enforcement_redirects_reads_and_blocks_plaintext_writes(monkeypatch):
    monkeypatch.setattr(config, 'REQUIRE_HTTPS', True)
    monkeypatch.setattr(config, 'ALLOWED_HOSTS', ['wirepulse.example.com'])
    web.configure_auth('127.0.0.1', password='test-admin-password-1234', no_auth=False)
    client = web.app.test_client()
    # /healthz stays available over plaintext for local container/LB probes.
    assert client.get('/healthz', base_url='http://wirepulse.example.com').status_code == 200
    r = client.get('/login?next=/alerts', base_url='http://wirepulse.example.com')
    assert r.status_code == 308
    assert r.headers['Location'] == 'https://wirepulse.example.com/login?next=/alerts'
    r = client.post('/login', base_url='http://wirepulse.example.com',
                    json={'username': 'admin', 'password': 'x'})
    assert r.status_code == 403
    assert b'HTTPS required' in r.data
    r = client.post('/api/fleet/heartbeat', base_url='http://wirepulse.example.com', json={})
    assert r.status_code == 403
    assert r.get_json()['error'] == 'HTTPS required'
    # Spoofed X-Forwarded-Proto from an untrusted direct peer is ignored.
    r = client.get('/', base_url='http://wirepulse.example.com',
                   headers={'X-Forwarded-Proto': 'https'},
                   environ_base={'REMOTE_ADDR': '203.0.113.9'})
    assert r.status_code == 308
    # Behind a trusted proxy, X-Forwarded-Proto=https enables Secure/HSTS behavior.
    monkeypatch.setattr(config, 'TRUSTED_PROXIES', ['127.0.0.1'])
    r = client.get('/healthz', base_url='http://wirepulse.example.com',
                   headers={'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.9'},
                   environ_base={'REMOTE_ADDR': '127.0.0.1'})
    assert r.status_code == 200
    assert 'max-age=31536000' in r.headers['Strict-Transport-Security']
    r = client.get('/', base_url='http://wirepulse.example.com',
                   headers={'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.9'},
                   environ_base={'REMOTE_ADDR': '127.0.0.1'})
    assert r.status_code == 302
    assert r.headers['Location'].endswith('/login?next=/')


def test_trusted_proxy_gives_secure_cookie_and_per_client_login_lockout(monkeypatch):
    monkeypatch.setattr(config, 'ALLOWED_HOSTS', ['wirepulse.example.com'])
    monkeypatch.setattr(config, 'REQUIRE_HTTPS', True)
    monkeypatch.setattr(config, 'TRUSTED_PROXIES', ['127.0.0.1'])
    monkeypatch.setattr(config, 'LOGIN_MAX_FAILURES', 2)
    web.configure_auth('127.0.0.1', password='correct-horse-battery-staple', no_auth=False)
    client = web.app.test_client()
    base = 'http://wirepulse.example.com'
    peer = {'REMOTE_ADDR': '127.0.0.1'}

    def login(client_ip, password):
        return client.post('/login', base_url=base, json={'username': web.AUTH['user'], 'password': password},
                           headers={'X-Forwarded-Proto': 'https', 'X-Forwarded-For': client_ip},
                           environ_base=peer)

    r = login('198.51.100.10', 'correct-horse-battery-staple')
    assert r.status_code == 200
    cookie = r.headers.get('Set-Cookie', '')
    assert 'Secure' in cookie and 'HttpOnly' in cookie and 'SameSite=Lax' in cookie

    assert login('198.51.100.20', 'wrong-1').status_code == 401
    assert login('198.51.100.20', 'wrong-2').status_code == 401
    # The offending client is locked even with the right password...
    assert login('198.51.100.20', 'correct-horse-battery-staple').status_code == 429
    # ...while a different real client IP behind the same proxy is unaffected.
    assert login('198.51.100.21', 'correct-horse-battery-staple').status_code == 200


def _prod_errors(**overrides):
    return production.validate_production(_valid_prod_cfg(**overrides), env={})


def test_production_validation_accepts_hardened_proxy_configuration():
    assert _prod_errors() == []


@pytest.mark.parametrize('overrides,needle', [
    ({'PRODUCTION': False}, 'NETMON_ENV=production'),
    ({'NO_AUTH': True}, 'authentication must be enabled'),
    ({'METRICS_PUBLIC': True}, 'NETMON_METRICS_PUBLIC'),
    ({'REQUIRE_HTTPS': False}, 'NETMON_REQUIRE_HTTPS'),
    ({'PASSWORD_HASH': '', 'PASSWORD': ''}, 'NETMON_PASSWORD_HASH'),
    ({'PASSWORD_HASH': '', 'PASSWORD': 'change-me'}, 'weak or a placeholder'),
    ({'PASSWORD_HASH': '', 'PASSWORD': 'short'}, 'weak or a placeholder'),
    ({'PASSWORD_HASH': 'not-a-hash'}, 'valid Werkzeug'),
    ({'SECRET_KEY': ''}, 'NETMON_SECRET_KEY'),
    ({'SECRET_KEY': 'too-short'}, 'NETMON_SECRET_KEY'),
    ({'ALLOWED_HOSTS': []}, 'NETMON_ALLOWED_HOSTS'),
    ({'ALLOWED_HOSTS': ['*']}, 'bare wildcard'),
    ({'TRUSTED_PROXIES': ['not-an-ip']}, 'invalid IP/CIDR'),
    ({'TRUSTED_PROXIES': ['0.0.0.0/0']}, 'too broad'),
    ({'TRUSTED_PROXIES': ['::/0']}, 'too broad'),
    ({'TRUSTED_PROXIES': [], 'TLS_CERT': '', 'TLS_KEY': ''}, 'TLS reverse proxy'),
    ({'HOST': '0.0.0.0'}, 'loopback'),
    ({'TLS_CERT': '/nonexistent/cert.pem', 'TLS_KEY': '/nonexistent/key.pem'}, 'file not found'),
    ({'TLS_CERT': '/nonexistent/cert.pem', 'TLS_KEY': ''}, 'must be set together'),
])
def test_production_validation_rejects_unsafe_settings(overrides, needle):
    errors = _prod_errors(**overrides)
    assert any(needle in error for error in errors), errors


def test_production_validation_native_tls_and_demo_rejection(tmp_path):
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    cert.write_text('dummy')
    key.write_text('dummy')
    assert production.validate_production(
        _valid_prod_cfg(TLS_CERT=str(cert), TLS_KEY=str(key), TRUSTED_PROXIES=[], HOST='0.0.0.0'), env={}) == []
    errors = production.validate_production(_valid_prod_cfg(), env={'NETMON_DEMO_MODE': '1'})
    assert any('demo mode' in error for error in errors)
    # Strong plaintext password is accepted when no hash is configured.
    assert production.validate_production(
        _valid_prod_cfg(PASSWORD_HASH='', PASSWORD='a-long-random-password'), env={}) == []


def test_check_production_cli_exits_without_starting_capture():
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('NETMON_', 'OLLAMA_', 'SMTP_', 'MONITOR_', 'PCAP_')):
            env.pop(key, None)
    env.update({
        'NETMON_ENV': 'production',
        'NETMON_ALLOWED_HOSTS': 'wirepulse.example.com',
        'NETMON_PASSWORD_HASH': 'pbkdf2:sha256:260000$salt$' + 'a' * 64,
        'NETMON_SECRET_KEY': 's' * 48,
        'NETMON_TRUSTED_PROXIES': '127.0.0.1,::1',
        'NETMON_HOST': '127.0.0.1',
        'NETMON_REQUIRE_HTTPS': '1',
        'NETMON_METRICS_PUBLIC': '0',
    })
    ok = subprocess.run([sys.executable, 'advanced_packet_monitor.py', '--check-production'],
                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
    assert ok.returncode == 0, ok.stderr
    assert 'Production configuration OK' in ok.stdout
    bad_env = dict(env)
    bad_env['NETMON_ALLOWED_HOSTS'] = ''
    bad_env['NETMON_PASSWORD_HASH'] = ''
    bad = subprocess.run([sys.executable, 'advanced_packet_monitor.py', '--check-production'],
                         cwd=ROOT, env=bad_env, capture_output=True, text=True, timeout=90)
    assert bad.returncode != 0
    assert 'Production configuration is NOT ready' in bad.stderr

def test_cli_env_file_preserves_dollar_in_hash_without_shell_expansion(tmp_path):
    env_file = tmp_path / '.env.production'
    env_file.write_text(
        'NETMON_ENV=production\n'
        'NETMON_ALLOWED_HOSTS=wirepulse.example.com\n'
        'NETMON_PASSWORD_HASH=pbkdf2:sha256:260000$salt$' + 'a' * 64 + '\n'
        'NETMON_SECRET_KEY=' + 's' * 48 + '\n'
        'NETMON_TRUSTED_PROXIES=127.0.0.1,::1\n'
        'NETMON_HOST=127.0.0.1\n'
        'NETMON_REQUIRE_HTTPS=1\n'
        'NETMON_METRICS_PUBLIC=0\n',
        encoding='utf-8',
    )
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('NETMON_', 'OLLAMA_', 'SMTP_', 'MONITOR_', 'PCAP_')):
            env.pop(key, None)
    r = subprocess.run(
        [sys.executable, 'advanced_packet_monitor.py', '--env-file', str(env_file), '--check-production'],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=90,
    )
    assert r.returncode == 0, r.stderr
    assert 'Production configuration OK' in r.stdout

def test_waitress_serve_preserves_forwarded_headers_for_app_trust_check(monkeypatch):
    import types
    from netmon import cli
    calls = {}

    def fake_serve(_app, **kwargs):
        calls.update(kwargs)

    fake_waitress = types.SimpleNamespace(serve=fake_serve)
    monkeypatch.setitem(sys.modules, 'waitress', fake_waitress)
    monkeypatch.setattr(cli, '_shutdown_runtime', lambda: None)
    cli.serve('127.0.0.1', 9000, server='waitress')
    assert calls['host'] == '127.0.0.1' and calls['port'] == 9000
    assert calls['clear_untrusted_proxy_headers'] is False

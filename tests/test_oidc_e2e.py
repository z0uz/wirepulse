"""End-to-end OIDC flow against a local self-signed HTTPS mock IdP (discovery, token, JWKS)."""
import ipaddress
import json
import ssl
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from conftest import oidc_jwks, sign_oidc_token
from netmon import oidc


def _make_cert(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / 'idp.crt'
    key_path = tmp_path / 'idp.key'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return cert_path, key_path


def test_oidc_full_https_flow_with_mock_idp(tmp_path, monkeypatch):
    cert_path, key_path = _make_cert(tmp_path)
    jwks = oidc_jwks()
    state = {'nonce': '', 'token': ''}

    class Handler(BaseHTTPRequestHandler):
        def _json(self, code, payload):
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            base = f'https://127.0.0.1:{self.server.server_address[1]}'
            if self.path == '/.well-known/openid-configuration':
                self._json(200, {
                    'authorization_endpoint': base + '/authorize',
                    'token_endpoint': base + '/token',
                    'jwks_uri': base + '/jwks',
                })
            elif self.path == '/jwks':
                self._json(200, jwks)
            else:
                self._json(404, {'error': 'not found'})

        def do_POST(self):
            length = int(self.headers.get('Content-Length') or 0)
            self.rfile.read(length)
            if self.path == '/token':
                self._json(200, {'id_token': state['token']})
            else:
                self._json(404, {'error': 'not found'})

        def log_message(self, *_args):
            pass

    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        monkeypatch.setenv('SSL_CERT_FILE', str(cert_path))
        tls_ctx = ssl.create_default_context(cafile=str(cert_path))
        monkeypatch.setattr(urllib.request, '_opener',
                            urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_ctx)))
        monkeypatch.setenv('NETMON_OIDC_ISSUER', f'https://127.0.0.1:{port}')
        monkeypatch.setenv('NETMON_OIDC_CLIENT_ID', 'e2e-client')
        monkeypatch.delenv('NETMON_OIDC_ADMIN_GROUP', raising=False)
        client = oidc.OIDCClient(state_path='')
        url, oidc_state = client.start_login(f'https://127.0.0.1:{port}/callback')
        nonce = client._pending[oidc_state]['nonce']
        state['token'] = sign_oidc_token({
            'iss': f'https://127.0.0.1:{port}', 'aud': 'e2e-client', 'sub': 'e2e-subject',
            'nonce': nonce, 'exp': int(time.time()) + 300,
        })
        info = client.complete_login('auth-code', oidc_state)
        assert info['subject'] == 'e2e-subject' and info['role'] == 'viewer'
    finally:
        srv.shutdown()
        srv.server_close()

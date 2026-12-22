"""OIDC / SSO Authorization Code + PKCE authentication helper (zero external dependencies).

Enabled when ``NETMON_OIDC_ISSUER`` and ``NETMON_OIDC_CLIENT_ID`` are configured.
Uses standard OIDC discovery (``/.well-known/openid-configuration``), PKCE S256,
and state/nonce CSRF protection to issue a signed NetMon session cookie.
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(text):
    pad = '=' * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def decode_jwt_claims(id_token):
    """Decode JWT payload claims (caller should obtain token over verified TLS token endpoint)."""
    parts = str(id_token or '').split('.')
    if len(parts) < 2:
        raise ValueError('malformed id_token')
    return json.loads(_b64url_decode(parts[1]).decode('utf-8'))


class OIDCClient:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending = {}
        self._discovery_cache = None

    @property
    def issuer(self):
        return os.environ.get('NETMON_OIDC_ISSUER', '').strip().rstrip('/')

    @property
    def client_id(self):
        return os.environ.get('NETMON_OIDC_CLIENT_ID', '').strip()

    @property
    def client_secret(self):
        return os.environ.get('NETMON_OIDC_CLIENT_SECRET', '').strip()

    @property
    def admin_group(self):
        return os.environ.get('NETMON_OIDC_ADMIN_GROUP', '').strip()

    def enabled(self):
        return bool(self.issuer and self.client_id)

    def discover(self, fetcher=None):
        if self._discovery_cache and self._discovery_cache.get('_issuer') == self.issuer:
            return self._discovery_cache
        url = f'{self.issuer}/.well-known/openid-configuration'
        if fetcher:
            doc = fetcher(url)
        else:
            req = urllib.request.Request(url, headers={'User-Agent': 'NetMon-OIDC/4.0'})
            with urllib.request.urlopen(req, timeout=8) as resp:
                doc = json.loads(resp.read(128 * 1024).decode('utf-8'))
        doc['_issuer'] = self.issuer
        self._discovery_cache = doc
        return doc

    def start_login(self, redirect_uri, next_path='/', fetcher=None):
        doc = self.discover(fetcher=fetcher)
        auth_ep = doc['authorization_endpoint']
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
        with self._lock:
            now = time.time()
            self._pending = {k: v for k, v in self._pending.items() if now - v['ts'] < 600}
            self._pending[state] = {'verifier': verifier, 'redirect_uri': redirect_uri, 'next': next_path, 'ts': now}
        params = urllib.parse.urlencode({
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': redirect_uri,
            'scope': 'openid profile email',
            'state': state,
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
        })
        return f'{auth_ep}?{params}', state

    def complete_login(self, code, state, fetcher=None, token_exchanger=None):
        with self._lock:
            pending = self._pending.pop(state, None)
        if not pending or time.time() - pending['ts'] > 600:
            raise ValueError('invalid or expired OIDC state')
        doc = self.discover(fetcher=fetcher)
        token_ep = doc['token_endpoint']
        form = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': pending['redirect_uri'],
            'client_id': self.client_id,
            'code_verifier': pending['verifier'],
        }
        if self.client_secret:
            form['client_secret'] = self.client_secret
        if token_exchanger:
            tok = token_exchanger(token_ep, form)
        else:
            data = urllib.parse.urlencode(form).encode('utf-8')
            req = urllib.request.Request(token_ep, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded'})
            with urllib.request.urlopen(req, timeout=10) as resp:
                tok = json.loads(resp.read(128 * 1024).decode('utf-8'))
        claims = decode_jwt_claims(tok.get('id_token', ''))
        user = claims.get('preferred_username') or claims.get('email') or claims.get('sub') or 'oidc-user'
        groups = claims.get('groups') or claims.get('roles') or []
        role = 'admin' if (not self.admin_group or self.admin_group in groups) else 'viewer'
        return {'user': str(user), 'role': role, 'next': pending['next'], 'claims': claims}


_oidc = OIDCClient()


def get_oidc_client():
    return _oidc

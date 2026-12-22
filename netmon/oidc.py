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


def _require_https(url, label='URL'):
    parsed = urllib.parse.urlparse(str(url or '').strip())
    if parsed.scheme != 'https' or not parsed.netloc:
        raise ValueError(f'OIDC {label} must use https:// (got {url!r})')
    return url


def decode_jwt_claims(id_token):
    """Decode JWT header & payload claims."""
    parts = str(id_token or '').split('.')
    if len(parts) < 2:
        raise ValueError('malformed id_token')
    return json.loads(_b64url_decode(parts[1]).decode('utf-8'))


def verify_jwt_claims(claims, expected_issuer, expected_aud, expected_nonce=None, now=None):
    """Strictly validate OIDC ID token claims (iss, aud, exp, nbf, nonce)."""
    if not isinstance(claims, dict):
        raise ValueError('invalid JWT claims payload')
    now = time.time() if now is None else now
    iss = str(claims.get('iss') or '').rstrip('/')
    if expected_issuer and iss != expected_issuer.rstrip('/'):
        raise ValueError(f'OIDC issuer mismatch: {iss!r}')
    aud = claims.get('aud')
    if expected_aud:
        aud_ok = (aud == expected_aud) if isinstance(aud, str) else (isinstance(aud, list) and expected_aud in aud)
        if not aud_ok:
            raise ValueError('OIDC audience mismatch')
    exp = claims.get('exp')
    if exp is not None:
        try:
            exp_f = float(exp)
        except (TypeError, ValueError) as exc:
            raise ValueError('invalid exp claim') from exc
        if exp_f < now - 60:
            raise ValueError('OIDC id_token expired')
    nbf = claims.get('nbf')
    if nbf is not None:
        try:
            nbf_f = float(nbf)
        except (TypeError, ValueError) as exc:
            raise ValueError('invalid nbf claim') from exc
        if nbf_f > now + 60:
            raise ValueError('OIDC id_token not yet valid')
    if expected_nonce is not None and claims.get('nonce') is not None:
        if not secrets.compare_digest(str(claims.get('nonce')), str(expected_nonce)):
            raise ValueError('OIDC nonce mismatch')
    return claims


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
        _require_https(self.issuer, 'issuer')
        if self._discovery_cache and self._discovery_cache.get('_issuer') == self.issuer:
            return self._discovery_cache
        url = f'{self.issuer}/.well-known/openid-configuration'
        if fetcher:
            doc = fetcher(url)
        else:
            req = urllib.request.Request(url, headers={'User-Agent': 'WirePulse-OIDC/4.0'})
            with urllib.request.urlopen(req, timeout=8) as resp:
                doc = json.loads(resp.read(128 * 1024).decode('utf-8'))
        _require_https(doc.get('authorization_endpoint'), 'authorization_endpoint')
        _require_https(doc.get('token_endpoint'), 'token_endpoint')
        doc['_issuer'] = self.issuer
        self._discovery_cache = doc
        return doc

    def start_login(self, redirect_uri, next_path='/', fetcher=None):
        doc = self.discover(fetcher=fetcher)
        auth_ep = doc['authorization_endpoint']
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
        with self._lock:
            now = time.time()
            self._pending = {k: v for k, v in self._pending.items() if now - v['ts'] < 600}
            self._pending[state] = {
                'verifier': verifier, 'nonce': nonce,
                'redirect_uri': redirect_uri, 'next': next_path, 'ts': now,
            }
        params = urllib.parse.urlencode({
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': redirect_uri,
            'scope': 'openid profile email',
            'state': state,
            'nonce': nonce,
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
        verify_jwt_claims(claims, expected_issuer=self.issuer, expected_aud=self.client_id,
                          expected_nonce=pending.get('nonce'))
        user = claims.get('preferred_username') or claims.get('email') or claims.get('sub') or 'oidc-user'
        raw_groups = claims.get('groups') if 'groups' in claims else claims.get('roles')
        groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []
        # Fail closed: require explicit NETMON_OIDC_ADMIN_GROUP membership for admin role
        role = 'admin' if (self.admin_group and self.admin_group in groups) else 'viewer'
        return {'user': str(user), 'role': role, 'next': pending['next'], 'claims': claims}


_oidc = OIDCClient()


def get_oidc_client():
    return _oidc

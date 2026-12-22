"""OIDC / SSO Authorization Code + PKCE authentication helper (zero external dependencies).

Enabled when ``NETMON_OIDC_ISSUER`` and ``NETMON_OIDC_CLIENT_ID`` are configured.
Uses standard OIDC discovery (``/.well-known/openid-configuration``), PKCE S256,
state/nonce CSRF protection, JWKS signature verification, and strict ID-token
claim validation before issuing a signed WirePulse session cookie.
"""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(text):
    if not isinstance(text, str) or not text:
        raise ValueError('empty base64url value')
    pad = '=' * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _require_https(url, label='URL'):
    parsed = urllib.parse.urlparse(str(url or '').strip())
    if parsed.scheme != 'https' or not parsed.netloc:
        raise ValueError(f'OIDC {label} must use https:// (got {url!r})')
    return url


def decode_jwt_claims(id_token):
    """Decode JWT payload claims (does NOT verify the signature)."""
    _header, claims = _decode_jwt_parts(id_token)
    return claims


def _decode_jwt_parts(id_token):
    parts = str(id_token or '').split('.')
    if len(parts) != 3:
        raise ValueError('malformed id_token')
    try:
        header = json.loads(_b64url_decode(parts[0]).decode('utf-8'))
        claims = json.loads(_b64url_decode(parts[1]).decode('utf-8'))
    except Exception as exc:
        raise ValueError('malformed id_token') from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError('invalid JWT structure')
    return header, claims


def _rsa_pkcs1_verify(alg, key, signing_input, signature):
    """Verify RS256/384/512 with pure Python (no external crypto dependency)."""
    hash_name = {'RS256': 'sha256', 'RS384': 'sha384', 'RS512': 'sha512'}.get(alg)
    if not hash_name:
        raise ValueError(f'unsupported RSA JWT algorithm: {alg}')
    prefixes = {
        'sha256': '3031300d060960864801650304020105000420',
        'sha384': '3041300d060960864801650304020205000430',
        'sha512': '3051300d060960864801650304020305000440',
    }
    try:
        n = int.from_bytes(_b64url_decode(key['n']), 'big')
        e = int.from_bytes(_b64url_decode(key['e']), 'big')
    except Exception as exc:
        raise ValueError('invalid RSA JWK') from exc
    if n <= 0 or e <= 0:
        raise ValueError('invalid RSA JWK')
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        raise ValueError('JWT signature length mismatch')
    s = int.from_bytes(signature, 'big')
    if s >= n:
        raise ValueError('JWT signature out of range')
    em = pow(s, e, n).to_bytes(k, 'big')
    prefix = bytes.fromhex(prefixes[hash_name])
    digest = hashlib.new(hash_name, signing_input).digest()
    ps_len = k - 3 - len(prefix) - len(digest)
    if ps_len < 8:
        raise ValueError('RSA key too small for JWT signature')
    expected = b'\x00\x01' + (b'\xff' * ps_len) + b'\x00' + prefix + digest
    if not hmac.compare_digest(em, expected):
        raise ValueError('invalid JWT signature')


def _ecdsa_verify(alg, key, signing_input, signature):
    """Verify ES256/384/512 using cryptography when available."""
    hash_names = {'ES256': 'SHA256', 'ES384': 'SHA384', 'ES512': 'SHA512'}
    curve_names = {'ES256': 'SECP256R1', 'ES384': 'SECP384R1', 'ES512': 'SECP521R1'}
    if alg not in hash_names:
        raise ValueError(f'unsupported EC JWT algorithm: {alg}')
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from cryptography.exceptions import InvalidSignature
    except Exception as exc:  # pragma: no cover - optional dependency
        raise ValueError('cryptography package is required to verify ECDSA JWT signatures') from exc
    try:
        curve_cls = getattr(ec, curve_names[alg])
        hash_cls = getattr(hashes, hash_names[alg])
        size = (curve_cls.key_size + 7) // 8
        if len(signature) != 2 * size:
            raise ValueError('JWT signature length mismatch')
        r = int.from_bytes(signature[:size], 'big')
        s = int.from_bytes(signature[size:], 'big')
        x = int.from_bytes(_b64url_decode(key['x']), 'big')
        y = int.from_bytes(_b64url_decode(key['y']), 'big')
        pub = ec.EllipticCurvePublicNumbers(x, y, curve_cls()).public_key()
        der = utils.encode_dss_signature(r, s)
        pub.verify(der, signing_input, ec.ECDSA(hash_cls()))
    except InvalidSignature as exc:
        raise ValueError('invalid JWT signature') from exc
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError('invalid EC JWK or signature') from exc


def verify_jwt_signature(id_token, jwks, expected_alg=None):
    """Verify an ID token JWS signature against a JWKS document and return its claims.

    Supports RS256/RS384/RS512 and ES256/ES384/ES512. ``alg: none`` and tokens
    without a matching signing key are rejected (fail closed).
    """
    parts = str(id_token or '').split('.')
    if len(parts) != 3 or not all(parts):
        raise ValueError('malformed id_token')
    try:
        header = json.loads(_b64url_decode(parts[0]).decode('utf-8'))
        claims = json.loads(_b64url_decode(parts[1]).decode('utf-8'))
        signature = _b64url_decode(parts[2])
    except Exception as exc:
        raise ValueError('malformed id_token') from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError('invalid JWT structure')
    alg = str(header.get('alg') or '')
    if not alg or alg.lower() == 'none':
        raise ValueError('unsecured JWT rejected (alg=none)')
    if expected_alg and alg != expected_alg:
        raise ValueError(f'JWT algorithm mismatch: expected {expected_alg}, got {alg}')
    keys = jwks.get('keys') if isinstance(jwks, dict) else jwks
    if not isinstance(keys, list) or not keys:
        raise ValueError('OIDC JWKS contains no signing keys')
    kid = header.get('kid')
    candidates = []
    for key in keys:
        if not isinstance(key, dict):
            continue
        if key.get('use') and key.get('use') != 'sig':
            continue
        if key.get('alg') and key.get('alg') != alg:
            continue
        if kid and key.get('kid') != kid:
            continue
        kty = key.get('kty')
        if alg.startswith('RS') and kty != 'RSA':
            continue
        if alg.startswith('ES') and kty != 'EC':
            continue
        candidates.append(key)
    if not candidates:
        raise ValueError('no matching OIDC signing key found for JWT')
    signing_input = f'{parts[0]}.{parts[1]}'.encode('ascii')
    last_error = None
    for key in candidates:
        try:
            if alg.startswith('RS'):
                _rsa_pkcs1_verify(alg, key, signing_input, signature)
            elif alg.startswith('ES'):
                _ecdsa_verify(alg, key, signing_input, signature)
            else:
                raise ValueError(f'unsupported JWT algorithm: {alg}')
            return claims
        except ValueError as exc:
            last_error = exc
    raise ValueError(f'JWT signature verification failed: {last_error or "no matching key"}')


def verify_jwt_claims(claims, expected_issuer, expected_aud, expected_nonce=None, now=None):
    """Strictly validate mandatory OIDC ID token claims (iss, aud, exp, nbf, nonce, sub)."""
    if not isinstance(claims, dict):
        raise ValueError('invalid JWT claims payload')
    now = time.time() if now is None else now
    iss = str(claims.get('iss') or '').rstrip('/')
    if not iss:
        raise ValueError('missing iss claim')
    if expected_issuer and iss != expected_issuer.rstrip('/'):
        raise ValueError(f'OIDC issuer mismatch: {iss!r}')
    aud = claims.get('aud')
    if expected_aud:
        aud_ok = (aud == expected_aud) if isinstance(aud, str) else (isinstance(aud, list) and expected_aud in aud)
        if not aud_ok:
            raise ValueError('OIDC audience mismatch')
    if not str(claims.get('sub') or '').strip():
        raise ValueError('missing sub claim')
    if claims.get('exp') is None:
        raise ValueError('missing exp claim')
    try:
        exp_f = float(claims['exp'])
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
    if expected_nonce is not None:
        if claims.get('nonce') is None:
            raise ValueError('missing nonce claim')
        if not secrets.compare_digest(str(claims.get('nonce')), str(expected_nonce)):
            raise ValueError('OIDC nonce mismatch')
    return claims


class OIDCClient:
    def __init__(self, state_path=None):
        self._lock = threading.Lock()
        self._pending = {}
        self._discovery_cache = None
        self._jwks_cache = None
        if state_path is None:
            state_path = os.environ.get('NETMON_OIDC_STATE_FILE')
            if not state_path:
                try:
                    from netmon import config
                    state_path = os.path.join(config.DATA_DIR, 'oidc_pending.json')
                except Exception:
                    state_path = ''
        # Pass an empty string to force process-memory-only state (e.g. tests/embedded use).
        self.state_path = state_path or ''

    @contextlib.contextmanager
    def _file_lock(self):
        if not self.state_path:
            yield
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
        lock_path = self.state_path + '.lock'
        fh = open(lock_path, 'a+', encoding='utf-8')
        try:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            if fcntl is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            fh.close()

    def _read_state(self):
        if not self.state_path or not os.path.isfile(self.state_path):
            return {}
        try:
            with open(self.state_path, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_state(self, data):
        if not self.state_path:
            return
        directory = os.path.dirname(os.path.abspath(self.state_path))
        os.makedirs(directory, exist_ok=True)
        tmp = f'{self.state_path}.{os.getpid()}.{threading.get_ident()}.tmp'
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(data, fh)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.state_path)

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
        if not isinstance(doc, dict):
            raise ValueError('invalid OIDC discovery document')
        _require_https(doc.get('authorization_endpoint'), 'authorization_endpoint')
        _require_https(doc.get('token_endpoint'), 'token_endpoint')
        if doc.get('jwks_uri'):
            _require_https(doc.get('jwks_uri'), 'jwks_uri')
        doc['_issuer'] = self.issuer
        self._discovery_cache = doc
        return doc

    def get_jwks(self, doc=None, fetcher=None):
        """Fetch and cache the issuer JWKS (or use an inline ``jwks`` document)."""
        doc = doc or self.discover(fetcher=fetcher)
        inline = doc.get('jwks')
        if isinstance(inline, dict) and inline.get('keys'):
            return inline
        uri = doc.get('jwks_uri')
        if not uri:
            raise ValueError('OIDC discovery document missing jwks_uri')
        _require_https(uri, 'jwks_uri')
        now = time.time()
        with self._lock:
            cached = self._jwks_cache
            if cached and cached.get('uri') == uri and now - cached.get('ts', 0) < 300:
                return cached['jwks']
        if fetcher:
            jwks = fetcher(uri)
        else:
            req = urllib.request.Request(uri, headers={'User-Agent': 'WirePulse-OIDC/4.0'})
            with urllib.request.urlopen(req, timeout=8) as resp:
                jwks = json.loads(resp.read(256 * 1024).decode('utf-8'))
        if not isinstance(jwks, dict) or not isinstance(jwks.get('keys'), list) or not jwks['keys']:
            raise ValueError('invalid OIDC JWKS document')
        with self._lock:
            self._jwks_cache = {'uri': uri, 'ts': now, 'jwks': jwks}
        return jwks

    def start_login(self, redirect_uri, next_path='/', fetcher=None):
        doc = self.discover(fetcher=fetcher)
        auth_ep = doc['authorization_endpoint']
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
        with self._lock, self._file_lock():
            now = time.time()
            if self.state_path:
                stored = self._read_state()
                stored = {k: v for k, v in stored.items() if isinstance(v, dict) and now - v.get('ts', 0) < 600}
            else:
                stored = {k: v for k, v in self._pending.items() if now - v.get('ts', 0) < 600}
            stored[state] = {
                'verifier': verifier, 'nonce': nonce,
                'redirect_uri': redirect_uri, 'next': next_path, 'ts': now,
            }
            self._write_state(stored)
            self._pending = stored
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
        with self._lock, self._file_lock():
            if self.state_path:
                stored = self._read_state()
                pending = stored.pop(state, None)
                if pending is not None:
                    self._write_state(stored)
                else:
                    pending = self._pending.pop(state, None)
                self._pending = stored
            else:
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
        if not isinstance(tok, dict) or not tok.get('id_token'):
            raise ValueError('OIDC token response missing id_token')
        jwks = self.get_jwks(doc=doc, fetcher=fetcher)
        claims = verify_jwt_signature(tok.get('id_token'), jwks)
        verify_jwt_claims(claims, expected_issuer=self.issuer, expected_aud=self.client_id,
                          expected_nonce=pending.get('nonce'))
        subject = str(claims.get('sub')).strip()
        user = claims.get('preferred_username') or claims.get('email') or subject
        raw_groups = claims.get('groups') if 'groups' in claims else claims.get('roles')
        groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []
        # Fail closed: require explicit NETMON_OIDC_ADMIN_GROUP membership for admin role
        role = 'admin' if (self.admin_group and self.admin_group in groups) else 'viewer'
        return {'user': str(user), 'subject': subject, 'role': role,
                'next': pending['next'], 'claims': claims}


_oidc = OIDCClient()


def get_oidc_client():
    return _oidc

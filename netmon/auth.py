"""Authentication primitives: signed session cookies, CSRF tokens, hashed passwords,
API tokens (stored hashed in SQLite) and login rate-limiting / lockout."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque

from werkzeug.security import check_password_hash, generate_password_hash

from netmon import config, store

SESSION_COOKIE = 'netmon_session'
CSRF_HEADER = 'X-CSRF-Token'
TOKEN_PREFIX = 'nm_'
VALID_ROLES = ('admin', 'viewer')
_PBKDF2_ITERATIONS = 260000

_secret = None
_secret_lock = threading.Lock()


def _secret_key():
    """Signing key for session cookies: NETMON_SECRET_KEY or a generated key in DATA_DIR."""
    global _secret
    if config.SECRET_KEY:
        return config.SECRET_KEY.encode('utf-8')
    if _secret is None:
        with _secret_lock:
            if _secret is None:
                os.makedirs(config.DATA_DIR, exist_ok=True)
                path = os.path.join(config.DATA_DIR, 'session.key')
                if os.path.exists(path):
                    try:
                        with open(path, 'rb') as fh:
                            _secret = fh.read().strip()
                    except OSError:
                        _secret = b''
                if not _secret:
                    _secret = secrets.token_bytes(48)
                    try:
                        with open(path, 'wb') as fh:
                            fh.write(_secret)
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
    return _secret


def reset_secret_cache():
    """Forget the cached signing key (used in tests)."""
    global _secret
    with _secret_lock:
        _secret = None


# ------------------------------------------------------------------ passwords
def hash_password(password):
    """Salted PBKDF2 hash suitable for NETMON_PASSWORD_HASH and in-memory verification."""
    return generate_password_hash(str(password), method=f'pbkdf2:sha256:{_PBKDF2_ITERATIONS}')


def verify_password(password, plain=None, hashed=None):
    """Constant-time password verification against a hash and/or plaintext reference."""
    if not password:
        return False
    if hashed:
        try:
            if check_password_hash(hashed, password):
                return True
        except (ValueError, TypeError):
            pass
    if plain:
        return hmac.compare_digest(str(password).encode('utf-8'), str(plain).encode('utf-8'))
    return False


# ------------------------------------------------------------------ session cookies
def _b64e(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64d(text):
    pad = '=' * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign(body):
    return hmac.new(_secret_key(), str(body).encode('utf-8'), hashlib.sha256).hexdigest()


def new_csrf_token():
    return secrets.token_urlsafe(24)


def create_session(user, csrf=None, hours=None, now=None, role='admin'):
    """Create a signed session token embedding the user, role, expiry and CSRF token."""
    now = time.time() if now is None else now
    ttl = (config.SESSION_HOURS if hours is None else hours) * 3600
    role = str(role or 'admin').lower()
    if role not in VALID_ROLES:
        role = 'admin'
    payload = {'u': str(user), 'role': role, 'exp': now + ttl,
               'csrf': csrf or new_csrf_token(), 'iat': now}
    body = _b64e(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
    return f'{body}.{_sign(body)}'


def verify_session(token, now=None):
    """Return the session payload dict if the token is valid and unexpired, else None."""
    if not token or not isinstance(token, str) or '.' not in token:
        return None
    body, sig = token.rsplit('.', 1)
    try:
        expected = _sign(body)
        if not hmac.compare_digest(sig.encode('utf-8'), expected.encode('ascii')):
            return None
        payload = json.loads(_b64d(body))
        if not isinstance(payload, dict) or 'u' not in payload:
            return None
        exp = float(payload.get('exp', 0))
    except (ValueError, TypeError, KeyError, UnicodeError, binascii.Error):
        return None
    now = time.time() if now is None else now
    if exp <= now:
        return None
    return payload


def csrf_matches(expected, provided):
    if not expected or not provided:
        return False
    return hmac.compare_digest(str(expected).encode('utf-8'), str(provided).encode('utf-8'))


# ------------------------------------------------------------------ login throttling
class LoginThrottle:
    """Lock an IP out for the remainder of the window after too many failed logins."""

    def __init__(self, max_failures=None, window=None):
        self.max_failures = max_failures
        self.window = window
        self._failures = defaultdict(deque)
        self._lock = threading.Lock()

    @property
    def limit(self):
        return self.max_failures if self.max_failures is not None else config.LOGIN_MAX_FAILURES

    @property
    def window_seconds(self):
        return self.window if self.window is not None else config.LOGIN_WINDOW

    def _prune(self, ip, now):
        dq = self._failures[ip]
        while dq and now - dq[0] > self.window_seconds:
            dq.popleft()
        return dq

    def retry_after(self, ip, now=None):
        """Seconds until the IP may try again (0 = not locked)."""
        now = time.time() if now is None else now
        with self._lock:
            dq = self._prune(ip, now)
            if len(dq) >= self.limit:
                return max(1, int(dq[0] + self.window_seconds - now) + 1)
        return 0

    def record_failure(self, ip, now=None):
        now = time.time() if now is None else now
        with self._lock:
            dq = self._prune(ip, now)
            dq.append(now)
            if len(self._failures) > 10000:
                self._failures.clear()

    def reset(self, ip):
        with self._lock:
            self._failures.pop(ip, None)


login_throttle = LoginThrottle()


# ------------------------------------------------------------------ API tokens
def hash_token(token):
    return hashlib.sha256(str(token).encode('utf-8')).hexdigest()


class _MemoryTokens:
    """Fallback token store used when SQLite persistence is disabled (NETMON_PERSIST=0)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._rows = {}
        self._next_id = 1

    def create(self, label, token_hash, role):
        from datetime import datetime
        with self._lock:
            tid = self._next_id
            self._next_id += 1
            row = {'id': tid, 'label': label or 'token', 'role': role or 'admin',
                   'created': datetime.now().isoformat(timespec='seconds'), 'last_used': None,
                   'revoked': 0, 'token_hash': token_hash}
            self._rows[tid] = row
            return {k: row[k] for k in ('id', 'label', 'role', 'created', 'last_used', 'revoked')}

    def list(self):
        with self._lock:
            return [{k: r[k] for k in ('id', 'label', 'role', 'created', 'last_used', 'revoked')}
                    for r in sorted(self._rows.values(), key=lambda x: x['id'], reverse=True)]

    def find(self, token_hash):
        with self._lock:
            for r in self._rows.values():
                if r['token_hash'] == token_hash and not r['revoked']:
                    return {k: r[k] for k in ('id', 'label', 'role', 'created', 'last_used', 'revoked')}
        return None

    def touch(self, token_id):
        from datetime import datetime
        with self._lock:
            if token_id in self._rows:
                self._rows[token_id]['last_used'] = datetime.now().isoformat(timespec='seconds')

    def revoke(self, token_id):
        with self._lock:
            row = self._rows.get(token_id)
            if row and not row['revoked']:
                row['revoked'] = 1
                return True
        return False


_memory_tokens = _MemoryTokens()


def _token_backend():
    if store.store is not None:
        return (store.store.create_token, store.store.list_tokens, store.store.find_token,
                store.store.touch_token, store.store.revoke_token)
    return (_memory_tokens.create, _memory_tokens.list, _memory_tokens.find,
            _memory_tokens.touch, _memory_tokens.revoke)


def create_api_token(label='token', role='admin'):
    """Create an API token. The plaintext value is returned once and only its SHA-256 is stored."""
    role = str(role or 'admin').lower()
    if role not in VALID_ROLES:
        raise ValueError(f'role must be one of {", ".join(VALID_ROLES)}')
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    create, _list, _find, _touch, _revoke = _token_backend()
    record = create(label or 'token', hash_token(raw), role)
    return {**record, 'token': raw}


def list_api_tokens():
    _create, list_fn, _find, _touch, _revoke = _token_backend()
    return list_fn()


def verify_api_token(token):
    """Return the token record if valid and not revoked (updates last_used)."""
    if not token or not str(token).startswith(TOKEN_PREFIX):
        return None
    _create, _list, find, touch, _revoke = _token_backend()
    record = find(hash_token(token))
    if record:
        try:
            touch(record['id'])
        except Exception:
            pass
    return record


def revoke_api_token(token_id):
    _create, _list, _find, _touch, revoke = _token_backend()
    try:
        token_id = int(token_id)
    except (TypeError, ValueError):
        return False
    return revoke(token_id)

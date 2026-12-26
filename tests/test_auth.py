import time


from netmon import auth, config


def test_password_hash_roundtrip():
    hashed = auth.hash_password('s3cret!')
    assert hashed != 's3cret!' and hashed.startswith('pbkdf2:sha256:')
    assert auth.verify_password('s3cret!', hashed=hashed)
    assert not auth.verify_password('wrong', hashed=hashed)
    assert auth.verify_password('plain', plain='plain')
    assert not auth.verify_password('plain', plain='other')
    assert not auth.verify_password('', hashed=hashed)
    assert not auth.verify_password('x', hashed='not-a-hash')


def test_session_cookie_sign_and_verify():
    token = auth.create_session('admin', hours=1, now=1000)
    assert '.' in token
    payload = auth.verify_session(token, now=1500)
    assert payload['u'] == 'admin' and payload['csrf'] and payload['exp'] == 4600
    assert auth.verify_session(token, now=5000) is None
    body, sig = token.rsplit('.', 1)
    tampered = body + '.' + ('0' * len(sig))
    assert auth.verify_session(tampered, now=1500) is None
    assert auth.verify_session('garbage', now=1500) is None
    assert auth.verify_session('', now=1500) is None
    # tampered payload invalidates signature
    bad_body = auth._b64e(b'{"u":"attacker","exp":9999999999}')
    assert auth.verify_session(bad_body + '.' + sig, now=1500) is None


def test_csrf_matches():
    assert auth.csrf_matches('abc', 'abc')
    assert not auth.csrf_matches('abc', 'abd')
    assert not auth.csrf_matches('', '')
    assert not auth.csrf_matches('abc', '')


def test_login_throttle():
    t = auth.LoginThrottle(max_failures=3, window=60)
    assert t.retry_after('1.2.3.4', now=1000) == 0
    for _ in range(3):
        t.record_failure('1.2.3.4', now=1000)
    assert t.retry_after('1.2.3.4', now=1000) >= 1
    assert t.retry_after('1.2.3.4', now=1030) >= 1
    assert t.retry_after('5.6.7.8', now=1000) == 0
    assert t.retry_after('1.2.3.4', now=1100) == 0
    t.reset('1.2.3.4')
    assert t.retry_after('1.2.3.4', now=1000) == 0


def test_api_tokens_hashed_and_revoked():
    rec = auth.create_api_token('unit-test-token')
    assert rec['token'].startswith(auth.TOKEN_PREFIX)
    assert rec['label'] == 'unit-test-token' and rec['role'] == 'admin'
    listed = auth.list_api_tokens()
    match = [t for t in listed if t['id'] == rec['id']]
    assert match and 'token' not in match[0]
    assert match[0]['revoked'] == 0
    assert auth.verify_api_token(rec['token'])['id'] == rec['id']
    assert auth.verify_api_token('nm_bogus') is None
    assert auth.verify_api_token('not-a-token') is None
    assert auth.verify_api_token('') is None
    assert auth.revoke_api_token(rec['id']) is True
    assert auth.verify_api_token(rec['token']) is None
    assert auth.revoke_api_token(rec['id']) is False
    assert auth.revoke_api_token('not-an-int') is False
    assert any(t['id'] == rec['id'] and t['revoked'] for t in auth.list_api_tokens())


def test_token_hashing_is_sha256():
    import hashlib
    assert auth.hash_token('nm_abc') == hashlib.sha256(b'nm_abc').hexdigest()


def test_secret_key_from_config(monkeypatch):
    monkeypatch.setattr(config, 'SECRET_KEY', 'unit-test-secret')
    auth.reset_secret_cache()
    assert auth._secret_key() == b'unit-test-secret'
    token = auth.create_session('u')
    assert auth.verify_session(token, now=time.time())
    auth.reset_secret_cache()

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# isolate all state (history db, reports, blocklists) from the user's real data dir
os.environ['NETMON_DATA_DIR'] = tempfile.mkdtemp(prefix='netmon-test-')
# ensure local loopback test servers are never routed through ambient HTTP(S)_PROXY
_no_proxy = {x.strip() for x in os.environ.get('NO_PROXY', '').split(',') if x.strip()}
_no_proxy.update({'127.0.0.1', 'localhost', '::1'})
os.environ['NO_PROXY'] = os.environ['no_proxy'] = ','.join(sorted(_no_proxy))
DEMO = os.path.join(ROOT, 'samples', 'demo.pcap')


# ---- OIDC test signing helpers (real RS256 tokens/JWKS; no fake signatures) ----
import base64 as _b64
import json as _json
from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric import padding as _padding, rsa as _rsa

_OIDC_KEY = None


def _oidc_key():
    global _OIDC_KEY
    if _OIDC_KEY is None:
        _OIDC_KEY = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _OIDC_KEY


def _b64u(data):
    return _b64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def oidc_jwks(kid='test-key'):
    pub = _oidc_key().public_key().public_numbers()
    n = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, 'big')
    e = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, 'big')
    return {'keys': [{'kty': 'RSA', 'kid': kid, 'use': 'sig', 'alg': 'RS256',
                      'n': _b64u(n), 'e': _b64u(e)}]}


def sign_oidc_token(claims, kid='test-key', alg='RS256'):
    header = {'alg': alg, 'typ': 'JWT', 'kid': kid}
    signing_input = _b64u(_json.dumps(header, separators=(',', ':')).encode()) + '.' + \
        _b64u(_json.dumps(claims, separators=(',', ':')).encode())
    sig = _oidc_key().sign(signing_input.encode('ascii'), _padding.PKCS1v15(), _hashes.SHA256())
    return signing_input + '.' + _b64u(sig)

"""Trusted reverse-proxy header handling.

Forwarded headers (``X-Forwarded-For`` / ``X-Forwarded-Proto``) are only trusted when the
immediate TCP peer is listed in ``NETMON_TRUSTED_PROXIES``. This lets a reverse proxy terminate
TLS and provide the real client address for login throttling, audit trails and Secure cookies
without allowing direct clients to spoof those values.
"""
import ipaddress
from functools import lru_cache

from netmon import config


def _parse_ip(value):
    if value is None:
        return None
    text = str(value).strip().strip('"')
    if text.startswith('[') and ']' in text:
        text = text[1:text.index(']')]
    if '%' in text:
        text = text.split('%', 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


@lru_cache(maxsize=32)
def _networks(entries):
    nets = []
    for entry in entries:
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def parse_trusted_networks(entries):
    """Parse proxy entries, returning (networks, invalid_entries)."""
    nets, invalid = [], []
    for entry in entries or []:
        try:
            nets.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            invalid.append(str(entry))
    return tuple(nets), invalid


def is_trusted_proxy(value, entries=None):
    entries = tuple(config.TRUSTED_PROXIES if entries is None else entries)
    ip = _parse_ip(value)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in _networks(entries))


def resolve_client(remote_addr, xff='', xfp='', trusted=None):
    """Return (client_ip, scheme_or_None) honoring headers only from trusted proxies."""
    entries = tuple(config.TRUSTED_PROXIES if trusted is None else trusted)
    if not is_trusted_proxy(remote_addr, entries):
        return remote_addr, None
    hops = []
    for part in (xff or '').split(','):
        text = part.strip()
        if not text:
            continue
        ip = _parse_ip(text)
        if ip is not None:
            hops.append(str(ip))
    peer = _parse_ip(remote_addr)
    candidate = str(peer) if peer is not None else str(remote_addr)
    # Walk right-to-left through the proxy chain. Stop at the first untrusted
    # address, which is the real client; forged left-hand entries are ignored.
    for hop in reversed(hops):
        if not is_trusted_proxy(candidate, entries):
            break
        candidate = hop
    scheme = None
    if xfp:
        token = str(xfp).split(',')[-1].strip().lower()
        if token in ('http', 'https'):
            scheme = token
    return candidate, scheme


def apply_forwarded_headers():
    """Rewrite WSGI REMOTE_ADDR/scheme from trusted proxy headers for this request."""
    from flask import request

    if not config.TRUSTED_PROXIES:
        return
    peer = request.environ.get('REMOTE_ADDR', '')
    client, scheme = resolve_client(
        peer,
        request.headers.get('X-Forwarded-For', ''),
        request.headers.get('X-Forwarded-Proto', ''),
    )
    if client:
        request.environ['REMOTE_ADDR'] = client
        request.remote_addr = client
    if scheme:
        request.environ['wsgi.url_scheme'] = scheme
        request.scheme = scheme

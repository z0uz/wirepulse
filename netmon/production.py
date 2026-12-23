"""Fail-closed validation for internet-facing production deployments."""
import os

from netmon import config as _config
from netmon.proxy import parse_trusted_networks

_WEAK_VALUES = {
    '', 'change-me', 'changeme', 'demo', 'password', 'admin', 'netmon', 'secret',
    'test', 'development', 'default', 'letmein',
}


def _is_loopback_host(host):
    value = str(host or '').strip().lower().strip('[]')
    if value == 'localhost':
        return True
    try:
        import ipaddress
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def validate_production(cfg=_config, env=None):
    """Return a list of blocking configuration errors for public-facing production."""
    env = os.environ if env is None else env
    errors = []

    if str(env.get('NETMON_DEMO_MODE', '')).strip().lower() in ('1', 'true', 'yes', 'on'):
        errors.append('public demo mode (NETMON_DEMO_MODE) must be disabled in production')
    if not getattr(cfg, 'PRODUCTION', False):
        errors.append('set NETMON_ENV=production to enable fail-closed production defaults')
    if getattr(cfg, 'NO_AUTH', False):
        errors.append('authentication must be enabled (NETMON_NO_AUTH must be 0)')
    if getattr(cfg, 'METRICS_PUBLIC', False):
        errors.append('NETMON_METRICS_PUBLIC must be 0 in production')
    if not getattr(cfg, 'REQUIRE_HTTPS', False):
        errors.append('NETMON_REQUIRE_HTTPS must be enabled in production')

    password = str(getattr(cfg, 'PASSWORD', '') or '')
    password_hash = str(getattr(cfg, 'PASSWORD_HASH', '') or '')
    if not password and not password_hash:
        errors.append('set NETMON_PASSWORD_HASH (preferred) or a strong NETMON_PASSWORD')
    elif password:
        if password.lower() in _WEAK_VALUES or len(password) < 12:
            errors.append('NETMON_PASSWORD is weak or a placeholder; use a 12+ character random password or NETMON_PASSWORD_HASH')
    else:
        if (password_hash.lower() in _WEAK_VALUES or len(password_hash) < 32
                or not password_hash.startswith(('pbkdf2:', 'scrypt:'))):
            errors.append('NETMON_PASSWORD_HASH must be a valid Werkzeug pbkdf2/scrypt hash')

    secret = str(getattr(cfg, 'SECRET_KEY', '') or '')
    if secret.lower() in _WEAK_VALUES or len(secret) < 32:
        errors.append('set NETMON_SECRET_KEY to a fixed random value of at least 32 characters')

    hosts = list(getattr(cfg, 'ALLOWED_HOSTS', []) or [])
    if not hosts:
        errors.append('set NETMON_ALLOWED_HOSTS to your public hostname(s), e.g. wirepulse.example.com')
    elif any(str(h).strip() in ('', '*') for h in hosts):
        errors.append('NETMON_ALLOWED_HOSTS must not contain a bare wildcard')

    proxies = list(getattr(cfg, 'TRUSTED_PROXIES', []) or [])
    nets, invalid = parse_trusted_networks(proxies)
    if invalid:
        errors.append('NETMON_TRUSTED_PROXIES contains invalid IP/CIDR entries: ' + ', '.join(invalid))
    if any(net.prefixlen < 8 for net in nets):
        errors.append('NETMON_TRUSTED_PROXIES is too broad; trust only your specific proxy addresses/CIDRs')

    cert = str(getattr(cfg, 'TLS_CERT', '') or '')
    key = str(getattr(cfg, 'TLS_KEY', '') or '')
    if bool(cert) != bool(key):
        errors.append('NETMON_TLS_CERT and NETMON_TLS_KEY must be set together')
    native_tls = bool(cert and key)
    if native_tls:
        for label, path in (('NETMON_TLS_CERT', cert), ('NETMON_TLS_KEY', key)):
            if not os.path.isfile(path):
                errors.append(f'{label} file not found: {path}')
    else:
        if not proxies:
            errors.append('configure NETMON_TRUSTED_PROXIES behind a TLS reverse proxy, or set NETMON_TLS_CERT/KEY for native TLS')
        elif not _is_loopback_host(getattr(cfg, 'HOST', '')):
            errors.append('when TLS is terminated by a reverse proxy, bind NETMON_HOST to loopback (127.0.0.1 or ::1)')

    return errors

"""Trusted-asset allowlists used to suppress expected noise from known infrastructure.

Configure with ``NETMON_ALLOWLIST_CIDRS``, ``NETMON_ALLOWLIST_DOMAINS``, ``NETMON_ALLOWLIST_MACS``,
``NETMON_ALLOWLIST_RULES`` or the ``allowlist:`` section of ``netmon.yaml``.

Matching rules:
  * ``rules``: the rule ID is always allow-listed.
  * ``domains``: any event referring to the domain (or a subdomain) is allow-listed.
  * ``macs``: every MAC address present in the event must be allow-listed.
  * ``cidrs``: every IP address present in the event must be allow-listed (so an
    internal -> external flow is *not* hidden by allowing only internal ranges).
"""
import ipaddress
import threading

from netmon import config

_DOMAIN_FIELDS = ('domain', 'host', 'sni', 'query', 'target', 'indicator')
_IP_FIELDS = ('src', 'dst', 'target', 'indicator')
_MAC_FIELDS = ('mac', 'hwsrc', 'hwdst', 'old_mac', 'new_mac', 'src_mac', 'dst_mac')


def _normalize_domain(value):
    text = str(value or '').strip().lower().rstrip('.')
    if not text:
        return ''
    if '://' in text:
        text = text.split('://', 1)[1]
    if '/' in text:
        text = text.split('/', 1)[0]
    if text.startswith('['):
        return ''
    if text.count(':') == 1:
        host, port = text.rsplit(':', 1)
        if port.isdigit():
            text = host
    return text


def _strip_port(value):
    text = str(value or '').strip().lower()
    if not text:
        return ''
    if text.startswith('['):
        end = text.find(']')
        if end != -1:
            return text[1:end]
    if text.count(':') == 1:
        host, port = text.rsplit(':', 1)
        if port.isdigit():
            return host
    return text


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(',') if part.strip()]
    return [str(item).strip() for item in value if str(item).strip()]


class Allowlist:
    def __init__(self, cidrs=None, domains=None, macs=None, rules=None):
        self.raw_cidrs = _as_list(cidrs)
        self.cidrs = []
        for item in self.raw_cidrs:
            try:
                self.cidrs.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        self.domains = tuple(sorted({_normalize_domain(d) for d in _as_list(domains) if _normalize_domain(d)}))
        self.macs = {str(m).strip().lower().replace('-', ':') for m in _as_list(macs) if str(m).strip()}
        self.rules = {str(r).strip() for r in _as_list(rules) if str(r).strip()}

    def __len__(self):
        return len(self.cidrs) + len(self.domains) + len(self.macs) + len(self.rules)

    def matches_rule(self, rule_id):
        return bool(rule_id) and str(rule_id) in self.rules

    def matches_domain(self, value):
        host = _normalize_domain(value)
        if not host:
            return False
        return any(host == d or host.endswith('.' + d) for d in self.domains)

    def matches_ip(self, value):
        text = _strip_port(value)
        if not text:
            return False
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return False
        return any(addr in network for network in self.cidrs)

    def matches_mac(self, value):
        return str(value or '').strip().lower().replace('-', ':') in self.macs

    def match_event(self, rule_id, event):
        """Return the allowlist reason ('rule'|'domain'|'mac'|'ip') or None."""
        if not len(self):
            return None
        if self.matches_rule(rule_id):
            return 'rule'
        if self.domains:
            for field in _DOMAIN_FIELDS:
                value = event.get(field)
                if isinstance(value, str) and self.matches_domain(value):
                    return 'domain'
        if self.macs:
            macs = [event.get(field) for field in _MAC_FIELDS if isinstance(event.get(field), str) and event.get(field)]
            if macs and all(self.matches_mac(mac) for mac in macs):
                return 'mac'
        if self.cidrs:
            ips = []
            for field in _IP_FIELDS:
                value = event.get(field)
                if isinstance(value, str) and value:
                    ip_text = _strip_port(value)
                    if ip_text:
                        try:
                            ipaddress.ip_address(ip_text)
                        except ValueError:
                            continue
                        ips.append(ip_text)
            if ips and all(self.matches_ip(ip) for ip in ips):
                return 'ip'
        return None


_cache = None
_cache_lock = threading.Lock()


def get_allowlist():
    global _cache
    if _cache is None:
        with _cache_lock:
            if _cache is None:
                _cache = Allowlist(config.ALLOWLIST_CIDRS, config.ALLOWLIST_DOMAINS,
                                   config.ALLOWLIST_MACS, config.ALLOWLIST_RULES)
    return _cache


def reset_allowlist_cache():
    global _cache
    with _cache_lock:
        _cache = None


def match_event(rule_id, event):
    return get_allowlist().match_event(rule_id, event)

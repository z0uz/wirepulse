"""Auto-updating threat intelligence IOC feeds (Abuse.ch Feodo, URLhaus, SSLBL + custom).

Feeds are cached on disk under ``DATA_DIR/threat_feeds.json`` and refreshed in the background
when enabled (``NETMON_THREAT_FEEDS=1``) or on demand via ``POST /api/threat-intel/refresh``.
All lookups are O(1) in-memory dictionary checks safe to call from the capture hot path.
"""
import ipaddress
import json
import logging
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from netmon import config

log = logging.getLogger('netmon.threat_feeds')

DEFAULT_FEEDS = {
    'feodo_c2': {
        'url': 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
        'kind': 'ip',
        'threat': 'Feodo Tracker Botnet C2',
    },
    'urlhaus_hosts': {
        'url': 'https://urlhaus.abuse.ch/downloads/hostfile/',
        'kind': 'domain',
        'threat': 'URLhaus Malware Distribution Host',
    },
    'sslbl_ja3': {
        'url': 'https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv',
        'kind': 'ja3',
        'threat': 'SSLBL Malicious JA3 Fingerprint',
    },
}

OPTIONAL_FEEDS = {
    'threatfox': {
        'url': 'https://threatfox-api.abuse.ch/api/v1/',
        'kind': 'threatfox',
        'threat': 'ThreatFox IOC',
        'auth_env': 'NETMON_THREATFOX_AUTH_KEY',
    },
    'cisa_kev': {
        'url': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'kind': 'cve',
        'threat': 'CISA Known Exploited Vulnerability',
    },
}

USER_AGENT = 'NetMon-ThreatIntel/4.0'


def parse_ip_feed(text, feed_name='feodo_c2', threat='Threat Intel IP'):
    """Parse newline-delimited IPv4/IPv6 blocklist (ignoring # comments)."""
    out = {}
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        token = line.split()[0].strip().strip(',')
        if token and ('.' in token or ':' in token) and len(token) <= 45:
            out[token] = {'feed': feed_name, 'threat': threat, 'kind': 'ip'}
    return out


def parse_domain_feed(text, feed_name='urlhaus_hosts', threat='Malicious Domain'):
    """Parse hosts-file or plain-domain feed into lowercase domain -> metadata."""
    out = {}
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        dom = parts[1] if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1', '::1') else parts[0]
        dom = dom.strip().lower().rstrip('.')
        if dom and '.' in dom and dom not in ('localhost', 'localhost.localdomain') and len(dom) <= 253:
            out[dom] = {'feed': feed_name, 'threat': threat, 'kind': 'domain'}
    return out


def parse_ja3_feed(text, feed_name='sslbl_ja3', threat='Malicious JA3'):
    """Parse SSLBL JA3 CSV (ja3_md5,firstseen,lastseen,listingreason)."""
    out = {}
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        parts = [p.strip() for p in line.split(',')]
        ja3 = parts[0].lower()
        if len(ja3) == 32 and all(c in '0123456789abcdef' for c in ja3):
            reason = parts[3] if len(parts) >= 4 and parts[3] else threat
            out[ja3] = {'feed': feed_name, 'threat': reason, 'kind': 'ja3'}
    return out


def parse_threatfox_json(text):
    """Parse ThreatFox ``get_ioc`` JSON into (ips, domains) dictionaries."""
    try:
        doc = json.loads(text or '{}')
    except ValueError:
        return {}, {}
    rows = doc.get('data') if isinstance(doc, dict) else None
    ips, domains = {}, {}
    if not isinstance(rows, list):
        return ips, domains
    for row in rows:
        if not isinstance(row, dict):
            continue
        ioc = str(row.get('ioc') or '').strip()
        if not ioc:
            continue
        threat = str(row.get('malware') or row.get('threat_type') or 'ThreatFox IOC')[:120]
        ioc_type = str(row.get('ioc_type') or '').lower()
        if ioc_type.startswith('ip'):
            token = ioc
            if token.startswith('[') and ']' in token:
                token = token[1:token.index(']')]
            elif token.count(':') == 1 and '.' in token:
                token = token.split(':', 1)[0]
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            ips[token] = {'feed': 'threatfox', 'threat': threat, 'kind': 'ip'}
        elif ioc_type in ('domain', 'hostname') or (ioc_type in ('url', 'uri')):
            host = ioc
            if ioc_type in ('url', 'uri'):
                from urllib.parse import urlparse
                host = urlparse(ioc if '://' in ioc else 'http://' + ioc).hostname or ''
            host = host.strip().lower().rstrip('.')
            if host and '.' in host and len(host) <= 253:
                domains[host] = {'feed': 'threatfox', 'threat': threat, 'kind': 'domain'}
    return ips, domains


def parse_cisa_kev_json(text):
    """Parse CISA KEV JSON into cve_id -> metadata."""
    try:
        doc = json.loads(text or '{}')
    except ValueError:
        return {}
    rows = doc.get('vulnerabilities') if isinstance(doc, dict) else None
    out = {}
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve = str(row.get('cveID') or '').strip().upper()
        if not cve.startswith('CVE-'):
            continue
        out[cve] = {
            'feed': 'cisa_kev', 'cve': cve, 'kind': 'cve',
            'vendor': str(row.get('vendorProject') or '')[:120],
            'product': str(row.get('product') or '')[:120],
            'name': str(row.get('vulnerabilityName') or '')[:200],
            'date_added': str(row.get('dateAdded') or '')[:32],
            'ransomware': str(row.get('knownRansomwareCampaignUse') or '')[:32],
        }
    return out


def _fetch_text(url, timeout=12, max_bytes=4 * 1024 * 1024):
    parsed = urlparse(url)
    if parsed.scheme not in ('https', 'http'):
        raise ValueError(f'unsupported scheme: {parsed.scheme}')
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes)
    return data.decode('utf-8', errors='replace')


def _fetch_threatfox(url, auth_key, timeout=12, max_bytes=4 * 1024 * 1024):
    if not auth_key:
        raise ValueError('NETMON_THREATFOX_AUTH_KEY is not configured')
    body = json.dumps({'query': 'get_ioc', 'auth_key': auth_key}).encode('utf-8')
    req = urllib.request.Request(
        url, data=body,
        headers={'User-Agent': USER_AGENT, 'Content-Type': 'application/json'},
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes)
    return data.decode('utf-8', errors='replace')


class ThreatIntelManager:
    def __init__(self, cache_path=None, feeds=None):
        self.cache_path = cache_path or os.path.join(config.DATA_DIR, 'threat_feeds.json')
        if feeds is not None:
            self.feeds = dict(feeds)
        else:
            self.feeds = dict(DEFAULT_FEEDS)
            if os.environ.get('NETMON_THREATFOX_AUTH_KEY', '').strip():
                self.feeds['threatfox'] = dict(OPTIONAL_FEEDS['threatfox'])
            if os.environ.get('NETMON_CISA_KEV', '').strip().lower() in ('1', 'true', 'yes', 'on'):
                self.feeds['cisa_kev'] = dict(OPTIONAL_FEEDS['cisa_kev'])
        self._lock = threading.RLock()
        self.ips = {}
        self.domains = {}
        self.ja3s = {}
        self.cves = {}
        self.feed_status = {}
        self.last_refresh = None
        self._timer_stop = threading.Event()
        self._load_cache()

    def _load_cache(self):
        if not os.path.isfile(self.cache_path):
            return
        try:
            with open(self.cache_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            with self._lock:
                self.ips = data.get('ips') or {}
                self.domains = data.get('domains') or {}
                self.ja3s = data.get('ja3s') or {}
                self.cves = data.get('cves') or {}
                self.feed_status = data.get('feed_status') or {}
                self.last_refresh = data.get('last_refresh')
        except (OSError, ValueError) as exc:
            log.debug('Could not load threat feed cache: %s', exc)

    def _save_cache(self):
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.cache_path)), exist_ok=True)
            tmp = self.cache_path + '.tmp'
            with self._lock:
                payload = {
                    'last_refresh': self.last_refresh,
                    'feed_status': self.feed_status,
                    'ips': self.ips,
                    'domains': self.domains,
                    'ja3s': self.ja3s,
                    'cves': self.cves,
                }
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(payload, f)
            os.replace(tmp, self.cache_path)
            try:
                os.chmod(self.cache_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            log.warning('Could not save threat feed cache: %s', exc)

    def add_custom(self, kind, indicator, threat='Custom IOC', feed='custom'):
        """Add an indicator directly (useful for local IOC lists and unit tests)."""
        ind = str(indicator or '').strip()
        if not ind:
            return False
        kind = str(kind or '').lower()
        with self._lock:
            if kind == 'ip':
                self.ips[ind] = {'feed': feed, 'threat': threat, 'kind': 'ip'}
            elif kind == 'domain':
                self.domains[ind.lower().rstrip('.')] = {'feed': feed, 'threat': threat, 'kind': 'domain'}
            elif kind == 'ja3':
                self.ja3s[ind.lower()] = {'feed': feed, 'threat': threat, 'kind': 'ja3'}
            elif kind == 'cve':
                self.cves[ind.upper()] = {'feed': feed, 'cve': ind.upper(), 'threat': threat, 'kind': 'cve'}
            else:
                return False
        return True

    def refresh(self, fetcher=None, timeout=12):
        """Download and merge all configured feeds. Returns per-feed summary."""
        fetch = fetcher or (lambda url: _fetch_text(url, timeout=timeout))
        new_ips, new_domains, new_ja3s, new_cves = {}, {}, {}, {}
        statuses = {}
        for name, spec in self.feeds.items():
            kind = spec.get('kind', 'ip')
            threat = spec.get('threat', name)
            try:
                if kind == 'threatfox':
                    if fetcher:
                        text = fetch(spec['url'])
                    else:
                        auth_key = os.environ.get(spec.get('auth_env') or 'NETMON_THREATFOX_AUTH_KEY', '')
                        text = _fetch_threatfox(spec['url'], auth_key, timeout=timeout)
                    parsed_ips, parsed_domains = parse_threatfox_json(text)
                    new_ips.update(parsed_ips)
                    new_domains.update(parsed_domains)
                    count = len(parsed_ips) + len(parsed_domains)
                else:
                    text = fetch(spec['url'])
                    if kind == 'ip':
                        parsed = parse_ip_feed(text, name, threat)
                        new_ips.update(parsed)
                        count = len(parsed)
                    elif kind == 'domain':
                        parsed = parse_domain_feed(text, name, threat)
                        new_domains.update(parsed)
                        count = len(parsed)
                    elif kind == 'ja3':
                        parsed = parse_ja3_feed(text, name, threat)
                        new_ja3s.update(parsed)
                        count = len(parsed)
                    elif kind == 'cve':
                        parsed = parse_cisa_kev_json(text)
                        new_cves.update(parsed)
                        count = len(parsed)
                    else:
                        count = 0
                statuses[name] = {
                    'ok': True,
                    'kind': kind,
                    'count': count,
                    'updated_at': datetime.now(timezone.utc).isoformat(),
                }
            except Exception as exc:
                statuses[name] = {
                    'ok': False,
                    'kind': kind,
                    'count': 0,
                    'error': str(exc)[:160],
                    'updated_at': datetime.now(timezone.utc).isoformat(),
                }
        with self._lock:
            # Preserve any custom IOCs while replacing feed entries when feeds succeed
            for ip, meta in list(self.ips.items()):
                if meta.get('feed') == 'custom':
                    new_ips[ip] = meta
            for dom, meta in list(self.domains.items()):
                if meta.get('feed') == 'custom':
                    new_domains[dom] = meta
            for ja3, meta in list(self.ja3s.items()):
                if meta.get('feed') == 'custom':
                    new_ja3s[ja3] = meta
            for cve, meta in list(self.cves.items()):
                if meta.get('feed') == 'custom':
                    new_cves[cve] = meta
            ip_ok = any(s.get('ok') and s.get('kind') in ('ip', 'threatfox') for s in statuses.values())
            domain_ok = any(s.get('ok') and s.get('kind') in ('domain', 'threatfox') for s in statuses.values())
            ja3_ok = any(s.get('ok') and s.get('kind') == 'ja3' for s in statuses.values())
            cve_ok = any(s.get('ok') and s.get('kind') == 'cve' for s in statuses.values())
            if new_ips or ip_ok:
                self.ips = new_ips
            if new_domains or domain_ok:
                self.domains = new_domains
            if new_ja3s or ja3_ok:
                self.ja3s = new_ja3s
            if new_cves or cve_ok:
                self.cves = new_cves
            self.feed_status = statuses
            self.last_refresh = datetime.now(timezone.utc).isoformat()
        self._save_cache()
        return self.status()

    def match_ip(self, ip):
        if not ip:
            return None
        with self._lock:
            hit = self.ips.get(str(ip).strip())
            return {'indicator': ip, **hit} if hit else None

    def match_domain(self, domain):
        if not domain:
            return None
        d = str(domain).strip().lower().rstrip('.')
        with self._lock:
            hit = self.domains.get(d)
            if hit:
                return {'indicator': d, **hit}
            # Check parent domains (up to 3 labels) for subdomain hits
            parts = d.split('.')
            for i in range(1, max(1, len(parts) - 1)):
                parent = '.'.join(parts[i:])
                hit = self.domains.get(parent)
                if hit:
                    return {'indicator': parent, **hit}
        return None

    def match_ja3(self, ja3):
        if not ja3:
            return None
        key = str(ja3).strip().lower()
        with self._lock:
            hit = self.ja3s.get(key)
            return {'indicator': key, **hit} if hit else None

    def match_cve(self, cve):
        if not cve:
            return None
        key = str(cve).strip().upper()
        with self._lock:
            hit = self.cves.get(key)
            return {'indicator': key, **hit} if hit else None

    def status(self):
        with self._lock:
            return {
                'last_refresh': self.last_refresh,
                'counts': {
                    'ips': len(self.ips),
                    'domains': len(self.domains),
                    'ja3s': len(self.ja3s),
                    'cves': len(self.cves),
                    'total': len(self.ips) + len(self.domains) + len(self.ja3s) + len(self.cves),
                },
                'feeds': dict(self.feed_status),
            }

    def start_background_sync(self, interval_seconds=21600):
        """Periodically refresh threat feeds in a daemon thread."""
        def _loop():
            while not self._timer_stop.is_set():
                try:
                    self.refresh()
                except Exception as exc:
                    log.debug('Threat feed refresh error: %s', exc)
                self._timer_stop.wait(max(300, int(interval_seconds)))

        t = threading.Thread(target=_loop, daemon=True, name='netmon-threat-feeds')
        t.start()
        return t

    def stop(self):
        self._timer_stop.set()


_manager = None
_manager_lock = threading.Lock()


def get_manager():
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = ThreatIntelManager()
        return _manager

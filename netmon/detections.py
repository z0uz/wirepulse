"""Behavioral detection engine.

Turns packets into normalized events (port scan, beaconing, DNS tunneling, data exfiltration,
legacy TLS, ARP spoofing, ...), matches them against YAML rules and produces alert records with
MITRE ATT&CK mapping, cooldowns and optional suppression.
"""
import ipaddress
import logging
import math
import os
import re
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime

from netmon import allowlist, baseline, config, enrich, notify, threat_feeds
from netmon.rules import RuleSet

log = logging.getLogger('netmon.detections')

CLEARTEXT_PORTS = {21, 23, 25, 110, 143, 389, 445, 139, 135, 6379}
DNS_SUSPICIOUS_QTYPES = {'TXT', 'NULL', 'ANY'}
DGA_SKIP_TLDS = {'local', 'lan', 'arpa', 'internal', 'home', 'corp', 'localhost', 'test', 'invalid'}


def shannon_entropy(text):
    """Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def fmt_bytes(num):
    num = float(num or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if abs(num) < 1024.0 or unit == 'TB':
            return f'{num:.1f} {unit}' if unit != 'B' else f'{int(num)} B'
        num /= 1024.0
    return f'{num:.1f} TB'


def is_private_ip(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def dga_score(domain):
    """Heuristic DGA likelihood score (0-8) and label entropy for a domain name."""
    name = (domain or '').strip().lower().rstrip('.')
    if not name or '.' not in name:
        return 0, 0.0
    labels = name.split('.')
    if labels[-1] in DGA_SKIP_TLDS:
        return 0, 0.0
    label = max(labels[:-1], key=len) if len(labels) > 1 else labels[0]
    if len(label) < 8:
        return 0, 0.0
    ent = shannon_entropy(label)
    vowels = sum(1 for c in label if c in 'aeiou')
    digits = sum(1 for c in label if c.isdigit())
    max_consonant_run = 0
    run = 0
    for ch in label:
        if ch.isalpha() and ch not in 'aeiou':
            run += 1
            max_consonant_run = max(max_consonant_run, run)
        else:
            run = 0
    vowel_ratio = vowels / len(label)
    digit_ratio = digits / len(label)
    score = 0
    if len(label) >= 12:
        score += 1
    if ent >= 3.5:
        score += 2
    if ent >= 4.0:
        score += 1
    if vowel_ratio < 0.25:
        score += 1
    if digit_ratio > 0.15:
        score += 1
    if max_consonant_run >= 5:
        score += 1
    if vowels == 0 and len(label) >= 8:
        score += 2
    return score, round(ent, 2)


def load_ja3_blocklist(path=None):
    """Load ``ja3,label`` lines (comments with #) into {ja3: label}."""
    path = path or config.JA3_BLOCKLIST
    table = {}
    if not path or not os.path.isfile(path):
        return table
    try:
        with open(path, encoding='utf-8') as fh:
            for line in fh:
                line = line.split('#', 1)[0].strip()
                if not line:
                    continue
                parts = [p.strip() for p in line.split(',', 1)]
                if len(parts[0]) == 32:
                    table[parts[0].lower()] = parts[1] if len(parts) > 1 and parts[1] else 'blocklisted'
    except OSError as exc:
        log.warning('could not read JA3 blocklist %s: %s', path, exc)
    return table


class DetectionEngine:
    """Stateful behavioral detectors + YAML rule matching."""

    def __init__(self, rules=None, rule_paths=None, custom_rules_dir=None, cooldown=None,
                 ja3_blocklist=None, notify_alerts=True, suppression_check=None):
        self.rule_paths = list(rule_paths or [])
        self.custom_rules_dir = custom_rules_dir
        self.ruleset = rules or RuleSet(paths=rule_paths, custom_dir=custom_rules_dir)
        self.cooldown = config.ALERT_COOLDOWN if cooldown is None else cooldown
        self.notify_alerts = notify_alerts
        self.suppression_check = suppression_check
        self.ja3_blocklist = load_ja3_blocklist(ja3_blocklist) if isinstance(ja3_blocklist, str) or ja3_blocklist is None \
            else dict(ja3_blocklist)
        self._last_fired = {}
        self.stats = {'evaluated': 0, 'events': 0, 'alerts': 0, 'suppressed': 0, 'allowlisted': 0,
                      'rule_hits': defaultdict(int)}
        self.reset()

    def reset(self):
        """Clear all behavioral tracking state (keeps loaded rules)."""
        self.syn_ports = defaultdict(dict)       # (src, dst) -> {port: ts}
        self.sweep_targets = defaultdict(dict)   # src -> {dst: ts}
        self.arp_table = {}
        self.rst_events = defaultdict(deque)     # (src, dst) -> deque(ts)
        self.icmp_events = defaultdict(deque)    # (src, dst) -> deque((ts, payload))
        self.beacons = {}                        # (src, dst, dport) -> {'times': deque, 'last': ts}
        self.dns_susp = defaultdict(deque)       # src -> deque((ts, domain))
        self.nxdomain = defaultdict(deque)       # client -> deque(ts)
        self.exfil = {}                          # (src, dst) -> {'out': n, 'in': n}
        self._last_fired.clear()

    # ------------------------------------------------------------------ public API
    def reload_rules(self, rule_paths=None, custom_rules_dir=None):
        """Build a fresh RuleSet and swap it in atomically (safe alongside evaluate())."""
        paths = self.rule_paths if rule_paths is None else rule_paths
        custom_dir = self.custom_rules_dir if custom_rules_dir is None else custom_rules_dir
        fresh = RuleSet(paths=paths, custom_dir=custom_dir)
        self.ruleset = fresh
        return fresh

    def evaluate(self, packet_info, raw_payload=None, now=None, extra_events=None):
        """Run all detectors on one packet and return alert dicts for every rule that fired."""
        now = time.time() if now is None else float(now)
        self.stats['evaluated'] += 1
        events = self._detect(packet_info, now)
        if extra_events:
            events.extend(extra_events)
        alerts = []
        for event in events:
            event.setdefault('src', packet_info.get('src_ip', ''))
            event.setdefault('dst', packet_info.get('dst_ip', ''))
            event.setdefault('dport', (packet_info.get('details') or {}).get('dport', ''))
            if 'target' not in event:
                event['target'] = event.get('host') or (f"{event['dst']}:{event['dport']}" if event.get('dport') else str(event.get('dst', '')))
            self.stats['events'] += 1
            for rule, fingerprint in self.ruleset.match(event):
                allow_reason = allowlist.match_event(rule.id, event)
                if allow_reason:
                    self.stats['allowlisted'] += 1
                    continue
                last = self._last_fired.get(fingerprint)
                if last is not None and now - last < self.cooldown:
                    continue
                if self._is_suppressed(rule.id, event.get('src'), event.get('dst')):
                    self.stats['suppressed'] += 1
                    continue
                self._last_fired[fingerprint] = now
                if len(self._last_fired) > 50000:
                    self._last_fired.clear()
                alert = self._build_alert(rule, event, fingerprint, packet_info)
                self.stats['alerts'] += 1
                self.stats['rule_hits'][rule.id] += 1
                alerts.append(alert)
        for alert in alerts:
            if self.notify_alerts:
                try:
                    notify.get_notifier().submit(alert)
                except Exception:  # notifications must never break capture
                    log.exception('notification dispatch failed')
        return alerts

    def _is_suppressed(self, rule_id, src, dst):
        if self.suppression_check is not None:
            try:
                return bool(self.suppression_check(rule_id, src, dst))
            except Exception:
                return False
        try:
            from netmon.alerts import alert_manager
            return alert_manager.is_suppressed(rule_id, src, dst)
        except Exception:
            return False

    def _build_alert(self, rule, event, fingerprint, packet_info):
        title = rule.render(rule.title, event)
        message = rule.render(rule.message, event)
        evidence = {}
        for key, value in event.items():
            if key == 'type':
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                evidence[key] = value
        timestamp = packet_info.get('full_timestamp') or datetime.now().isoformat(timespec='seconds')
        return {
            'uid': uuid.uuid4().hex[:16],
            'rule_id': rule.id,
            'type': title,
            'title': title,
            'severity': rule.severity,
            'message': message,
            'timestamp': timestamp,
            'status': 'new',
            'note': '',
            'src': str(event.get('src', '')),
            'dst': str(event.get('dst', '')),
            'event_type': event.get('type', ''),
            'mitre': rule.mitre,
            'tags': rule.tags,
            'remediation': rule.render(rule.remediation, event) if rule.remediation else '',
            'references': rule.references,
            'evidence': evidence,
            'fingerprint': fingerprint,
        }

    # ------------------------------------------------------------------ detectors
    def _detect(self, p, now):
        events = []
        details = p.get('details') or {}
        src, dst = p.get('src_ip', ''), p.get('dst_ip', '')
        proto = p.get('protocol', '')
        dport = details.get('dport')
        flags = str(details.get('flags') or '')

        # --- TCP flags based detectors
        if 'S' in flags and 'A' not in flags and dport:
            # SYN port scan
            ports = self.syn_ports[(src, dst)]
            ports[dport] = now
            for port, seen in list(ports.items()):
                if now - seen > config.SCAN_WINDOW:
                    del ports[port]
            if len(ports) >= config.SCAN_PORT_THRESHOLD:
                events.append({'type': 'syn_scan', 'src': src, 'dst': dst, 'ports': len(ports),
                               'window': config.SCAN_WINDOW, 'proto': 'TCP'})
            if len(self.syn_ports) > 20000:
                self.syn_ports.clear()

            # Host sweep: many distinct destinations from one source
            targets = self.sweep_targets[src]
            targets[dst] = now
            for target, seen in list(targets.items()):
                if now - seen > config.SCAN_WINDOW:
                    del targets[target]
            if len(targets) >= config.HOST_SWEEP_THRESHOLD:
                events.append({'type': 'host_sweep', 'src': src, 'targets': len(targets),
                               'window': config.SCAN_WINDOW, 'proto': 'TCP'})
            if len(self.sweep_targets) > 20000:
                self.sweep_targets.clear()

            # Beaconing: periodic connections to the same destination port
            self._track_beacon(src, dst, dport, now, events)

        if 'R' in flags:
            dq = self.rst_events[(src, dst)]
            dq.append(now)
            while dq and now - dq[0] > 10:
                dq.popleft()
            if len(dq) >= config.RST_FLOOD_THRESHOLD:
                events.append({'type': 'rst_flood', 'src': src, 'dst': dst, 'count': len(dq), 'window': 10})
            if len(self.rst_events) > 20000:
                self.rst_events.clear()

        # --- ICMP tunnel
        if proto == 'ICMP' and details.get('type') == 8:
            payload_len = int(p.get('payload_size') or 0)
            if payload_len >= config.ICMP_TUNNEL_MIN_BYTES:
                dq = self.icmp_events[(src, dst)]
                dq.append((now, payload_len))
                while dq and now - dq[0][0] > 30:
                    dq.popleft()
                if len(dq) >= config.ICMP_TUNNEL_MIN:
                    avg = int(sum(size for _, size in dq) / len(dq))
                    events.append({'type': 'icmp_tunnel', 'src': src, 'dst': dst, 'count': len(dq),
                                   'avg_payload': avg, 'window': 30})
                if len(self.icmp_events) > 20000:
                    self.icmp_events.clear()

        # --- ARP spoofing
        if proto == 'ARP' and details.get('operation') == 'Reply':
            mac = details.get('hwsrc')
            known = self.arp_table.get(src)
            if known and mac and known != mac:
                events.append({'type': 'arp_spoof', 'src': src, 'dst': dst, 'old_mac': known, 'new_mac': mac})
            if mac:
                self.arp_table[src] = mac
            if len(self.arp_table) > 20000:
                self.arp_table.clear()

        # --- Threat intelligence
        bl = enrich.blocklist()
        if len(bl):
            for ip in {dst, src}:
                if not ip:
                    continue
                hit = bl.match_ip(ip)
                if hit:
                    events.append({'type': 'threat_intel', 'src': src, 'dst': dst, 'indicator': ip,
                                   'indicator_type': 'ip', 'list': hit, 'target': ip})
            names = [details.get('sni'), details.get('query'), (p.get('http_info') or {}).get('host')]
            for name in dict.fromkeys(n for n in names if n):
                hit = bl.match_domain(name)
                if hit:
                    events.append({'type': 'threat_intel', 'src': src, 'dst': dst, 'indicator': name,
                                   'indicator_type': 'domain', 'list': hit, 'target': name})

        # --- Cleartext / legacy services
        if dport in CLEARTEXT_PORTS and proto in ('TCP', 'UDP'):
            events.append({'type': 'cleartext_service', 'src': src, 'dst': dst, 'dport': dport, 'proto': proto})

        # --- DNS
        if proto == 'DNS':
            self._detect_dns(p, details, src, dst, now, events)

        # --- TLS ClientHello
        tls = details.get('tls')
        if isinstance(tls, dict):
            ja3 = (tls.get('ja3') or '').lower()
            sni = tls.get('sni') or ''
            events.append({'type': 'tls_hello', 'src': src, 'dst': dst, 'sni': sni,
                           'version': tls.get('version', ''), 'ja3': ja3, 'alpn': tls.get('alpn', ''),
                           'cipher_count': tls.get('cipher_count', 0)})
            if ja3 and ja3 in self.ja3_blocklist:
                events.append({'type': 'ja3_match', 'src': src, 'dst': dst, 'sni': sni, 'ja3': ja3,
                               'label': self.ja3_blocklist[ja3]})

        # --- HTTP requests
        http_info = p.get('http_info')
        if http_info and http_info.get('type') == 'request':
            events.append({'type': 'http_request', 'src': src, 'dst': dst, 'dport': dport or 80,
                           'method': http_info.get('method', ''), 'host': http_info.get('host', ''),
                           'path': http_info.get('path', ''), 'user_agent': http_info.get('user_agent', '')})

        # --- Threat Intelligence IOC feed matching (IP / Domain / JA3)
        ti = threat_feeds.get_manager()
        for candidate_ip in (dst, src):
            hit = ti.match_ip(candidate_ip)
            if hit:
                events.append({'type': 'threat_intel_match', 'src': src, 'dst': dst,
                               'indicator': hit['indicator'], 'kind': 'ip',
                               'feed': hit['feed'], 'threat': hit['threat']})
                break
        for dom in (details.get('query'), details.get('sni'), (http_info or {}).get('host')):
            hit = ti.match_domain(dom)
            if hit:
                events.append({'type': 'threat_intel_match', 'src': src, 'dst': dst,
                               'indicator': hit['indicator'], 'kind': 'domain',
                               'feed': hit['feed'], 'threat': hit['threat']})
                break
        if isinstance(tls, dict) and tls.get('ja3'):
            hit = ti.match_ja3(tls.get('ja3'))
            if hit:
                events.append({'type': 'threat_intel_match', 'src': src, 'dst': dst,
                               'indicator': hit['indicator'], 'kind': 'ja3',
                               'feed': hit['feed'], 'threat': hit['threat']})
        # CISA KEV / CVE references in HTTP paths or cleartext payloads
        cve_text = ' '.join(str(x) for x in (
            (http_info or {}).get('path', ''), (http_info or {}).get('user_agent', ''),
            p.get('payload') or '') if x)
        for cve in sorted({m.upper() for m in re.findall(r'\bCVE-\d{4}-\d{4,}\b', cve_text, re.I)}):
            hit = ti.match_cve(cve)
            if hit:
                events.append({'type': 'threat_intel_match', 'src': src, 'dst': dst,
                               'indicator': hit['indicator'], 'kind': 'cve',
                               'feed': hit['feed'],
                               'threat': f"{hit.get('name') or 'Known exploited vulnerability'} ({hit.get('vendor', '')} {hit.get('product', '')})".strip()})

        # --- Behavioral baseline anomaly profiling
        if src:
            for anom in baseline.get_profiler().observe(src, dst_ip=dst, dport=dport, size=int(p.get('size') or 0)):
                events.append(anom)

        # --- Data exfiltration (private -> public uploads)
        if src and dst and p.get('size'):
            self._track_exfil(src, dst, int(p.get('size') or 0), events)

        return events

    def _track_beacon(self, src, dst, dport, now, events):
        key = (src, dst, dport)
        b = self.beacons.get(key)
        if b is None:
            if len(self.beacons) > 20000:
                self.beacons.clear()
            self.beacons[key] = b = {'times': deque(maxlen=30), 'last': now}
            b['times'].append(now)
            return
        if now - b['last'] < 1.0:  # retransmission / simultaneous connection
            return
        b['last'] = now
        b['times'].append(now)
        while b['times'] and now - b['times'][0] > 3600:
            b['times'].popleft()
        times = list(b['times'])
        if len(times) < config.BEACON_MIN_CONNECTIONS:
            return
        intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        mean = sum(intervals) / len(intervals)
        if mean <= 0 or not (config.BEACON_MIN_INTERVAL <= mean <= config.BEACON_MAX_INTERVAL):
            return
        variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        jitter = math.sqrt(variance) / mean
        if jitter <= config.BEACON_MAX_JITTER:
            events.append({'type': 'beaconing', 'src': src, 'dst': dst, 'dport': dport,
                           'connections': len(times), 'interval': round(mean, 2), 'jitter': round(jitter, 3),
                           'proto': 'TCP'})

    def _detect_dns(self, p, details, src, dst, now, events):
        qtype = str(details.get('qtype') or '').upper()
        if details.get('type') == 'Query' and details.get('query'):
            domain = str(details['query']).lower().rstrip('.')
            labels = domain.split('.')
            label_len = max((len(l) for l in labels), default=0)
            length = len(domain)
            ent = round(shannon_entropy(domain.replace('.', '')), 2)
            events.append({'type': 'dns_query', 'src': src, 'dst': dst, 'domain': domain, 'qtype': qtype,
                           'length': length, 'label_len': label_len, 'entropy': ent})

            suspicious = (label_len >= config.DNS_TUNNEL_LABEL_LEN or length >= 90 or
                          (qtype in DNS_SUSPICIOUS_QTYPES and length >= 50))
            if suspicious:
                dq = self.dns_susp[src]
                dq.append((now, domain))
                while dq and now - dq[0][0] > 60:
                    dq.popleft()
                if len(dq) >= config.DNS_TUNNEL_MIN_QUERIES:
                    avg_len = int(sum(len(d) for _, d in dq) / len(dq))
                    avg_ent = round(sum(shannon_entropy(d.replace('.', '')) for _, d in dq) / len(dq), 2)
                    events.append({'type': 'dns_tunnel', 'src': src, 'dst': dst, 'queries': len(dq),
                                   'suspicious': len(dq), 'domain': domain, 'window': 60,
                                   'avg_len': avg_len, 'entropy': avg_ent})
                if len(self.dns_susp) > 20000:
                    self.dns_susp.clear()

            if len(labels) >= 2:
                score, label_ent = dga_score(domain)
                if score >= 5:
                    events.append({'type': 'dga_domain', 'src': src, 'dst': dst, 'domain': domain,
                                   'score': score, 'entropy': label_ent})

        elif details.get('type') == 'Response' and details.get('rcode') == 3:
            client = dst
            dq = self.nxdomain[client]
            dq.append(now)
            while dq and now - dq[0] > 60:
                dq.popleft()
            if len(dq) >= config.NXDOMAIN_THRESHOLD:
                events.append({'type': 'nxdomain_burst', 'src': client, 'dst': src, 'count': len(dq), 'window': 60})
            if len(self.nxdomain) > 20000:
                self.nxdomain.clear()

    def _track_exfil(self, src, dst, size, events):
        src_priv, dst_priv = is_private_ip(src), is_private_ip(dst)
        if src_priv and not dst_priv:
            key = (src, dst)
        elif dst_priv and not src_priv:
            key = (dst, src)
        else:
            return
        if len(self.exfil) > 20000:
            self.exfil.clear()
        rec = self.exfil.get(key)
        if rec is None:
            self.exfil[key] = rec = {'out': 0, 'in': 0}
        if key[0] == src:
            rec['out'] += size
        else:
            rec['in'] += size
        if rec['out'] >= config.EXFIL_BYTES and rec['out'] >= rec['in'] * config.EXFIL_RATIO:
            events.append({'type': 'data_exfil', 'src': key[0], 'dst': key[1],
                           'bytes_out': rec['out'], 'bytes_in': rec['in'],
                           'ratio': round(rec['out'] / max(rec['in'], 1), 1),
                           'bytes_out_h': fmt_bytes(rec['out']), 'bytes_in_h': fmt_bytes(rec['in'])})
            rec['out'] = 0
            rec['in'] = 0


_active_engine = None


def set_active_engine(engine):
    """Register the engine used by the metrics endpoint."""
    global _active_engine
    _active_engine = engine
    return engine


def get_active_engine():
    return _active_engine

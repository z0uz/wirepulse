"""Encrypted Traffic Analysis (ETA) without decryption.

Detects malicious encrypted C2 beaconing, SNI-vs-DNS mismatches (domain fronting / DoH bypass /
hardcoded IP C2), DoH / DoT / Tor / VPN tunnels, and uniform fixed-size encrypted padding
anomalies using purely passive packet metadata — no ``SSLKEYLOGFILE`` required.
"""
import math
from collections import defaultdict
from datetime import datetime

from netmon.state import monitor_data

DOH_IPS = {
    '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
    '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15',
}
DOH_SNIS = {
    'dns.google', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com',
    'dns.quad9.net', 'doh.opendns.com', 'dns.adguard-dns.com', 'dns.nextdns.io',
}
TOR_PORTS = {9001, 9030, 9050, 9051, 9150}
VPN_PORTS = {1194, 51820, 4500, 500}
ENCRYPTED_PORTS = {443, 8443, 993, 995, 465, 853, 22}


def _parse_ts(pkt):
    for key in ('epoch', 'ts'):
        val = pkt.get(key)
        if isinstance(val, (int, float)) and val > 0:
            return float(val)
    raw = pkt.get('full_timestamp') or pkt.get('timestamp') or ''
    if isinstance(raw, str) and raw:
        try:
            return datetime.fromisoformat(raw.replace('Z', '+00:00')).timestamp()
        except ValueError:
            pass
    return None


def analyze_encrypted_traffic(packets=None):
    """Run passive Encrypted Traffic Analysis over captured packets."""
    if packets is None:
        with monitor_data['lock']:
            packets = [dict(p) for p in monitor_data['packets']]

    dns_seen_by_src = defaultdict(set)
    all_dns_domains = set()
    enc_flows = defaultdict(list)  # (src, dst, dport) -> [(ts, size)]
    sni_mismatches = []
    seen_sni_mismatch = set()
    tunnel_indicators = []
    seen_tunnels = set()

    # Pass 1: collect all DNS queries per host
    for p in packets:
        dom = (p.get('dns_query') or (p.get('details') or {}).get('dns_query') or '').strip().lower().rstrip('.')
        if dom:
            src = p.get('src_ip') or ''
            if src:
                dns_seen_by_src[src].add(dom)
            all_dns_domains.add(dom)

    # Pass 2: inspect encrypted flows, SNI-vs-DNS, and DoH/DoT/Tor/VPN
    for p in packets:
        src = p.get('src_ip') or ''
        dst = p.get('dst_ip') or ''
        dport = int(p.get('dst_port') or 0)
        proto = str(p.get('protocol') or '').upper()
        details = p.get('details') if isinstance(p.get('details'), dict) else {}
        sni = (p.get('tls_sni') or details.get('sni') or '').strip().lower().rstrip('.')
        size = int(p.get('size') or 0)
        ts = _parse_ts(p)

        is_enc = proto in ('HTTPS', 'TLS', 'SSH', 'QUIC') or dport in ENCRYPTED_PORTS or bool(sni)
        if is_enc and src and dst:
            enc_flows[(src, dst, dport)].append((ts, size))

        # SNI-vs-DNS mismatch (TLS SNI never resolved via standard DNS by this host)
        if sni and src and sni not in dns_seen_by_src.get(src, set()):
            key = (src, dst, sni)
            if key not in seen_sni_mismatch:
                seen_sni_mismatch.add(key)
                sni_mismatches.append({
                    'src_ip': src, 'dst_ip': dst, 'dst_port': dport, 'sni': sni,
                    'severity': 'medium',
                    'reason': 'TLS SNI observed without prior DNS resolution from this host (possible DoH bypass, hardcoded IP, or domain fronting)',
                })

        # DoH / DoT / Tor / VPN detection
        if dport == 443 and (dst in DOH_IPS or sni in DOH_SNIS):
            key = ('DoH', src, dst)
            if key not in seen_tunnels:
                seen_tunnels.add(key)
                tunnel_indicators.append({
                    'kind': 'DoH (DNS-over-HTTPS)', 'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                    'sni': sni, 'severity': 'medium',
                    'reason': 'Encrypted DNS-over-HTTPS bypasses local DNS monitoring',
                })
        elif dport == 853:
            key = ('DoT', src, dst)
            if key not in seen_tunnels:
                seen_tunnels.add(key)
                tunnel_indicators.append({
                    'kind': 'DoT (DNS-over-TLS)', 'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                    'sni': sni, 'severity': 'low',
                    'reason': 'Encrypted DNS-over-TLS connection on port 853',
                })
        elif dport in TOR_PORTS:
            key = ('TOR', src, dst, dport)
            if key not in seen_tunnels:
                seen_tunnels.add(key)
                tunnel_indicators.append({
                    'kind': 'Tor Relay / SOCKS', 'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                    'sni': sni, 'severity': 'high',
                    'reason': f'Traffic to Tor directory/relay port {dport}',
                })
        elif dport in VPN_PORTS:
            key = ('VPN', src, dst, dport)
            if key not in seen_tunnels:
                seen_tunnels.add(key)
                tunnel_indicators.append({
                    'kind': 'VPN Tunnel', 'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                    'sni': sni, 'severity': 'low',
                    'reason': f'Encrypted VPN tunnel traffic on port {dport}',
                })

    # Pass 3: Inter-arrival jitter periodicity (C2 beacons) + uniform packet-size anomalies
    beacons = []
    size_anomalies = []
    for (src, dst, dport), obs in enc_flows.items():
        if len(obs) >= 5:
            times = sorted(t for t, _ in obs if t is not None)
            if len(times) >= 5:
                iats = [times[i] - times[i - 1] for i in range(1, len(times)) if times[i] > times[i - 1]]
                if len(iats) >= 4:
                    mean_iat = sum(iats) / len(iats)
                    if mean_iat >= 0.5:
                        var = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
                        cv = math.sqrt(var) / mean_iat
                        if cv <= 0.25:
                            score = round(max(0.0, min(100.0, (1.0 - cv) * 100.0)), 1)
                            beacons.append({
                                'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                                'packets': len(obs),
                                'mean_interval_s': round(mean_iat, 2),
                                'jitter_cv': round(cv, 3),
                                'periodicity_score': score,
                                'severity': 'high' if score >= 85 else 'medium',
                                'hint': 'Periodic encrypted beacon cadence (Cobalt Strike / Sliver / C2-like)',
                            })

        if len(obs) >= 8:
            sizes = [sz for _, sz in obs if sz > 0]
            if len(sizes) >= 8:
                mean_sz = sum(sizes) / len(sizes)
                std_sz = math.sqrt(sum((s - mean_sz) ** 2 for s in sizes) / len(sizes))
                if std_sz < 12.0 and mean_sz >= 60:
                    size_anomalies.append({
                        'src_ip': src, 'dst_ip': dst, 'dst_port': dport,
                        'packets': len(sizes),
                        'mean_size': round(mean_sz, 1),
                        'size_std': round(std_sz, 2),
                        'severity': 'medium',
                        'reason': 'Unusually uniform fixed-size encrypted packets (possible C2 keepalive/padding)',
                    })

    beacons.sort(key=lambda x: -x['periodicity_score'])
    return {
        'encrypted_flows_analyzed': len(enc_flows),
        'beacons': beacons[:25],
        'sni_mismatches': sni_mismatches[:25],
        'tunnels': tunnel_indicators[:25],
        'size_anomalies': size_anomalies[:25],
        'total_findings': len(beacons) + len(sni_mismatches) + len(tunnel_indicators) + len(size_anomalies),
    }

# Detection Rules

NetMon v3 ships with a stateful behavioral detection engine and a YAML rule layer. The engine
turns packets into normalized **events** (port scan, beaconing, DNS tunnel, …) and every enabled
rule whose `event` and `when` conditions match produces an **alert** with a MITRE ATT&CK mapping,
evidence, remediation advice, dedupe fingerprint and cooldown.

- Built-in rules: [`netmon/rulepacks/builtin.yml`](../netmon/rulepacks/builtin.yml) (`NETMON-001` … `NETMON-018`)
- Custom rules: `$NETMON_DATA_DIR/rules/*.yml` (or `*.yaml`/`*.json`), plus files/directories passed with `--rules PATH`
- Reload without restarting: **Detections → Reload rules** in the dashboard or `POST /api/rules/reload`
- Validate before saving: `POST /api/rules/validate`
- Disable the whole engine: `--no-detections` or `NETMON_DETECTIONS=0`

## Rule schema

Rules live under a top-level `rules:` list (a bare list is also accepted):

```yaml
version: 1
rules:
  - id: NETMON-001                    # required, unique; custom rules with a built-in id override it
    title: TCP SYN Port Scan          # short name (templated)
    description: One source probed many destination ports on a single host in a short window.
    severity: high                    # info | low | medium | high | critical
    event: syn_scan                   # event type emitted by the engine, or "*" for any event
    when:                             # optional; all conditions must match, at least one "any" must match
      all:
        - field: ports
          gte: 15
      any:
        - field: proto
          in: [TCP]
    dedupe: [src, dst]                # fields that form the cooldown fingerprint (default: [src, dst])
    message: "{src} sent SYN to {ports} ports on {dst} within {window}s"
    mitre: [T1046]                    # ATT&CK technique IDs; expanded to {id, technique, tactic}
    tags: [scan, discovery, network]
    remediation: Restrict exposed services with a firewall...
    references: [https://attack.mitre.org/techniques/T1046/]
    enabled: true                     # set false to disable a built-in or custom rule
```

| Field | Required | Description |
|---|---|---|
| `id` | ✅ | Unique rule identifier (e.g. `CUSTOM-001`). A custom rule with the same `id` as a built-in replaces it. |
| `title` | recommended | Alert title. May use `{field}` placeholders (e.g. `Cleartext Credential Exposure: {kind}`). |
| `description` | – | Longer explanation shown in the rule browser. |
| `severity` | – | `info`, `low`, `medium`, `high` or `critical` (default `medium`). |
| `event` | – | Event type to match, or `*` (default) for any event. |
| `when` | – | `{all: [cond, ...], any: [cond, ...]}`. Empty or omitted matches every event of that type. |
| `dedupe` | – | List of event fields used to build the cooldown fingerprint. Default `[src, dst]`. |
| `message` | – | Alert message template; missing fields render as empty strings. |
| `mitre` | – | List of ATT&CK IDs (`T1046`, `T1071.004`, …). Unknown IDs are kept with a placeholder name. |
| `tags` | – | Free-form labels for filtering and reports. |
| `remediation` | – | Defensive guidance included in alerts, notifications and incident reports (templated). |
| `references` | – | List of URLs. |
| `enabled` | – | Default `true`. `false` disables the rule (useful to turn off a built-in rule). |

### Field paths

`field:` supports top-level event keys and dotted nested keys (`http.path`, `tls.version`). The
engine adds `src`, `dst`, `dport` and `target` to every event before matching, so rules can
reference them even if the detector did not set them explicitly.

### Operators

A condition is `{field: <name>, <operator>: <value>}`. Multiple operators in one condition are
AND-ed. String comparisons for `in`, `contains`, `startswith`, `endswith` are case-insensitive.

| Operator | Meaning |
|---|---|
| `eq` / `ne` | Equal / not equal. Numbers compare numerically, booleans as booleans, everything else as strings. |
| `in` / `not_in` | Value is (not) in the given list. |
| `contains` / `not_contains` | Case-insensitive substring test. |
| `startswith` / `endswith` | Case-insensitive prefix/suffix test. |
| `regex` / `not_regex` | Python `re.search` match (inline flags like `(?i)` allowed). |
| `gte` / `lte` / `gt` / `lt` | Numeric comparisons. |
| `exists` | `true` requires a non-empty value; `false` requires a missing/empty value. |
| `cidr` / `not_cidr` | IP address is (not) inside the given CIDR or list of CIDRs. |

Example: alert on any DNS query to a domain matching a regex, from a specific subnet:

```yaml
- id: CUSTOM-100
  title: DNS query to suspicious TLD from finance subnet
  severity: medium
  event: dns_query
  when:
    all:
      - field: src
        cidr: 10.20.30.0/24
      - field: domain
        regex: '(?i)\.(top|xyz|click)$'
  message: "{src} resolved {domain} via {dst}"
  mitre: [T1071.004]
  tags: [dns, custom]
```

## Event types and fields

| Event | Emitted when | Fields |
|---|---|---|
| `syn_scan` | A source sends SYN packets to ≥ `NETMON_SCAN_PORT_THRESHOLD` (15) distinct ports on one destination within `SCAN_WINDOW` (60 s). | `src`, `dst`, `ports`, `window`, `proto` |
| `host_sweep` | A source contacts ≥ `NETMON_HOST_SWEEP_THRESHOLD` (20) distinct hosts within 60 s. | `src`, `targets`, `window`, `proto` |
| `rst_flood` | ≥ `NETMON_RST_FLOOD_THRESHOLD` (30) RST packets between a pair within 10 s. | `src`, `dst`, `count`, `window` |
| `icmp_tunnel` | ≥ `NETMON_ICMP_TUNNEL_MIN` (10) ICMP echo requests with payload ≥ `NETMON_ICMP_TUNNEL_MIN_BYTES` (100 B) in 30 s. | `src`, `dst`, `count`, `avg_payload`, `window` |
| `arp_spoof` | An IP's MAC address changes in ARP replies. | `src`, `dst`, `old_mac`, `new_mac` |
| `threat_intel` | A source/destination IP or domain (SNI, DNS query, HTTP Host) matches a loaded blocklist. | `src`, `dst`, `indicator`, `indicator_type` (`ip`/`domain`), `list`, `target` |
| `cleartext_service` | Traffic to a legacy cleartext port (21, 23, 25, 110, 143, 389, 445, 139, 135, 6379). | `src`, `dst`, `dport`, `proto` |
| `credential_exposure` | The redacted secret audit finds cleartext credentials or weak auth. | `src`, `dst`, `dport`, `kind`, `severity`, `redacted_detail`, `remediation`, `target` |
| `tls_hello` | A TLS ClientHello is decoded. | `src`, `dst`, `sni`, `version`, `ja3`, `alpn`, `cipher_count` |
| `ja3_match` | The ClientHello JA3 hash is in the blocklist (`netmon/data/ja3_blocklist.txt` or `NETMON_JA3_BLOCKLIST`). | `src`, `dst`, `sni`, `ja3`, `label` |
| `http_request` | An HTTP request is decoded. | `src`, `dst`, `dport`, `method`, `host`, `path`, `user_agent` |
| `beaconing` | ≥ `NETMON_BEACON_MIN_CONNECTIONS` (6) connections to the same `dst:dport` with a stable interval (jitter ≤ `NETMON_BEACON_MAX_JITTER`, default 0.25) between 3 s and 600 s. | `src`, `dst`, `dport`, `connections`, `interval`, `jitter`, `proto` |
| `dns_query` | Any DNS query. | `src`, `dst`, `domain`, `qtype`, `length`, `label_len`, `entropy` |
| `dns_tunnel` | ≥ `NETMON_DNS_TUNNEL_MIN_QUERIES` (8) suspicious queries (label ≥ 40 chars, name ≥ 90 chars, or TXT/NULL/ANY ≥ 50 chars) from one source in 60 s. | `src`, `dst`, `queries`, `suspicious`, `domain`, `window`, `avg_len`, `entropy` |
| `dga_domain` | A DNS query domain has a DGA score ≥ 5. | `src`, `dst`, `domain`, `score`, `entropy` |
| `nxdomain_burst` | ≥ `NETMON_NXDOMAIN_THRESHOLD` (10) NXDOMAIN responses to one client in 60 s. | `src`, `dst`, `count`, `window` |
| `data_exfil` | A private host uploads ≥ `NETMON_EXFIL_BYTES` (5 MB) to a public host with an out/in ratio ≥ `NETMON_EXFIL_RATIO` (5). | `src`, `dst`, `bytes_out`, `bytes_in`, `ratio`, `bytes_out_h`, `bytes_in_h` |

Thresholds are read from `netmon/config.py` at runtime and can be tuned with environment variables
or `netmon.yaml` (see [`docs/DEPLOYMENT.md`](DEPLOYMENT.md#detection-thresholds)).

## Built-in rules

| ID | Severity | Event | Title | MITRE ATT&CK |
|---|---|---|---|---|
| `NETMON-001` | high | `syn_scan` | TCP SYN Port Scan | T1046 |
| `NETMON-002` | medium | `host_sweep` | Host Sweep | T1018, T1595.001 |
| `NETMON-003` | critical | `arp_spoof` | ARP Spoofing / MITM | T1557.002 |
| `NETMON-004` | high | `threat_intel` | Threat Intelligence Match | T1071 |
| `NETMON-005` | low | `cleartext_service` | Cleartext / Legacy Service | T1021 |
| `NETMON-006` | high | `credential_exposure` | Cleartext Credential Exposure: {kind} | T1552, T1040 |
| `NETMON-007` | medium | `credential_exposure` | Cleartext Weak Auth Exposure: {kind} | T1552 |
| `NETMON-008` | high | `beaconing` | C2 Beaconing Pattern | T1071, T1571 |
| `NETMON-009` | high | `dns_tunnel` | DNS Tunneling | T1071.004, T1572 |
| `NETMON-010` | medium | `dga_domain` | Algorithmically Generated Domain (DGA) | T1568.002 |
| `NETMON-011` | medium | `nxdomain_burst` | NXDOMAIN Burst | T1568 |
| `NETMON-012` | high | `data_exfil` | Data Exfiltration (Large Outbound Transfer) | T1041, T1048 |
| `NETMON-013` | medium | `tls_hello` | Legacy TLS Version (SSL 3.0 / TLS 1.0 / 1.1) | T1573 |
| `NETMON-014` | high | `ja3_match` | Known Malicious JA3 Fingerprint: {label} | T1071.001, T1573 |
| `NETMON-015` | high | `icmp_tunnel` | ICMP Tunneling | T1048, T1095 |
| `NETMON-016` | medium | `rst_flood` | TCP RST Flood | T1498.001 |
| `NETMON-017` | medium | `http_request` | Vulnerability Scanner User-Agent (sqlmap, nikto, nmap, nuclei, …) | T1595.002 |
| `NETMON-018` | low | `dns_query` | Long DNS Query (Possible Tunneling) | T1071.004 |

To disable a noisy built-in rule, add a custom rule with the same `id` and `enabled: false` (or
edit the rule in the dashboard's Detections → Rule editor, which saves to `custom.yml`):

```yaml
rules:
  - id: NETMON-005
    enabled: false
```

## Alert lifecycle, cooldowns and suppression

1. **Cooldown / dedupe** — When a rule fires, the engine stores `rule_id|dedupe fields…` for
   `NETMON_ALERT_COOLDOWN` seconds (default 300). The same fingerprint does not fire again until
   the cooldown expires. Configure `dedupe` to change the granularity (e.g. `[src]` for one alert
   per source, or `[src, dst, dport]`).
2. **Suppression** — Before raising an alert the engine checks active suppressions
   (rule id or `*`, optional source and/or destination, expiry time). Suppressed events increment
   `netmon_alerts_suppressed_total`. Manage suppressions from an alert ("Suppress") or via
   `GET/POST /api/suppressions`, `DELETE /api/suppressions/<id>`.
3. **Lifecycle** — Each alert starts as `new`. Analysts can move it to `acked` or `resolved` and
   attach a note (`PATCH /api/alerts/<uid>`). Changes are persisted to SQLite when
   `NETMON_PERSIST` is enabled and broadcast over SSE (`alert_update`).
4. **Notifications** — New alerts are queued to configured channels (`netmon/notify.py`) subject
   to `NETMON_NOTIFY_MIN_SEVERITY` and `NETMON_NOTIFY_COOLDOWN`. See `docs/DEPLOYMENT.md`.

## Testing a rule

Validate without saving:

```bash
curl -u admin:PASS -H 'Content-Type: application/json' \
  -d '{"id":"CUSTOM-1","title":"Test","severity":"low","event":"dns_query",
       "when":{"all":[{"field":"domain","endswith":".test"}]}}' \
  http://localhost:9000/api/rules/validate
```

Save it (writes to `$NETMON_DATA_DIR/rules/custom.yml` and reloads the engine):

```bash
curl -u admin:PASS -H 'Content-Type: application/json' \
  -d '{"id":"CUSTOM-1","title":"Test","severity":"low","event":"dns_query",
       "when":{"all":[{"field":"domain","endswith":".test"}]},
       "message":"{src} queried {domain}"}' \
  http://localhost:9000/api/rules
```

Then replay a capture that exercises the rule:

```bash
python3 advanced_packet_monitor.py --replay samples/demo.pcap
```

or add a unit test that calls `DetectionEngine(...).evaluate(packet_info, now=...)` — see
`tests/test_detections.py`.

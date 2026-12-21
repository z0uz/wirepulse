# Advanced Packet Monitor (NetMon)

**Self-hosted network security console: live capture, YAML + MITRE ATT&CK detections, alert triage, multi-provider AI analyst, incident reports and a raw-text PCAP analyzer — in one Python package.**

[![CI](https://github.com/z0uz/advanced-packet-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/z0uz/advanced-packet-monitor/actions/workflows/ci.yml)
[![CodeQL](https://github.com/z0uz/advanced-packet-monitor/actions/workflows/codeql.yml/badge.svg)](https://github.com/z0uz/advanced-packet-monitor/actions/workflows/codeql.yml)
[![Version](https://img.shields.io/badge/version-3.0.0-blue.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED.svg)](Dockerfile)

> ⚠️ **Only use this on networks you own or are explicitly authorized to monitor.** Some start
> scripts use ARP spoofing (MITM). See [SECURITY.md](SECURITY.md).

![Overview Dashboard](docs/dashboard-overview.png)

<details>
<summary>More screenshots (Secret &amp; Encryption Audit, PCAP Lab)</summary>

![Secret & Encryption Audit](docs/dashboard-secret-audit.png)

![PCAP Lab](docs/dashboard-pcap-tab.png)

</details>

---

## What's new in v3.0

NetMon v3 turns the live packet viewer into a detection and response console while staying
backward compatible with v2 flags, environment variables, Basic auth and the `/api/full-stats`
shape.

| Area | Highlights |
|---|---|
| **Detections** | YAML rule engine, **18 built-in rules** (`NETMON-001` … `NETMON-018`), stateful detectors (SYN scan, host sweep, C2 beaconing, DNS tunneling, DGA, NXDOMAIN burst, data exfiltration, ARP spoofing, ICMP tunnel, RST flood, legacy TLS, JA3 blocklist, scanner user-agents, cleartext credential exposure), **MITRE ATT&CK** mapping, custom rules + live editor |
| **Alerting** | Lifecycle (`new` → `acked` → `resolved`), analyst notes, dedupe cooldowns, time-boxed suppressions, **webhook / Slack / Discord / Telegram / ntfy / email** notifications, test button |
| **Real-time** | **SSE** stream at `/api/events` (alerts, updates, leaks, capture state, rules, stats) with polling fallback, **packet search**, pause/resume |
| **AI Analyst** | Multi-provider LLM: **Ollama, OpenAI-compatible, Anthropic, Gemini**; streaming chat grounded in live context; incident reports in Markdown/HTML/JSON with optional AI assessment |
| **Security** | Login page with signed session cookies + **CSRF**, hashed passwords (`NETMON_PASSWORD_HASH`), **API tokens** (hashed, revocable, `admin`/`viewer` roles), per-IP login lockout, optional TLS, security headers, cross-origin blocking, Waitress production server |
| **Operations** | YAML/JSON config file, `--config`/`--bpf`/`--rules`/`--tls-cert`/`--server`, `/healthz`, **Prometheus `/metrics`**, Docker Compose, systemd unit, log rotation |
| **Dashboard** | New **Detections**, **AI Analyst**, **Reports**, **Settings**, **API Tokens** tabs; MITRE badges, search, rule editor, suppressions, incident export |

See [CHANGELOG.md](CHANGELOG.md) for the complete list.

---

## Features

### Detection & response
- **YAML rules with 17 operators** — `eq`, `ne`, `in`, `not_in`, `contains`, `not_contains`, `startswith`, `endswith`, `regex`, `not_regex`, `gte`, `lte`, `gt`, `lt`, `exists`, `cidr`, `not_cidr`; `all`/`any` blocks; nested fields; safe `{field}` templating; per-rule `dedupe` fingerprints.
- **Stateful behavioral detectors** over sliding windows:
  - TCP SYN port scan, host sweep, RST flood
  - C2 beaconing (interval regularity / jitter analysis)
  - DNS tunneling (label length, name length, entropy, TXT/NULL/ANY), DGA scoring, NXDOMAIN bursts
  - Data exfiltration (private → public upload ratio/size), ICMP tunneling
  - ARP spoofing / MITM (IP → MAC changes)
  - Threat-intel hits against free blocklists
  - Legacy TLS versions and **JA3** fingerprint blocklist
  - Vulnerability scanner user-agents, long DNS queries
  - Cleartext credential exposure from the redacted secret audit
- **MITRE ATT&CK** mapping on every rule and alert (`T1046`, `T1557.002`, `T1071.004`, …), with ATT&CK coverage in incident reports.
- **Custom rules** in `$NETMON_DATA_DIR/rules/` or via `--rules PATH`; override or disable built-in rules by `id`; validate, save and reload from the dashboard or API.
- **Alert lifecycle**: acknowledge/resolve, notes, filters and search, dedupe cooldown, suppressions by rule/source/destination with expiry. Persisted to SQLite.
- **Alert grouping**: repeated alerts with the same fingerprint can be grouped with counts and first/last-seen spans (`GET /api/alerts?grouped=1` and the dashboard toggle).
- **Allowlists**: trusted CIDRs/domains/MACs/rule IDs (`allowlist:` config section or `NETMON_ALLOWLIST_*`) suppress expected noise without hiding internal→external traffic.
- **Retention & WAL**: SQLite runs in WAL mode with indexed history and automatic pruning (`NETMON_RETENTION_DAYS`, default 30 days).
- **Notifications** to generic JSON webhooks, Slack, Discord, Telegram, ntfy and email (SMTP/STARTTLS/SSL) with severity threshold, per-rule cooldown and a non-blocking delivery queue.

### AI analyst
- **Bring your own LLM**: local **Ollama** (default, private), any **OpenAI-compatible** API (OpenAI, Groq, OpenRouter, Azure, LM Studio, vLLM, …), **Anthropic** and **Google Gemini**, with auto-detection.
- **Streaming chat** in the dashboard grounded in live stats, recent alerts and top domains.
- **Background traffic summaries**, **PCAP report assessments** and **incident assessments**.
- Privacy by design: only metadata and redacted findings are sent — never raw payloads or secrets.

### Dashboard
- Single self-contained HTML page (no CDNs) served by Flask.
- **Overview** bento: live throughput chart, protocol mix donut, KPI cards, hygiene grade, top talkers, recent alerts.
- **Detections**: alert triage with severity/status filters, search, acknowledge/resolve, notes, one-click suppress, suppression manager, rule browser and rule editor.
- **AI Analyst**: provider status and streaming chat.
- **Reports**: incident report preview with optional AI assessment, Markdown/HTML download.
- **Settings**: effective configuration, thresholds, auth mode, notification channels and test button.
- **API Tokens**: create, list and revoke automation tokens.
- **Packet inspection (Wireshark-style)**: full protocol layer tree, raw frame hex dump, payload preview/hex, one-click **Deep Dissect** via `tshark -V` when installed, **Follow TCP/UDP Stream** with secret redaction, and a **Wireshark display-filter** search bar (`tshark -Y`, with a Python fallback parser for common fields).
- **Live Activity**, **Secret Audit**, **Devices**, **Connections**, **Packets** (with search), **Sites & DNS**, **Cleartext HTTP**, **PCAP Lab**, **History**.
- Live updates over SSE with polling fallback, pause/resume capture button, sign-out.

### Live monitoring
- Scapy capture of IPv4, IPv6, ARP, ICMP, TCP, UDP, DNS, HTTP, TLS SNI and Wi-Fi monitor-mode frames.
- HTTP and TLS ClientHello reassembled from TCP streams (including out-of-order segments); TLS 1.3, ALPN, cipher count and JA3 extracted.
- **Redacted cleartext secret & encryption hygiene audit**: flags unencrypted HTTP Basic/Bearer/Digest/API-key headers, cookies, URL/body passwords, API keys/tokens (AWS, GitHub, GitLab, Slack, Google, SendGrid, npm/PyPI, DB URLs, JWTs, PEM keys) and legacy cleartext auth (FTP, Telnet, POP3, IMAP, SMTP, LDAP, Redis, SNMP v1/v2c). **Never stores or displays raw secrets**; A+–F hygiene grade; exportable Markdown/JSON report.
- Enrichment: MAC vendor (Wireshark OUI), country/ASN (DB-IP lite or MaxMind `.mmdb`), threat-intel blocklists (abuse.ch Feodo, Emerging Threats, Spamhaus DROP, CERT.pl).
- History in SQLite (alerts, DNS, HTTP, devices, sites) searchable in the **History** tab.
- Export live capture to `.pcap`, save packets to disk (`-w`), replay a capture into the dashboard (`--replay`), optional BPF filter (`--bpf`).

### Raw-text PCAP analysis (no root needed)
- Works on `.pcap` and `.pcapng`; uses `tshark` dissectors when installed, otherwise Scapy.
- Report sections: file info (hashes, counts, rates), protocol hierarchy and layer stacks, conversations/endpoints, DNS, HTTP (headers, decoded bodies), TLS ClientHello/ServerHello (SNI, ALPN, versions, ciphers, JA3/JA3S), cleartext credentials, IOCs, alerts (scans, sweeps, ARP spoof, DNS tunneling/DGA, NXDOMAIN bursts, RST floods, cleartext protocols, uploads), tshark hierarchy/expert info, every TCP/UDP stream as text, and a full per-packet decode with hex dump.
- **PCAP Lab** in the dashboard: drag-and-drop upload, background jobs with progress, search, preview, `.txt` download, AI assessment, TTL cleanup.

---

## Quick start

```bash
git clone https://github.com/z0uz/advanced-packet-monitor.git
cd advanced-packet-monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 advanced_packet_monitor.py --version
```

Try it immediately without root using the bundled synthetic capture (HTTP, FTP, SMTP, Telnet,
TLS, DNS, SNMP, a port scan and ARP spoofing):

```bash
python3 advanced_packet_monitor.py --replay samples/demo.pcap --password demo
# open http://localhost:9000  (user: admin, password: demo)
```

Live capture (root or `CAP_NET_RAW`):

```bash
sudo python3 advanced_packet_monitor.py -i wlan0
sudo python3 advanced_packet_monitor.py -i eth0 --host 0.0.0.0 --password 'long-random-password'
```

Install as a package for the `netmon`, `pcap-analyzer` and `netmon-intel` commands:

```bash
pip install '.[extras]'      # adds maxminddb + brotli
netmon --version
```

Optional system tools: `sudo apt install tshark tcpdump` (richer decode, BPF filtering). Optional AI:
`curl -fsSL https://ollama.com/install.sh | sh && ollama pull qwen2.5-coder:3b` (or any cloud
provider — see [AI_SETUP.md](AI_SETUP.md)).

Requires Python 3.9+ (CI tests 3.9–3.13). Live capture needs root/`CAP_NET_RAW`; PCAP analysis,
replay and tests do not.

---

## Docker

```bash
docker build -t netmon .
docker run -d --name netmon --restart unless-stopped \
  --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v netmon-data:/data -e NETMON_PASSWORD=change-me \
  netmon -i eth0
```

Or with Compose (see [`docker-compose.yml`](docker-compose.yml)):

```bash
NETMON_PASSWORD=change-me NETMON_INTERFACE=eth0 docker compose up -d --build
```

Offline analysis needs no privileges:

```bash
docker run --rm -v "$PWD":/cap netmon --pcap /cap/capture.pcap -o /cap/report.txt
```

The image runs Waitress, exposes port 9000 and has a `HEALTHCHECK` on `/healthz`.

---

## Configuration

All settings can come from environment variables or a YAML/JSON config file (`--config FILE` or
`NETMON_CONFIG`). Environment variables take precedence. Copy [`netmon.example.yaml`](netmon.example.yaml)
for a documented template.

```yaml
host: 0.0.0.0
port: 9000
password_hash: "pbkdf2:sha256:260000$..."    # or use NETMON_PASSWORD_HASH
secret_key: "..."                            # or generated in DATA_DIR/session.key
detections: true
alert_cooldown: 300
llm:
  provider: ollama
  model: qwen2.5-coder:3b
notify:
  slack_webhook: https://hooks.slack.com/services/...
  min_severity: high
```

Common environment variables:

| Variable | Description |
|---|---|
| `NETMON_HOST`, `NETMON_PORT` | Bind address (default `127.0.0.1`) and port (`9000`). Non-loopback binds require a password. |
| `NETMON_USER`, `NETMON_PASSWORD`, `NETMON_PASSWORD_HASH` | Dashboard login (default user `admin`). Prefer the PBKDF2 hash. |
| `NETMON_NO_AUTH=1` | Disable auth (localhost-only). |
| `NETMON_SECRET_KEY` | Session cookie signing key (else generated in `DATA_DIR/session.key`). |
| `NETMON_DATA_DIR` | Data folder (default `~/.local/share/netmon`): DB, reports, custom rules, keys. |
| `NETMON_DETECTIONS=0` | Disable the detection engine (`--no-detections`). |
| `NETMON_ALERT_COOLDOWN` | Seconds before the same rule fingerprint may fire again (default `300`). |
| `NETMON_CUSTOM_RULES_DIR` | Custom rules folder (default `DATA_DIR/rules`). |
| `NETMON_LLM_PROVIDER`, `NETMON_LLM_MODEL`, `NETMON_LLM_BASE_URL`, `NETMON_LLM_API_KEY` | AI provider settings (`auto`, `ollama`, `openai`, `anthropic`, `gemini`). |
| `OLLAMA_URL`, `OLLAMA_MODEL` | Legacy Ollama settings (still honored). |
| `NETMON_NOTIFY_WEBHOOK`, `NETMON_NOTIFY_WEBHOOKS`, `NETMON_SLACK_WEBHOOK`, `NETMON_DISCORD_WEBHOOK`, `NETMON_TELEGRAM_BOT_TOKEN`/`_CHAT_ID`, `NETMON_NTFY_URL`, `NETMON_SMTP_*`, `NETMON_EMAIL_TO` | Notification channels. |
| `NETMON_NOTIFY_MIN_SEVERITY`, `NETMON_NOTIFY_COOLDOWN` | Notification filtering (default `high`, `300` s). |
| `NETMON_TLS_CERT`, `NETMON_TLS_KEY` | Serve HTTPS directly (Werkzeug TLS; requires `cryptography`). |
| `NETMON_SERVER` | `auto` (Waitress if installed), `waitress` or `werkzeug`. |
| `NETMON_METRICS_PUBLIC=1` | Expose `/metrics` without authentication. |
| `NETMON_LOGIN_MAX_FAILURES`, `NETMON_SESSION_HOURS` | Lockout threshold (default 8 per 5 min) and session lifetime (12 h). |
| `NETMON_PERSIST=0` | Do not persist history to SQLite. |
| `NETMON_RETENTION_DAYS` | Prune SQLite alerts/DNS/HTTP/sites/devices older than this (default `30`, `0` = keep forever). |
| `NETMON_ALLOWLIST_CIDRS`, `NETMON_ALLOWLIST_DOMAINS`, `NETMON_ALLOWLIST_MACS`, `NETMON_ALLOWLIST_RULES` | Trusted-asset allowlists (comma-separated) that suppress expected detections; also configurable in the `allowlist:` YAML section. |
| `NETMON_REPORT_TTL_HOURS` | Delete dashboard PCAP reports after this many hours (default 24). |
| `MONITOR_KEEP_PACKETS`, `PCAP_MAX_UPLOAD_MB` | Packet buffer size (10000) and upload limit (500 MB). |

Full reference (thresholds, AI, notifications, enrichment) and deployment recipes (TLS, reverse
proxy, systemd, Prometheus, hardening checklist) are in **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

---

## CLI

```text
python3 advanced_packet_monitor.py [options]
```

| Option | Description |
|---|---|
| `-i, --interface IFACE` | Capture interface |
| `-p, --port PORT` | Dashboard port (default 9000) |
| `--host HOST` | Bind address (default `127.0.0.1`; non-local binds enable a password) |
| `--password PASS` | Dashboard password (or `NETMON_PASSWORD` / `NETMON_PASSWORD_HASH`); random one generated for non-local binds |
| `--no-auth` | Disable the password (not recommended) |
| `--config FILE` | YAML/JSON config file |
| `--bpf FILTER` | Capture filter in tcpdump/BPF syntax |
| `--rules PATH` | Extra YAML rule file or directory (repeatable) |
| `--no-detections` | Disable the detection engine (legacy alerts only) |
| `--replay FILE` | Feed a pcap into the dashboard instead of sniffing |
| `-w, --write FILE` | Append captured packets to a pcap |
| `--tls-cert FILE`, `--tls-key FILE` | Serve HTTPS |
| `--server auto\|waitress\|werkzeug` | WSGI server |
| `--log-level LEVEL` | `DEBUG`, `INFO`, `WARNING` |
| `--update-intel` | Download threat blocklists and GeoIP/ASN databases, then exit |
| `--pcap FILE` | Offline raw-text PCAP analysis (see `--pcap --help` for analyzer options) |
| `--version` | Print version and exit |

### PCAP analysis CLI

```bash
python3 advanced_packet_monitor.py --pcap capture.pcap                 # full report to stdout
python3 advanced_packet_monitor.py --pcap capture.pcap -o report.txt   # write to a file
python3 advanced_packet_monitor.py --pcap capture.pcap --skip packets  # shorter report
python3 advanced_packet_monitor.py --pcap capture.pcap --filter "host 10.0.0.5 and tcp port 80"
python3 advanced_packet_monitor.py --pcap capture.pcap --extract out/  # save HTTP bodies/files
python3 pcap_analyzer.py capture.pcap                                  # standalone entry point
```

Analyzer options: `-o FILE`, `--sections a,b`, `--skip a,b` (sections: `info, hierarchy,
conversations, endpoints, dns, http, tls, credentials, iocs, alerts, tshark, streams, packets`),
`--filter BPF`, `--display-filter F`, `--engine auto|tshark|scapy`, `--no-hex`, `--max-packets N`,
`--max-stream-bytes N`, `--max-binary N`, `--extract DIR`.

TLS application data stays encrypted. To decrypt, capture with `SSLKEYLOGFILE` and open the file
in Wireshark.

### Start scripts

| Script | What it does |
|---|---|
| `start_passive_monitor.sh` | Promiscuous mode only, no network changes (safe) |
| `start_monitor_mode.sh` | Wi-Fi monitor mode on an external adapter (wlan1), main connection untouched |
| `monitor.sh` | Monitor mode on a USB adapter, restores Wi-Fi on exit |
| `start_complete_monitor.sh [iface]` | ARP-spoof MITM of the local subnet (auto-detected; override with `SUBNET=`, `PORT=`) |
| `start_mitm_monitor.sh` | Older MITM variant; flushes iptables and can break connectivity |
| `check_status.sh` | Checks that capture, dashboard and MITM are running |

---

## Detections & rules

Every rule maps events from the detection engine to alerts. Built-in rules live in
[`netmon/rulepacks/builtin.yml`](netmon/rulepacks/builtin.yml); custom rules go in
`$NETMON_DATA_DIR/rules/` or `--rules PATH`. Example:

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
  remediation: Block the domain at the resolver and check the host.
```

| ID | Severity | Detection | MITRE ATT&CK |
|---|---|---|---|
| `NETMON-001` | high | TCP SYN port scan (15+ ports in 60 s) | T1046 |
| `NETMON-002` | medium | Host sweep (20+ hosts in 60 s) | T1018, T1595.001 |
| `NETMON-003` | critical | ARP spoofing / MITM | T1557.002 |
| `NETMON-004` | high | Threat-intelligence match | T1071 |
| `NETMON-005` | low | Cleartext / legacy service | T1021 |
| `NETMON-006` | high | Cleartext credential exposure | T1552, T1040 |
| `NETMON-007` | medium | Cleartext weak auth exposure | T1552 |
| `NETMON-008` | high | C2 beaconing pattern | T1071, T1571 |
| `NETMON-009` | high | DNS tunneling | T1071.004, T1572 |
| `NETMON-010` | medium | Algorithmically generated domain (DGA) | T1568.002 |
| `NETMON-011` | medium | NXDOMAIN burst | T1568 |
| `NETMON-012` | high | Data exfiltration (large outbound transfer) | T1041, T1048 |
| `NETMON-013` | medium | Legacy TLS version (SSL 3.0 / TLS 1.0 / 1.1) | T1573 |
| `NETMON-014` | high | Known malicious JA3 fingerprint | T1071.001, T1573 |
| `NETMON-015` | high | ICMP tunneling | T1048, T1095 |
| `NETMON-016` | medium | TCP RST flood | T1498.001 |
| `NETMON-017` | medium | Vulnerability scanner user-agent | T1595.002 |
| `NETMON-018` | low | Long DNS query (possible tunneling) | T1071.004 |

Rule schema, all operators, event fields, thresholds and custom rule workflow:
**[docs/RULES.md](docs/RULES.md)**.

---

## API & integrations

The dashboard and API share the same port. Authenticate with **API tokens**
(`Authorization: Bearer nm_…` or `X-API-Key`), **HTTP Basic** (legacy) or the **login session
cookie** (+ `X-CSRF-Token` on mutations).

```bash
# Create a token
TOKEN=$(curl -s -u admin:PASS -H 'Content-Type: application/json' -d '{"label":"ci"}' \
  http://localhost:9000/api/tokens | jq -r .token)

# Alerts, incident report, chat
curl -H "Authorization: Bearer $TOKEN" 'http://localhost:9000/api/alerts?status=new'
curl -H "Authorization: Bearer $TOKEN" 'http://localhost:9000/api/incident?format=html&ai=1' -o incident.html
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"What should I investigate first?"}]}' \
  http://localhost:9000/api/chat

# Live events (SSE) and Prometheus metrics
curl -N -H "Authorization: Bearer $TOKEN" http://localhost:9000/api/events
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/metrics
```

Highlights:

| Endpoint | Description |
|---|---|
| `GET /healthz` | Public health check |
| `GET /metrics` | Prometheus metrics (auth unless `NETMON_METRICS_PUBLIC=1`) |
| `GET /api/full-stats` | Everything the dashboard shows (`?since=<packet id>` for incremental packets) |
| `GET /api/events` | Server-Sent Events: `alert`, `alert_update`, `secret_leak`, `capture`, `rules`, `stats`, … |
| `GET /api/alerts`, `GET/PATCH /api/alerts/<uid>`, `POST /api/alerts/<uid>/suppress` | Alert listing, filters, lifecycle, notes, suppression |
| `GET/POST /api/suppressions`, `DELETE /api/suppressions/<id>` | Suppression management |
| `GET/POST /api/rules`, `POST /api/rules/reload`, `POST /api/rules/validate`, `GET /api/rules/<id>` | Rule management and live editor |
| `GET/POST /api/tokens`, `DELETE /api/tokens/<id>` | API tokens |
| `GET /api/ai/status`, `POST /api/chat` | AI status and chat (JSON or SSE stream) |
| `GET/POST /api/incident` | Incident report (`format=md\|html\|json`, `ai=1`, `download=1`) |
| `GET /api/packets/search` | Search the live packet buffer |
| `GET /api/capture/status`, `POST /api/capture/pause`, `POST /api/capture/resume` | Capture control |
| `GET /api/config`, `POST /api/notify/test` | Effective config and notification test |
| `GET /api/history`, `GET /api/enrich` | SQLite history search, IP/domain/MAC enrichment |
| `POST /api/pcap/analyze`, `GET /api/pcap/jobs/<id>`, `GET /api/pcap/preview/<id>`, `GET/DELETE /api/pcap/report/<id>`, `POST /api/pcap/ai/<id>` | PCAP Lab jobs |
| `GET /api/export.pcap`, `GET/POST /api/export/report`, `GET /api/audit/report` | Live capture export, report, redacted hygiene report |

Full reference with request/response examples: **[docs/API.md](docs/API.md)** and
**[docs/openapi.yaml](docs/openapi.yaml)** (OpenAPI 3.0).

---

## Security

- **Default bind `127.0.0.1`.** Binding to a non-local address requires a password (randomly
  generated and printed if none is given).
- **Hashed passwords**: `NETMON_PASSWORD_HASH` (Werkzeug PBKDF2/scrypt); plaintext
  `NETMON_PASSWORD` is hashed in memory for login verification.
- **Sessions**: HMAC-signed, `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS, expiry; CSRF token
  required on cookie-authenticated mutations.
- **API tokens**: `nm_…` tokens stored as SHA-256 hashes, revocable, shown once.
- **Login lockout** per IP (HTTP 429 + `Retry-After`), **cross-origin** mutation blocking, **security
  headers** (CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`).
- **Optional TLS** (`--tls-cert`/`--tls-key`) or run behind an HTTPS reverse proxy.
- **Waitress** production server by default when installed (Werkzeug fallback).
- **No secrets in logs, alerts, reports or LLM prompts**: credential findings are redacted by design.
- See [SECURITY.md](SECURITY.md) for the threat model, legal/privacy guidelines and how to report
  vulnerabilities privately.

---

## Development

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q                 # 123 tests
ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py
python3 scripts/smoke_test.py        # end-to-end: CLI, PCAP report, live replay server, auth, API, SSE
```

Or `make test`, `make lint`, `make smoke`, `make coverage`.

- Architecture and data flow: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Rules reference: [docs/RULES.md](docs/RULES.md)
- API reference: [docs/API.md](docs/API.md) · OpenAPI: [docs/openapi.yaml](docs/openapi.yaml)
- Deployment & configuration: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- AI setup: [AI_SETUP.md](AI_SETUP.md) · [OLLAMA_FIX.md](OLLAMA_FIX.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

---

## Project layout

```text
advanced_packet_monitor.py   entry point (live monitor, --pcap, --replay, --update-intel)
pcap_analyzer.py             standalone PCAP analyzer entry point
netmon/
  cli.py                     CLI options, logging, capture startup, WSGI serving
  config.py                  env / YAML config settings
  capture.py                 sniffing, decoding, stream feeding, secrets audit, replay
  streams.py                 live TCP reassembly for HTTP and TLS ClientHello (JA3)
  secrets_audit.py           redacted cleartext credential & encryption hygiene audit
  detections.py              stateful behavioral detectors + alert emission
  rules.py                   YAML rule engine (operators, validation, overrides)
  rulepacks/builtin.yml      18 built-in detection rules (NETMON-001..018)
  data/ja3_blocklist.txt     JA3 fingerprint blocklist
  mitre.py                   MITRE ATT&CK technique metadata
  alerts.py                  alert lifecycle, notes, suppressions
  notify.py                  webhook / Slack / Discord / Telegram / ntfy / email
  events.py                  in-process pub/sub for SSE
  auth.py                    password hashing, sessions, CSRF, lockout, API tokens
  llm.py                     multi-provider LLM client (Ollama/OpenAI/Anthropic/Gemini)
  ai.py                      AI analyst (summaries, chat, PCAP & incident assessment)
  incident.py                incident report context + Markdown/HTML renderers
  metrics.py                 Prometheus text exposition
  web.py                     Flask dashboard, REST API, SSE, auth middleware
  store.py                   SQLite history, alerts, suppressions, tokens
  jobs.py                    background PCAP analysis jobs
  pcap_analyzer.py           raw-text PCAP report engine
  enrich.py                  MAC vendors, GeoIP/ASN, threat-intel blocklists
  templates/                 dashboard, login and packet detail pages
tests/                       pytest suite (123 tests)
scripts/smoke_test.py        end-to-end smoke test
samples/demo.pcap            synthetic demo capture
docs/                        architecture, rules, API, OpenAPI, deployment guides, screenshots
deploy/netmon.service        systemd unit
examples/custom-rule.yml     custom rule template
rules/                       Docker volume mount for custom rules
*.sh                         start / status scripts
```

---

## Legal & license

Use only on networks you own or are explicitly authorized to monitor. The authors are not
responsible for misuse. Read [SECURITY.md](SECURITY.md) before deploying.

Licensed under the [MIT License](LICENSE) © 2026 Zaher El Siddik.

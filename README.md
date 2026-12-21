# Advanced Packet Monitor · NetMon

**A self-hosted network security console: live packet capture, YAML + MITRE ATT&CK detections, alert triage, redacted credential auditing, Wireshark-style inspection, AI analyst, incident reports and PCAP forensics — all in one Python package.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%E2%80%933.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Version 3.0.0](https://img.shields.io/badge/version-3.0.0-ffb000)](CHANGELOG.md)
[![Tests: 165 passing](https://img.shields.io/badge/tests-165%20passing-00e68a)](#development)
[![License: MIT](https://img.shields.io/badge/license-MIT-00d4ff)](LICENSE)
[![Docker ready](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)](Dockerfile)

> [!WARNING]
> Only monitor networks you own or are explicitly authorized to monitor. Some start scripts use
> ARP spoofing (MITM). Read [SECURITY.md](SECURITY.md) before deploying.

![NetMon dashboard — Bloomberg-terminal style overview](docs/dashboard-overview.png)

---

## Why NetMon?

Wireshark is the gold standard for opening a capture and inspecting one protocol. NetMon is built
for the other 99% of the time: **continuous monitoring, detection, triage and reporting**.

| | NetMon | Wireshark |
|---|---|---|
| Always-on capture + web dashboard | ✅ | Desktop GUI |
| History, retention and search | ✅ SQLite WAL + PCAP archive | Capture files |
| Detection rules + stateful heuristics | ✅ 18 built-in rules, MITRE ATT&CK | Display filters only |
| Alert lifecycle, grouping, allowlists, suppressions | ✅ | — |
| Notifications (Slack, Discord, Telegram, email, webhooks) | ✅ | — |
| Cleartext credential audit with redaction | ✅ Never stores/displays raw secrets | Shows raw values |
| Multi-user API tokens, viewer/admin roles, CSRF, TLS | ✅ | — |
| Wireshark-style deep inspection | ✅ Layer tree, raw hex, **Deep Dissect** via `tshark`, display filters, Follow Stream | ✅ Full native dissection |
| REST API, SSE stream, Prometheus metrics | ✅ | `tshark` CLI |
| AI analyst and incident reports | ✅ Ollama / OpenAI / Anthropic / Gemini | — |

**Use both together:** NetMon can shell out to `tshark` for full Wireshark dissector output while
providing continuous monitoring, alerting, redaction and a browser console around it.

---

## Table of contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Docker](#docker)
- [How it works](#how-it-works)
- [Features](#features)
  - [Detection & response](#detection--response)
  - [Wireshark-style packet inspection](#wireshark-style-packet-inspection)
  - [Dashboard & UX](#dashboard--ux)
  - [Secret & encryption hygiene audit](#secret--encryption-hygiene-audit)
  - [AI analyst](#ai-analyst)
  - [PCAP analysis & PCAP Lab](#pcap-analysis--pcap-lab)
- [Configuration](#configuration)
- [CLI](#cli)
- [Detections & rules](#detections--rules)
- [API & integrations](#api--integrations)
- [Security](#security)
- [Development](#development)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [Legal & license](#legal--license)

---

## Highlights

| Area | What you get |
|---|---|
| **Detections** | YAML rule engine with 17 operators, 18 built-in rules (`NETMON-001` … `NETMON-018`), stateful detectors, MITRE ATT&CK mapping, custom rules + live editor |
| **Inspector** | 3-pane Wireshark workbench (virtualized packet list, `tshark -T pdml` / Scapy protocol tree, **byte-linked Hex/ASCII**), filter autocomplete + validation, packet coloring rules, Follow TCP/UDP Stream |
| **Diagnostics** | TLS `SSLKEYLOGFILE` decryption, TCP Expert Info (retransmissions, dup ACKs, zero-window, handshake RTT), HTTP Export Objects with SHA-256, Protocol Hierarchy, multi-filter IO Graphs, Sequence Flow Diagrams |
| **PCAP & Topology** | Isolated Interactive PCAP Workbench (`.pcap`/`.pcapng`/`.cap` in the 3-pane UI without touching live capture), Alert-to-Packet deep links, interactive SVG Network Topology map, JA4 + HTTP/2 + WebSocket visibility |
| **Scale** | PCAP byte-offset indexer, rotating on-disk ring buffer, optional wire-speed `dumpcap` backend, cached display-filter engine, virtualized packet grid |
| **Alerting** | Lifecycle (`new` → `acked` → `resolved`), notes, grouping by fingerprint, allowlists, suppressions, cooldowns, **Slack / Discord / Telegram / ntfy / email / webhooks** |
| **Security audit** | Redacted cleartext credential & encryption hygiene audit with A+–F grade, Markdown/JSON reports |
| **AI** | Local Ollama by default; OpenAI-compatible, Anthropic and Gemini supported; streaming chat, live summaries, PCAP and incident assessments |
| **Real-time** | SSE event stream, server-side packet search, live packet buffer, capture pause/resume, interactive charts |
| **Operations** | SQLite WAL retention, graceful shutdown, Prometheus `/metrics`, `/healthz`, YAML/JSON config, Docker Compose, systemd unit, log rotation |
| **Interface** | Bloomberg-terminal style dashboard — dense data grid, amber/cyan accents, live ticker tape, UTC clock, login, packet inspector and printable incident reports |

---

## Screenshots

| Secret & Encryption Audit | Packet Inspector |
|---|---|
| ![Secret audit](docs/dashboard-secret-audit.png) | ![Packet inspection](docs/packet-inspection.png) |

<details>
<summary>PCAP Lab</summary>

![PCAP Lab](docs/dashboard-pcap-tab.png)

</details>

---

## Quick start

**Requirements:** Python 3.9+ (CI tests 3.9–3.13). Live capture needs root or `CAP_NET_RAW`;
PCAP analysis, replay and tests do not.

```bash
git clone https://github.com/z0uz/advanced-packet-monitor.git
cd advanced-packet-monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 advanced_packet_monitor.py --version
```

### Try it without root (demo replay)

The bundled synthetic capture includes HTTP auth/cookies, FTP, SMTP, Telnet, TLS, DNS, SNMP,
a port scan and ARP spoofing:

```bash
python3 advanced_packet_monitor.py --replay samples/demo.pcap --password demo
# open http://localhost:9000   user: admin · password: demo
```

### Live capture

```bash
sudo python3 advanced_packet_monitor.py -i wlan0
sudo python3 advanced_packet_monitor.py -i eth0 --host 0.0.0.0 --password 'long-random-password'
```

### Install as a package

```bash
pip install '.[extras]'      # adds maxminddb + brotli; provides netmon, pcap-analyzer, netmon-intel
netmon --version
```

Optional system tools: `sudo apt install tshark tcpdump` (full Wireshark dissection, display
filters, BPF filtering). Optional AI: install [Ollama](https://ollama.com) and pull a model such as
`qwen2.5-coder:3b`, or use any cloud provider — see [AI_SETUP.md](AI_SETUP.md).

---

## Docker

```bash
docker build -t netmon .
docker run -d --name netmon --restart unless-stopped \
  --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v netmon-data:/data -e NETMON_PASSWORD=change-me \
  netmon -i eth0
```

Or with Compose ([`docker-compose.yml`](docker-compose.yml)):

```bash
NETMON_PASSWORD=change-me NETMON_INTERFACE=eth0 docker compose up -d --build
```

Offline PCAP analysis needs no privileges:

```bash
docker run --rm -v "$PWD":/cap netmon --pcap /cap/capture.pcap -o /cap/report.txt
```

The image exposes port `9000` and has a `HEALTHCHECK` on `/healthz`.

---

## How it works

```mermaid
flowchart LR
    NIC["Interface / PCAP replay"] --> CAP["Capture + TCP reassembly"]
    CAP --> DET["Detection engine<br/>18 YAML rules + stateful detectors"]
    CAP --> AUDIT["Redacted secret audit"]
    CAP --> DB[("SQLite WAL<br/>alerts · DNS · HTTP · sites")]
    DET --> ALR["Alert manager<br/>grouping · allowlists · suppressions"]
    ALR --> NOTIF["Slack · Discord · Telegram<br/>ntfy · email · webhooks"]
    CAP --> WEB["Flask dashboard + REST API + SSE"]
    ALR --> WEB
    AUDIT --> WEB
    DB --> WEB
    WEB --> AI["AI analyst<br/>Ollama / OpenAI / Anthropic / Gemini"]
    WEB --> TSHARK["tshark<br/>Deep Dissect · display filters"]
```

---

## Features

### Detection & response

- **YAML rules with 17 operators** — `eq`, `ne`, `in`, `not_in`, `contains`, `not_contains`,
  `startswith`, `endswith`, `regex`, `not_regex`, `gte`, `lte`, `gt`, `lt`, `exists`, `cidr`,
  `not_cidr`; `all`/`any` blocks; nested field lookup; safe `{field}` templating; dedupe
  fingerprints.
- **Stateful behavioral detectors** over sliding windows:
  - TCP SYN port scans, host sweeps, RST floods
  - C2 beaconing (interval/jitter analysis)
  - DNS tunneling (label length, entropy, TXT/NULL/ANY), DGA scoring, NXDOMAIN bursts
  - Data exfiltration (private → public upload ratio/size), ICMP tunneling
  - ARP spoofing / MITM
  - Threat-intel blocklist matches, legacy TLS, malicious JA3 fingerprints
  - Vulnerability scanner user-agents, long DNS queries, cleartext credential exposure
- **MITRE ATT&CK** mapping on every rule and alert, with ATT&CK coverage in incident reports.
- **Alert lifecycle**: acknowledge/resolve, notes, search and filters, persisted to SQLite.
- **Alert grouping**: repeated alerts with the same fingerprint group with `×N` counts and
  first/last-seen spans (`GET /api/alerts?grouped=1` and the Dashboard toggle).
- **Allowlists**: trusted CIDRs, domains, MACs and rule IDs (`allowlist:` config or
  `NETMON_ALLOWLIST_*`). CIDR matching only suppresses events where *every* IP is allowlisted, so
  internal → external flows still alert.
- **Suppressions**: time-boxed rule/source/destination suppressions with expiry.
- **Custom rules**: drop YAML/JSON in `$NETMON_DATA_DIR/rules/` or pass `--rules PATH`; override or
  disable built-ins by `id`; validate, save and reload live from the dashboard.
- **Notifications**: generic JSON webhooks, Slack, Discord, Telegram, ntfy and email
  (SMTP/STARTTLS/SSL) with severity threshold, cooldown and a non-blocking delivery queue.

### Wireshark-style packet inspection

- **Protocol layer tree** with per-layer fields in every packet inspector.
- **Raw frame hex** plus payload preview and payload hex dump.
- **Deep Dissect**: one click runs `tshark -V` on the packet for the full Wireshark dissector tree
  (Scapy fallback when `tshark` is not installed). Credential-bearing frames are withheld.
- **Follow TCP/UDP Stream**: sequence-ordered reassembly in both directions with secret redaction.
- **Wireshark display filters** in the Packets tab:
  - `http.host == "example.com"`
  - `tcp.port == 443 && ip.addr == 10.0.0.5`
  - `dns.qry.name contains "example"`
  - `!(arp.opcode == 1)`
  - Invalid filters return a clear `400` error.
  - Uses `tshark -Y` when available, with a built-in Python fallback parser for common fields.

### Dashboard & UX

- Self-contained single-page Flask app (no CDNs) with a **Bloomberg-terminal inspired** visual
  system: dense data grid, amber/cyan accents, live ticker tape, UTC clock and role badge.
- **Views:** Overview, Live Activity, Secret Audit, Devices, Connections, Packets, Sites & DNS,
  Cleartext HTTP, PCAP Lab, History, Detections, AI Analyst, Reports, Settings, API Tokens.
- **Overview:** live throughput chart, protocol mix donut, KPI tiles, hygiene grade, top talkers,
  activity stream and recent alerts.
- **Detections:** filter by severity/status, search, group-similar toggle, acknowledge/resolve,
  notes, one-click suppress, suppression manager.
- **Reports:** incident preview with optional AI assessment; Markdown, HTML and JSON download.
- **Live updates** over SSE with polling fallback, capture pause/resume and sign-out.
- Matching terminal-styled login and packet-detail pages.

### Secret & encryption hygiene audit

Scans unencrypted traffic for:

- HTTP Basic / Bearer / Digest / API-key headers, session cookies, URL and body secrets
- AWS, GitHub, GitLab, Slack, Google, SendGrid, npm/PyPI keys, JWTs, PEM private keys and database
  connection strings
- Legacy cleartext auth: FTP, Telnet, POP3, IMAP, SMTP, LDAP, Redis, SNMP v1/v2c

**Raw secret values are never stored, logged, displayed or sent to the AI model.** Findings contain
only metadata and redacted indicators, yielding an A+–F hygiene grade and downloadable Markdown/JSON
reports.

### AI analyst

- **Bring your own LLM**: local **Ollama** (default, private), any **OpenAI-compatible** endpoint
  (OpenAI, Groq, OpenRouter, Azure, LM Studio, vLLM, …), **Anthropic** and **Google Gemini**, with
  automatic provider detection.
- **Streaming chat** grounded in live stats, recent alerts and top domains.
- **Background traffic summaries**, **PCAP report assessments** and **incident assessments**.
- Privacy by design: only metadata and redacted findings are sent.

### PCAP analysis & PCAP Lab

- Works on `.pcap` and `.pcapng`; uses `tshark` dissectors when installed, Scapy otherwise.
- Raw-text report sections: file info (hashes, counts, rates), protocol hierarchy, conversations /
  endpoints, DNS, HTTP (headers, decoded bodies), TLS ClientHello/ServerHello (SNI, ALPN, versions,
  JA3/JA3S), cleartext credentials, IOCs, alerts, tshark hierarchy/expert info, reassembled streams
  and full per-packet decode with hex dump.
- **PCAP Lab** in the dashboard: drag-and-drop upload, background jobs with progress, search,
  preview, `.txt` download, AI assessment and TTL cleanup.
- **History:** SQLite WAL stores alerts, DNS, HTTP, devices and sites with searchable history,
  hourly pruning (`NETMON_RETENTION_DAYS`) and graceful shutdown flush.

---

## Configuration

Every setting can come from environment variables or a YAML/JSON file (`--config FILE` or
`NETMON_CONFIG`). Environment variables take precedence. Start from the documented template
[`netmon.example.yaml`](netmon.example.yaml).

```yaml
host: 0.0.0.0
port: 9000
password_hash: "pbkdf2:sha256:260000$..."    # or NETMON_PASSWORD_HASH
secret_key: "..."                           # or generated in DATA_DIR/session.key
detections: true
retention_days: 30
alert_cooldown: 300

allowlist:
  cidrs: ["10.0.0.0/8", "192.168.1.0/24"]
  domains: ["corp.example"]
  macs: ["aa:bb:cc:dd:ee:ff"]
  rules: ["NETMON-005"]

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
| `NETMON_NOTIFY_*`, `NETMON_SMTP_*`, `NETMON_EMAIL_TO` | Notification channels and filtering. |
| `NETMON_TLS_CERT`, `NETMON_TLS_KEY` | Serve HTTPS directly (Werkzeug TLS; requires `cryptography`). |
| `NETMON_SERVER` | `auto` (Waitress if installed), `waitress` or `werkzeug`. |
| `NETMON_METRICS_PUBLIC=1` | Expose `/metrics` without authentication. |
| `NETMON_LOGIN_MAX_FAILURES`, `NETMON_SESSION_HOURS` | Lockout threshold (default 8 per 5 min) and session lifetime (12 h). |
| `NETMON_PERSIST=0` | Do not persist history to SQLite. |
| `NETMON_RETENTION_DAYS` | Prune SQLite history older than this (default `30`, `0` = forever). |
| `NETMON_ALLOWLIST_CIDRS`, `_DOMAINS`, `_MACS`, `_RULES` | Trusted-asset allowlists (comma-separated). |
| `NETMON_REPORT_TTL_HOURS` | Delete dashboard PCAP reports after this many hours (default 24). |
| `MONITOR_KEEP_PACKETS`, `PCAP_MAX_UPLOAD_MB` | Packet buffer size (10000) and upload limit (500 MB). |

Full reference (thresholds, AI, notifications, enrichment) and deployment recipes (TLS, reverse
proxy, systemd, Prometheus, hardening): **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

---

## CLI

```text
python3 advanced_packet_monitor.py [options]
```

| Option | Description |
|---|---|
| `-i, --interface IFACE` | Capture interface |
| `-p, --port PORT` | Dashboard port (default `9000`) |
| `--host HOST` | Bind address (default `127.0.0.1`; non-local binds enable a password) |
| `--password PASS` | Dashboard password (or `NETMON_PASSWORD` / `NETMON_PASSWORD_HASH`) |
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
| `--pcap FILE` | Offline raw-text PCAP analysis (see `--pcap --help`) |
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

Analyzer options: `-o FILE`, `--sections a,b`, `--skip a,b` (`info, hierarchy, conversations,
endpoints, dns, http, tls, credentials, iocs, alerts, tshark, streams, packets`), `--filter BPF`,
`--display-filter F`, `--engine auto|tshark|scapy`, `--no-hex`, `--max-packets N`,
`--max-stream-bytes N`, `--max-binary N`, `--extract DIR`.

### Start scripts

| Script | What it does |
|---|---|
| `start_passive_monitor.sh` | Promiscuous mode only, no network changes (safe) |
| `start_monitor_mode.sh` | Wi-Fi monitor mode on an external adapter (`wlan1`), main connection untouched |
| `monitor.sh` | Monitor mode on a USB adapter, restores Wi-Fi on exit |
| `start_complete_monitor.sh [iface]` | ARP-spoof MITM of the local subnet (override `SUBNET=`, `PORT=`) |
| `start_mitm_monitor.sh` | Older MITM variant; flushes iptables and can break connectivity |
| `check_status.sh` | Checks that capture, dashboard and MITM are running |

---

## Detections & rules

Built-in rules live in [`netmon/rulepacks/builtin.yml`](netmon/rulepacks/builtin.yml); custom rules
go in `$NETMON_DATA_DIR/rules/` or `--rules PATH`.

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
(`Authorization: Bearer nm_…` or `X-API-Key`), **HTTP Basic**, or the **login session cookie**
(+ `X-CSRF-Token` on mutations). Token roles: `admin` (full control) and `viewer` (read-only GET).

```bash
# Create a token
TOKEN=$(curl -s -u admin:PASS -H 'Content-Type: application/json' \
  -d '{"label":"ci","role":"viewer"}' \
  http://localhost:9000/api/tokens | jq -r .token)

# Alerts, incident report, chat
curl -H "Authorization: Bearer $TOKEN" 'http://localhost:9000/api/alerts?status=new&grouped=1'
curl -H "Authorization: Bearer $TOKEN" 'http://localhost:9000/api/incident?format=html&ai=1' -o incident.html
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"What should I investigate first?"}]}' \
  http://localhost:9000/api/chat

# Wireshark display filter over the live buffer
curl -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter=http.host == "example.com"' \
  http://localhost:9000/api/packets/search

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
| `GET /api/alerts`, `GET/PATCH /api/alerts/<uid>`, `POST /api/alerts/<uid>/suppress` | Alert listing/filters/grouping, lifecycle, notes, suppression |
| `GET/POST /api/suppressions`, `DELETE /api/suppressions/<id>` | Suppression management |
| `GET/POST /api/rules`, `POST /api/rules/reload`, `POST /api/rules/validate`, `GET /api/rules/<id>` | Rules and live editor |
| `GET/POST /api/tokens`, `DELETE /api/tokens/<id>` | API tokens (`admin` / `viewer`) |
| `GET /api/ai/status`, `POST /api/chat` | AI status and streaming chat |
| `GET/POST /api/incident` | Incident report (`format=md\|html\|json`, `ai=1`, `download=1`) |
| `GET /api/packets/search` | Live buffer search, including Wireshark `filter=` display filters |
| `GET /api/packet/<id>`, `GET /api/packet/<id>/decode`, `GET /api/stream` | Packet detail with layers/hex, tshark Deep Dissect, Follow Stream |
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
- **Hashed passwords** (`NETMON_PASSWORD_HASH`, Werkzeug PBKDF2/scrypt); plaintext
  `NETMON_PASSWORD` is hashed in memory for login verification.
- **Sessions**: HMAC-signed, `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS, expiry; CSRF token
  required on cookie-authenticated mutations.
- **API tokens**: `nm_…` tokens stored as SHA-256 hashes, revocable, shown once; `admin`/`viewer`
  roles; `viewer` is read-only.
- **Login lockout** per IP (HTTP 429 + `Retry-After`), cross-origin mutation blocking and security
  headers (CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`).
- **Optional TLS** (`--tls-cert`/`--tls-key`) or run behind an HTTPS reverse proxy.
- **Waitress** production server by default when installed (Werkzeug fallback).
- **No secrets in logs, alerts, reports or LLM prompts**: credential findings are redacted by
  design; packet frames with credentials are withheld from detail/decode/stream views.

See [SECURITY.md](SECURITY.md) for the threat model, legal/privacy guidelines and private
vulnerability reporting.

---

## Development

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q                 # 154 tests
ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py
python3 scripts/smoke_test.py        # end-to-end: CLI, PCAP report, live replay server, auth, API, SSE
```

Or `make test`, `make lint`, `make smoke`, `make coverage`.

---

## Project layout

```text
advanced_packet_monitor.py   entry point (live monitor, --pcap, --replay, --update-intel)
pcap_analyzer.py             standalone PCAP analyzer entry point
netmon/
  cli.py                     CLI options, logging, capture startup, graceful WSGI serving
  config.py                  env / YAML config settings, allowlists, retention
  capture.py                 sniffing, decoding, layer tree, raw frames, secret audit, replay
  streams.py                 live TCP reassembly for HTTP and TLS ClientHello (JA3)
  secrets_audit.py           redacted credential & encryption hygiene audit
  detections.py              behavioral detectors + rule evaluation + allowlist checks
  rules.py                   YAML rule engine (operators, validation, overrides)
  allowlist.py               trusted CIDR/domain/MAC/rule allowlists
  display_filter.py          Wireshark display filters (tshark -Y + Python fallback)
  rulepacks/builtin.yml      18 built-in rules (NETMON-001..018)
  data/ja3_blocklist.txt     JA3 fingerprint blocklist
  mitre.py                   MITRE ATT&CK technique metadata
  alerts.py                  alert lifecycle, notes, grouping, suppressions
  notify.py                  webhook / Slack / Discord / Telegram / ntfy / email
  events.py                  in-process pub/sub for SSE
  auth.py                    password hashing, sessions, CSRF, lockout, API tokens/roles
  llm.py                     multi-provider LLM client (Ollama/OpenAI/Anthropic/Gemini)
  ai.py                      AI analyst (summaries, chat, PCAP & incident assessment)
  incident.py                incident context + Markdown/HTML renderers
  metrics.py                 Prometheus text exposition
  web.py                     Flask dashboard, REST API, SSE, auth, tshark decode/stream
  store.py                   SQLite WAL history, alerts, suppressions, tokens, retention
  jobs.py                    background PCAP analysis jobs
  pcap_analyzer.py           raw-text PCAP report engine
  enrich.py                  MAC vendors, GeoIP/ASN, threat-intel blocklists
  templates/                 dashboard, login and packet-detail pages
tests/                       pytest suite (154 tests across 3.9–3.13)
scripts/smoke_test.py        end-to-end smoke test
samples/demo.pcap            synthetic demo capture
docs/                        architecture, rules, API, OpenAPI, deployment, screenshots
deploy/netmon.service        systemd unit
examples/custom-rule.yml     custom rule template
rules/                       Docker volume mount for custom rules
*.sh                         start / status scripts
```

---

## Documentation

- **Architecture & data flow** — [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Rules reference** — [docs/RULES.md](docs/RULES.md)
- **API reference** — [docs/API.md](docs/API.md) · [docs/openapi.yaml](docs/openapi.yaml)
- **Deployment & configuration** — [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **AI setup** — [AI_SETUP.md](AI_SETUP.md) · [OLLAMA_FIX.md](OLLAMA_FIX.md)
- **Contributing** — [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security** — [SECURITY.md](SECURITY.md)
- **Changelog** — [CHANGELOG.md](CHANGELOG.md)

---

## Legal & license

Use only on networks you own or are explicitly authorized to monitor. The authors are not
responsible for misuse. Read [SECURITY.md](SECURITY.md) before deploying.

Licensed under the [MIT License](LICENSE) © 2026 Zaher El Siddik.

<div align="center">

<img src="docs/wirepulse-banner.svg" alt="WirePulse — Zero-Scroll SOC Wallboard, 3-Pane Wireshark Workbench &amp; AI-Assisted NDR" width="100%">

<br><br>

[![CI](https://img.shields.io/github/actions/workflow/status/z0uz/wirepulse/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/z0uz/wirepulse/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/release-v4.0.0-ef4444?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.10%20%E2%80%93%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-280%20passing-10b981?style=for-the-badge)](#development)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](Dockerfile)
[![License](https://img.shields.io/badge/license-MIT-00d4ff?style=for-the-badge)](LICENSE)

<br>

**Wireshark-class 3-pane packet dissection meets a Zero-Scroll SOC wallboard, continuous MITRE ATT&CK NDR, multi-provider AI triage, active containment, and distributed fleet telemetry — in one self-hosted Python console.**

<br>

[⚡ Quick Start](#-30-second-quick-start) · [🎬 Live Tour](#-visual-tour) · [🔥 Why WirePulse?](#-why-wirepulse) · [🤖 Multi-Provider AI](#-multi-provider-ai-analyst) · [🏗 Architecture](#-architecture) · [🛡 Detections](#-built-in-detections-mitre-attck) · [🔌 REST API](#-api--integrations) · [🔒 Security](#-security)

</div>

<br>

> [!CAUTION]
> Only monitor networks you own or are explicitly authorized to monitor. Some optional start scripts perform ARP spoofing (MITM). Read [SECURITY.md](SECURITY.md) before deploying.

---

<div align="center">

### 🎬 See WirePulse in Action

<img src="docs/demo.gif" alt="WirePulse Live Walkthrough — Zero-Scroll SOC Wallboard, Galactic Wire Topology, Right-Click AI Packet Analysis, Cases, Audit &amp; Fleet" width="100%">

<sub><strong>1280×720 HD Walkthrough:</strong> <a href="docs/demo.mp4"><code>docs/demo.mp4</code></a> &nbsp;·&nbsp; <strong>Full-Res Wallboard:</strong> <a href="docs/dashboard-overview.png"><code>docs/dashboard-overview.png</code></a></sub>

</div>

<br>

<table>
<tr>
<td width="33%" valign="top">

### 🌌 Zero-Scroll SOC Deck
All **14 tactical panels** fit in one `100vh` Obsidian &amp; Crimson viewport — featuring a 4-arm 3D spiral galaxy **Wire Topology** with shooting-star packet comets, interactive **Attack Surface** hover cards, collapsible sidebar (`[`), and `⌘K` Command Palette.

</td>
<td width="33%" valign="top">

### 🔬 Wireshark in the Browser
Virtualized **3-pane workbench** (Packet Grid + PDML/Scapy Protocol Tree + byte-linked Hex/ASCII), `tshark -Y` display filters, **TLS `SSLKEYLOGFILE` decryption**, TCP Expert Info, HTTP Export Objects, right-click **Analyze with AI**, and isolated PCAP sessions.

</td>
<td width="33%" valign="top">

### 🛡 Full NDR &amp; Fleet Ops
**20 MITRE ATT&CK rules**, Abuse.ch threat feeds + Spamhaus DROP blocklist, dry-run/live `iptables`/`nftables` containment, **SHA-256 hash-chained audit log**, Incident **Case Locker + STIX 2.1**, Sigma/Suricata importer, **Fleet hub**, optional ClickHouse/DuckDB export, and a Linux eBPF capability probe.

</td>
</tr>
</table>

---

## ⚡ 30-Second Quick Start

Run the entire **WirePulse** console — **no root required** — against the bundled synthetic capture (`samples/demo.pcap`):

```bash
git clone https://github.com/z0uz/wirepulse.git
cd wirepulse
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. Interactive local console (all write features enabled)
python3 advanced_packet_monitor.py --replay samples/demo.pcap --password demo
# Open http://localhost:9000   →   user: admin · password: demo

# 2. Public read-only demo sandbox (zero login, all write APIs return 403)
python3 advanced_packet_monitor.py --demo
```

<details>
<summary><strong>📦 Live capture, pip install (`wirepulse` CLI) &amp; Docker Compose</strong></summary>

### Live Interface Capture (requires root or `CAP_NET_RAW`)
```bash
sudo python3 advanced_packet_monitor.py -i wlan0
sudo python3 advanced_packet_monitor.py -i eth0 --host 0.0.0.0 --password 'long-random-password'
```

### Install as a Python Package
```bash
pip install '.[extras]'   # adds maxminddb + brotli; installs `wirepulse`, `netmon`, `pcap-analyzer`, `netmon-intel`
wirepulse --version
```

### Docker &amp; Docker Compose
```bash
docker build -t wirepulse .
docker run -d --name wirepulse --restart unless-stopped \
  --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v wirepulse-data:/data -e NETMON_PASSWORD=change-me \
  wirepulse -i eth0
```

```bash
# Or with docker-compose.yml
NETMON_PASSWORD=change-me NETMON_INTERFACE=eth0 docker compose up -d --build

# Offline PCAP forensics needs zero privileges
docker run --rm -v "$PWD":/cap wirepulse --pcap /cap/capture.pcap -o /cap/report.txt
```

> **Optional native engines:** `sudo apt install tshark tcpdump` unlocks full `tshark -T pdml` / `-V` dissection, `tshark -Y` display filters, and TLS `SSLKEYLOGFILE` decryption. Without `tshark`, WirePulse seamlessly falls back to Scapy + its built-in Python display filter engine. Live capture defaults to Scapy; `--capture-backend dumpcap` (or `NETMON_CAPTURE_BACKEND=dumpcap`) enables the opt-in dumpcap PCAPNG ring-buffer backend.

</details>

---

## 🔥 Why WirePulse?

Security teams usually juggle **Wireshark** (manual desktop PCAP inspection) alongside **Zeek / Suricata + ELK + TheHive** (heavy multi-container SIEM stacks). **WirePulse** bridges both worlds in a single lightweight, self-hosted console:

| Capability | **WirePulse** | Wireshark | Zeek / Suricata |
|---|:---:|:---:|:---:|
| **Zero-scroll `100vh` live SOC wallboard &amp; Galactic Topology** | ✅ Built-in | ❌ | Requires Kibana/Grafana |
| **3-pane packet workbench (Tree + Byte-Linked Hex + Follow Stream)** | ✅ Browser (`j`/`k`/`/`) | ✅ Desktop GUI | ❌ Logs only |
| **TLS `SSLKEYLOGFILE` decryption + TCP Expert + Export HTTP Objects** | ✅ Browser UI + API | ✅ Desktop GUI | Partial |
| **Multi-provider AI Analyst (Ollama · Groq · Gemini · ChatGPT · DeepSeek · Custom)** | ✅ UI switcher + Right-click packet AI | ❌ | ❌ |
| **20 MITRE ATT&CK rules + Behavioral Baselines + Sigma/Suricata Import** | ✅ Built-in YAML + Live Editor | Display filters only | ✅ Native |
| **Threat Intel (Abuse.ch + Spamhaus DROP) + Active Containment** | ✅ `iptables`/`nftables`/Webhook + dry-run | ❌ | External scripts |
| **Redacted Credential &amp; Secret Hygiene Audit (A+–F Grade)** | ✅ Never stores/shows raw secrets | Shows raw payloads | Custom scripts |
| **Incident Case Locker + 1-Click STIX 2.1 + SHA-256 Audit Chain** | ✅ Built-in | ❌ | Requires TheHive/MISP |
| **Multi-Sensor Fleet Hub + Telemetry Export Adapters + eBPF Capability Probe** | ✅ Built-in | ❌ | Enterprise / custom |
| **Setup time** | **30 seconds** | Desktop app | Hours / multi-node |

---

## 📸 Visual Tour

### 1. Zero-Scroll Obsidian &amp; Crimson SOC Wallboard
All 14 operational telemetry panels fit on one screen with zero vertical scrolling, a collapsible sidebar (`Hide` / `Menu` or `[`), a 4-arm 3D spiral galaxy Wire Topology with shooting-star packet comets, and rich Attack Surface hover cards.

| Attack Surface Hover &amp; Galactic Wire Topology | Right-Hand Slide-Over Packet Inspector Drawer |
|---|---|
| ![Attack Surface and Galactic Wire Topology](docs/dashboard-attack-surface.png) | ![Slide-Over Packet Inspector Drawer](docs/packet-inspection.png) |

### 2. 3-Pane Wireshark Workbench · AI Filter Bar · Right-Click AI Packet Analysis
Inspect live traffic or isolated uploaded `.pcap`/`.pcapng` files side by side. Translate plain English into validated display filters, **right-click any packet → `✦ Analyze this packet with AI`**, and click any protocol field to highlight its exact bytes in the Hex/ASCII pane.

<p align="center">
  <img src="docs/wireshark-workbench.png" alt="WirePulse 3-pane Wireshark workbench with AI filter, packet explainer, and byte-linked Hex/ASCII" width="100%">
</p>

| Interactive Live Network Topology | Byte-Linked Protocol Tree &amp; Hex Highlighting |
|---|---|
| ![Live Network Topology](docs/topology-map.png) | ![Byte-linked protocol inspector](docs/byte-linked-inspector.png) |

### 3. Enterprise NDR Operations: Cases · Audit &amp; Threat Intel · Distributed Fleet
Manage investigations with 1-click **STIX 2.1 JSON** export, verify the **SHA-256 hash-chained audit log**, block hostile IPs with dry-run safety guards, import **Sigma / Suricata** rules, and monitor distributed edge sensors &amp; eBPF readiness.

| Incident Case Locker &amp; STIX 2.1 Export | SHA-256 Audit Log, Threat Intel &amp; Active Containment |
|---|---|
| ![Incident Case Locker](docs/dashboard-cases.png) | ![Audit Log and Threat Intel](docs/dashboard-audit-intel.png) |

<p align="center">
  <img src="docs/dashboard-fleet-scale.png" alt="Distributed Edge Sensors, Storage Backends, Behavioral Baselines and Linux eBPF Readiness" width="100%">
</p>

<details>
<summary><strong>More screenshots: Redacted Secret Audit &amp; PCAP Lab</strong></summary>

| Redacted Secret &amp; Encryption Hygiene Audit | PCAP Lab |
|---|---|
| ![Secret Hygiene Audit](docs/dashboard-secret-audit.png) | ![PCAP Lab](docs/dashboard-pcap-tab.png) |

</details>

---

## 🤖 Multi-Provider AI Analyst

Switch AI providers live inside the **AI Analyst** page — no restarts required, and keys entered in the UI are kept **strictly in server memory** (never written to disk or returned in API responses):

| Preset | Protocol | Default Endpoint | Default Model |
|---|---|---|---|
| **Ollama (Local)** | `ollama` | `http://localhost:11434` | `qwen2.5-coder:3b` |
| **Groq** | `openai` | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` |
| **Google Gemini** | `gemini` | `https://generativelanguage.googleapis.com/v1beta` | `gemini-2.0-flash` |
| **ChatGPT (OpenAI)** | `openai` | `https://api.openai.com/v1` | `gpt-4o-mini` |
| **DeepSeek** | `openai` | `https://api.deepseek.com/v1` | `deepseek-chat` |
| **Custom External API** | `openai` / `anthropic` / `gemini` | Any OpenRouter, Together, vLLM, LM Studio, or gateway URL | Auto-discovered dropdown |

- **Right-click any packet** in **Packets** → **`✦ Analyze this packet with AI`** for instant sanitized packet forensics.
- **Pause / Resume Auto-AI** toggle stops periodic 30s background analysis in one click (`POST /api/ai/toggle`).
- **Reasoning-model ready:** Supports `reasoning_content` / `reasoning` streams, UTF-8 SSE decoding, and `4096` default max tokens.
- **Privacy guaranteed:** Raw cleartext credentials and secret headers are **always stripped/redacted** before any metadata reaches an LLM.

---

## 🏗 Architecture

```mermaid
flowchart LR
    NIC["NIC (Scapy) / PCAP Replay / Zeek &amp; EVE"] --> CAP["Capture + TCP Reassembly<br/>JA3 · JA4 · HASSH · DHCP · HTTP/2 · OS"]
    PCAP["Uploaded .pcap / .pcapng"] --> WB["Isolated PCAP Workbench<br/>O(1) Indexed Reader"]

    CAP --> DET["Detection Engine<br/>20 MITRE Rules · Baselines · Threat Feeds"]
    CAP --> AUDIT["Redacted Secret Audit<br/>A+–F Hygiene Grade"]
    CAP --> DB[("SQLite WAL (+ optional ClickHouse / DuckDB / Postgres export)<br/>Alerts · Cases · SHA-256 Audit Chain")]

    DET --> ALR["Alert Manager &amp; Case Locker<br/>Grouping · STIX 2.1 · Active Response"]
    ALR --> NOTIF["Slack · Discord · Telegram<br/>ntfy · Email · Webhooks"]

    CAP --> WEB["WirePulse Console · REST API · SSE<br/>SOC Wallboard · 3-Pane Workbench · Fleet Hub"]
    WB --> WEB
    ALR --> WEB
    AUDIT --> WEB
    DB --> WEB

    WEB --> DIAG["Diagnostics Engine<br/>TCP Expert · Export Objects · IO Graph · Flow"]
    WEB --> TSHARK["tshark / Scapy<br/>PDML Tree · TLS Keylog · Cached Filters"]
    WEB --> AI["Multi-Provider AI Analyst<br/>Ollama · Groq · Gemini · ChatGPT · DeepSeek · Custom"]
```

---

## 🚀 Complete Feature Breakdown

### 1. Wireshark-Parity 3-Pane Packet Workbench
- **Virtualized 3-pane layout**: 60 FPS virtual scrolling for 2,000–10,000+ buffered packets + collapsible Protocol Layer Tree (`tshark -T pdml` with byte-offset Scapy fallback) + **byte-linked Hex/ASCII** highlighting.
- **Display filters with autocomplete &amp; live syntax validation**: `tshark -Y` + cached Python fallback supporting set membership (`tcp.port in {80 443}`), bare protocols (`dns`, `http`, `tls`), negation (`!(arp.opcode == 1)`), and strict syntax validation.
- **Power-user workflow**: automatic packet coloring rules, `j`/`k` navigation, `/` filter focus, `f` Follow Stream, and right-click **`✦ Analyze this packet with AI`** / *Apply as Filter* / *Follow TCP/UDP Stream*.

### 2. Deep Diagnostics &amp; TLS Decryption
- **TLS `SSLKEYLOGFILE` decryption**: upload/manage keylogs directly in the Diagnostics tab (`GET/POST/DELETE /api/tls/keylog`) or via `NETMON_TLS_KEYLOG_FILE`, with automatic TCP handshake context framing for `tshark`.
- **TCP Expert Info**: detects retransmissions, duplicate ACKs, out-of-order segments, zero-window probes, RSTs, and measures SYN/SYN-ACK/ACK handshake RTT with one-click jump to the packet.
- **Export HTTP Objects + SHA-256**, **Protocol Hierarchy**, **Multi-Filter IO Graphs**, and **Sequence Flow Diagrams** — all redaction-aware.

### 3. Enterprise NDR Platform (v4.0.0)
- **Live Threat Intelligence (`netmon/threat_feeds.py`)**: Abuse.ch Feodo Tracker, URLhaus, and SSLBL JA3 feeds with optional background refresh (`NETMON_THREAT_FEEDS=1`) and instant IOC matching. Optional ThreatFox (`NETMON_THREATFOX_AUTH_KEY`) and CISA KEV (`NETMON_CISA_KEV=1`) feeds are also supported. Spamhaus DROP and additional blocklists are supported through `--update-intel` / `netmon/enrich.py`.
- **Active Response &amp; Containment (`netmon/respond.py`)**: block/unblock hostile IPs via `iptables`/`ip6tables`, `nftables` (INPUT + FORWARD chains), or webhook with TTL expiration, RFC1918/loopback/own-IP/gateway guards, idempotent rules, verified unblock, and dry-run (`record`) mode by default.
- **Tamper-Evident Audit Log (`netmon/audit_log.py`)**: append-only SHA-256 hash-chained audit trail with live cryptographic verification.
- **Incident Case Management &amp; STIX 2.1 (`netmon/cases.py`)**: structured cases (`open` / `investigating` / `resolved` / `closed`), analyst notes, IOC tracking, and 1-click **STIX 2.1 JSON** bundle export.
- **Zeek / Suricata EVE Ingestion &amp; Rule Importer (`netmon/ingest.py`, `netmon/rule_import.py`)**: ingest Zeek JSON and Suricata EVE logs via API, and import community **Sigma YAML** or **Suricata `.rules`** directly into WirePulse's detection engine.
- **Fingerprinting &amp; Behavioral Baselines (`netmon/fingerprint.py`, `netmon/baseline.py`)**: JA3/JA4, HASSH (SSH), DHCP Option 55, HTTP/2 SETTINGS, and passive TCP OS fingerprinting (`NETMON-019`), plus per-host behavioral anomaly detection (`NETMON-020`).
- **Rust Core &amp; Sensor (`rust/wirepulse_core`)**: optional PyO3 parser for classic PCAP/PCAPNG with L2–L4 metadata, TCP stream reassembly with HTTP/TLS SNI extraction, and a Linux `wirepulse-sensor` binary with AF_PACKET live capture (`cargo run --bin wirepulse-sensor -- --interface eth0`). `scripts/sensor_bridge.py` forwards sensor JSONL stats to a fleet hub heartbeat; `wirepulse-sensor --bpf FILTER` compiles/attaches classic BPF via tcpdump.
- **Multi-Sensor Fleet, Telemetry Export, eBPF &amp; OIDC SSO**: register distributed edge sensors with HMAC-authenticated heartbeats (`netmon/fleet.py`); optionally mirror queued alerts/DNS/HTTP to ClickHouse HTTP, DuckDB (when the `duckdb` package is installed), or PostgreSQL (`netmon/storage_backends.py`); inspect Linux eBPF/BTF capability readiness and optionally run the bpftrace TLS uprobe runner (`netmon/ebpf_probe.py`); authenticate via OIDC SSO with JWKS signature verification, strict nonce/exp/issuer/audience checks, and file-backed shared pending state for multi-process deployments (`netmon/oidc.py`); or run a public read-only sandbox with `--demo` (bundled capture only).

---

## 🛡 Built-in Detections (MITRE ATT&amp;CK)

Built-in rules live in [`netmon/rulepacks/builtin.yml`](netmon/rulepacks/builtin.yml). Add custom rules in `$NETMON_DATA_DIR/rules/`, pass `--rules PATH`, or import Sigma/Suricata rules live in the dashboard.

<details>
<summary><strong>All 20 built-in rules (NETMON-001 … NETMON-020) &amp; custom YAML rule example</strong></summary>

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

| ID | Severity | Detection | MITRE ATT&amp;CK |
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
| `NETMON-019` | high | Malicious HASSH / suspicious client fingerprint | T1021.004, T1071 |
| `NETMON-020` | medium | Behavioral host baseline anomaly | T1071, T1041 |

Full rule schema and 17 operators: **[docs/RULES.md](docs/RULES.md)**.

</details>

---

## ⚙️ Configuration &amp; CLI

Every setting can come from environment variables or a YAML/JSON file (`--config FILE` or `NETMON_CONFIG`). Start from [`netmon.example.yaml`](netmon.example.yaml).

<details>
<summary><strong>CLI flags, environment variables &amp; start scripts</strong></summary>

| Option | Description |
|---|---|
| `-i, --interface IFACE` | Capture interface |
| `-p, --port PORT` | Dashboard port (default `9000`) |
| `--host HOST` | Bind address (default `127.0.0.1`; non-local binds enable auth) |
| `--password PASS` | Dashboard password (or `NETMON_PASSWORD` / `NETMON_PASSWORD_HASH`) |
| `--demo` | Public read-only demo sandbox (no auth, blocks all write APIs with `403`, replays `samples/demo.pcap`) |
| `--replay FILE` | Replay a `.pcap`/`.pcapng` into the live dashboard without root |
| `--config FILE` | YAML/JSON config file |
| `--bpf FILTER` | Capture filter in tcpdump/BPF syntax |
| `--rules PATH` | Extra YAML rule file or directory (repeatable) |
| `-w, --write FILE` | Append captured packets to a PCAP |
| `--tls-cert FILE`, `--tls-key FILE` | Serve HTTPS directly |
| `--update-intel` | Download threat blocklists and GeoIP/ASN databases, then exit |
| `--pcap FILE` | Offline raw-text PCAP forensics (`--skip`, `--filter`, `--extract`, `--engine`) |

| Environment Variable | Description |
|---|---|
| `NETMON_HOST`, `NETMON_PORT` | Bind address (`127.0.0.1`) and port (`9000`). |
| `NETMON_USER`, `NETMON_PASSWORD`, `NETMON_PASSWORD_HASH` | Dashboard login (prefer PBKDF2 hash). |
| `NETMON_DEMO_MODE=1` | Enforce read-only public demo sandbox (raw packet/stream/tree/payload endpoints restricted). |
| `NETMON_CAPTURE_BACKEND=scapy\|dumpcap` | Live capture backend (default `scapy`; `dumpcap` requires an interface and Wireshark dumpcap). |
| `NETMON_DETAIL_PACKETS` | Number of recent packets kept in the raw/layer detail cache (default `200`, bounded by `NETMON_UI_PACKETS`). |
| `NETMON_THREAT_FEEDS=1` | Enable periodic Abuse.ch threat-feed refresh in the background. |
| `NETMON_THREATFOX_AUTH_KEY` | Optional ThreatFox API key; enables the ThreatFox IOC feed when set. |
| `NETMON_CISA_KEV=1` | Enable the CISA Known Exploited Vulnerabilities JSON feed. |
| `NETMON_OIDC_STATE_FILE` | Shared OIDC pending state file (default `DATA_DIR/oidc_pending.json`; empty string = memory-only). |
| `NETMON_AUDIT_ANCHOR_FILE` | Optional external audit-chain anchor file path (defaults to `<audit.db>.anchor.json`; detects DB chain recomputation). |
| `NETMON_AUDIT_ANCHOR_URL`, `NETMON_AUDIT_ANCHOR_SECRET` | Optional remote audit checkpoint POST URL and HMAC-SHA256 signing secret. |
| `NETMON_LLM_MAX_CONCURRENCY` | Max concurrent LLM requests/streams (default `2`). |
| `NETMON_STORAGE_BACKEND=sqlite\|clickhouse\|duckdb\|postgres` | Optional external telemetry mirror for queued alerts/DNS/HTTP. |
| `NETMON_DATA_DIR` | Data folder (`~/.local/share/netmon`): DB, reports, custom rules, keys. |
| `NETMON_TLS_KEYLOG_FILE` | Path to an `SSLKEYLOGFILE` for `tshark` TLS decryption. |
| `NETMON_LLM_PROVIDER`, `_MODEL`, `_BASE_URL`, `_API_KEY`, `_MAX_TOKENS` | AI provider settings (also configurable live in the UI). |
| `NETMON_NOTIFY_*`, `NETMON_SMTP_*`, `NETMON_EMAIL_TO` | Notification channels and severity filters. |
| `NETMON_RETENTION_DAYS` | Prune SQLite history older than N days (default `30`, `0` = forever). |
| `NETMON_ALLOWLIST_CIDRS`, `_DOMAINS`, `_MACS`, `_RULES` | Trusted-asset allowlists (comma-separated). |

Internet-facing production (nginx/Caddy TLS, trusted proxies, host allowlist, production validation and hardening): **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#internet-facing-production)** · Full deployment recipes (systemd, reverse proxy, Prometheus, hardening): **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** · External staging checks: **[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)**.

</details>

---

## 🔌 API &amp; Integrations

Authenticate with **API tokens** (`Authorization: Bearer nm_…` or `X-API-Key`), **HTTP Basic**, **OIDC SSO**, or a **session cookie** (+ `X-CSRF-Token` on mutations). System roles: `owner`/`admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, and `integration`; tokens support optional permission scopes and expiry (`expires_in_days`).

<details>
<summary><strong>REST API endpoint summary &amp; curl examples</strong></summary>

```bash
# Search live capture with a Wireshark display filter
curl -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter=http.host == "example.com" && tcp.port in {80 443}' \
  http://localhost:9000/api/packets/search

# Explain a single packet with AI (sanitized metadata only)
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"packet_id": 12}' \
  http://localhost:9000/api/ai/explain-packet

# Stream live SSE events or scrape Prometheus metrics
curl -N -H "Authorization: Bearer $TOKEN" http://localhost:9000/api/events
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/metrics
```

| Group | Endpoints |
|---|---|
| **Workbench &amp; Inspection** | `GET /api/packets/search`, `GET /api/packet/<id>`, `GET /api/packet/<id>/tree`, `GET /api/packet/<id>/decode`, `GET /api/stream`, `GET /api/filter/fields`, `GET /api/filter/validate`, `GET /api/coloring-rules` |
| **Diagnostics &amp; TLS** | `GET/POST/DELETE /api/tls/keylog`, `GET /api/diagnostics/expert`, `GET /api/diagnostics/objects`, `GET /api/diagnostics/objects/<id>/download`, `GET /api/diagnostics/hierarchy`, `GET /api/diagnostics/io-graph`, `GET /api/diagnostics/flow-diagram` |
| **Interactive PCAP Workbench** | `GET /api/workbench/sessions`, `POST /api/workbench/open`, `GET /api/workbench/<sid>/packets`, `GET /api/workbench/<sid>/packet/<pid>/tree`, `GET /api/workbench/<sid>/expert`, `DELETE /api/workbench/<sid>` |
| **AI &amp; Topology** | `GET /api/ai/status`, `POST /api/ai/config`, `POST /api/ai/toggle`, `POST /api/ai/filter`, `POST /api/ai/explain-packet`, `POST /api/chat`, `GET /api/topology` |
| **Detections &amp; Rules** | `GET /api/alerts`, `GET/PATCH /api/alerts/<uid>`, `POST /api/alerts/<uid>/suppress`, `GET/POST /api/suppressions`, `GET/POST /api/rules`, `POST /api/rules/reload`, `POST /api/rules/validate`, `POST /api/rules/import` |
| **Cases &amp; STIX 2.1** | `GET/POST /api/cases`, `GET/PATCH /api/cases/<id>` (add notes via `note`), `GET /api/cases/<id>/export?format=stix` |
| **Intel, Response &amp; Audit** | `GET /api/threat-intel/status`, `POST /api/threat-intel/refresh`, `GET /api/respond/blocks`, `POST /api/respond/block`, `DELETE /api/respond/block/<ip>`, `GET /api/audit-log`, `GET /api/audit-log/verify` |
| **Ingestion &amp; Baselines** | `POST /api/ingest/eve`, `POST /api/ingest/zeek` (alias), `GET /api/baselines` |
| **Fleet, Storage &amp; eBPF** | `GET /api/fleet/sensors`, `POST /api/fleet/register`, `POST /api/fleet/heartbeat`, `DELETE /api/fleet/sensors/<id>`, `GET /api/storage/status`, `GET /api/ebpf/status` |
| **Operations &amp; Telemetry** | `GET /healthz`, `GET /metrics`, `GET /api/full-stats`, `GET /api/events`, `GET /api/capture/status`, `POST /api/capture/pause`, `POST /api/capture/resume`, `GET/POST /api/tokens`, `GET /api/history`, `GET /api/incident`, `GET /auth/oidc/login` |

Full OpenAPI 3.0 spec: **[docs/API.md](docs/API.md)** · **[docs/openapi.yaml](docs/openapi.yaml)**.

</details>

---

## 🔒 Security

- **Localhost-first**: binds `127.0.0.1` by default; non-loopback binds automatically enforce authentication.
- **Hardened auth**: PBKDF2/scrypt password hashes, HMAC-signed `HttpOnly`/`SameSite=Lax` cookies, CSRF protection, per-IP login lockout (`429` + `Retry-After`), SHA-256-hashed role/scoped/expiring API tokens enforced by a centralized permission matrix, OIDC SSO, and strict CSP/security headers.
- **Redaction by design**: credential-bearing payloads are masked across live rows, PCAP Workbench, protocol trees, Hex dumps, Follow Stream, exported HTTP objects, incident reports, and LLM prompts.
- **In-memory AI keys, viewer isolation &amp; `--demo` guard**: UI-entered AI keys stay strictly in server RAM; `--demo` mode blocks all mutating APIs AND raw PCAP/evidence/process/keylog/packet-detail/decode/tree/stream/search endpoints with `403`; `viewer` tokens are blocked from raw capture, payloads, streams, trees, evidence exports, case metadata, and audit-log metadata (admin-only). `--demo` only replays the bundled `samples/demo.pcap`. Responses include strict CSP, COOP/CORP, Permissions-Policy, and HSTS on HTTPS.

See **[SECURITY.md](SECURITY.md)** for the full threat model and responsible disclosure policy.

---

## 🧪 Development

**Requirements:** Python 3.10–3.13.

```bash
pip install -r requirements-dev.txt   # pinned alternative: pip install -r requirements.lock
python3 -m pytest -q                                                          # 280 tests (+ 5 opt-in external integration tests skipped by default)
ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py
python3 scripts/smoke_test.py                                                 # full CLI + replay + API + SSE smoke test
python3 scripts/check_openapi_routes.py                                       # Flask routes vs docs/openapi.yaml
python3 scripts/fuzz_soak.py --seconds 30                                     # parser fuzz + replay soak
python3 scripts/sensor_bridge.py --help                                       # wirepulse-sensor JSONL -> fleet heartbeat
cd rust/wirepulse_core && cargo test --locked                                 # Rust parser/stream/sensor tests
```

<details>
<summary><strong>Project layout &amp; documentation index</strong></summary>

```text
advanced_packet_monitor.py   entry point (live monitor, --pcap, --replay, --demo, --update-intel)
pcap_analyzer.py             standalone PCAP analyzer entry point
netmon/
  capture.py                 sniffing, decoding, JA3/JA4, HTTP/2, WebSocket, secret audit, replay
  dissect.py                 3-pane protocol tree (tshark -T pdml + byte-offset Scapy fallback)
  display_filter.py          Wireshark display filters (tshark -Y + cached Python engine + autocomplete)
  diagnostics.py             TCP Expert Info, RTT, Export Objects, Protocol Hierarchy, IO Graph, Flow Diagram
  workbench.py               isolated Interactive PCAP Workbench, AI filter/explainer, topology graph
  ring_capture.py            O(1) IndexedPcapReader, rotating IndexedPcapRing, dumpcap command-builder probe
  streams.py                 live TCP reassembly for HTTP, TLS ClientHello (JA3/JA4)
  secrets_audit.py           redacted credential & encryption hygiene audit
  detections.py              behavioral detectors + rule evaluation + allowlist checks
  rules.py                   YAML rule engine (17 operators, validation, overrides)
  rulepacks/builtin.yml      20 built-in MITRE ATT&CK rules (NETMON-001..020)
  alerts.py                  alert lifecycle, notes, grouping, suppressions
  cases.py                   incident case management, IOC tracking & STIX 2.1 export
  threat_feeds.py            Abuse.ch Feodo/URLhaus/SSLBL IOC feeds (Spamhaus DROP via enrich.py)
  fingerprint.py             HASSH, DHCP Option 55, HTTP/2 & passive TCP OS fingerprinting
  baseline.py                per-host behavioral profiling & anomaly detection
  respond.py                 active IP containment (iptables/nftables/webhook + dry-run)
  audit_log.py               append-only SHA-256 hash-chained audit trail
  ingest.py                  Zeek JSON & Suricata EVE log ingestion
  rule_import.py             Sigma YAML & Suricata .rules importer
  fleet.py                   multi-sensor fleet registration & heartbeat aggregation
  storage_backends.py        optional ClickHouse / DuckDB / PostgreSQL telemetry export adapters
  ebpf_probe.py              Linux eBPF / BTF capability probe + bpftrace script generator
  oidc.py                    OIDC SSO authentication helper
  llm.py / ai.py             multi-provider LLM client, runtime presets & AI analyst
  web.py                     Flask console, REST API, SSE, auth, diagnostics & workbench routes
  store.py                   SQLite WAL history, alerts, suppressions, tokens, retention
  templates/                 Obsidian & Crimson zero-scroll SOC wallboard, login & packet pages
tests/                       pytest suite (280 tests across Python 3.10–3.13)
scripts/smoke_test.py        end-to-end smoke test
samples/demo.pcap            synthetic demo capture (safe, no real data)
docs/                        banner, demo MP4/GIF, architecture, rules, API, OpenAPI, deployment, screenshots
```

- **Architecture** — [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Rules reference** — [docs/RULES.md](docs/RULES.md)
- **API &amp; OpenAPI** — [docs/API.md](docs/API.md) · [docs/openapi.yaml](docs/openapi.yaml)
- **Deployment** — [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Roadmap** — [ROADMAP.md](ROADMAP.md)
- **Enterprise roadmap** — [TO_ENTERPRISE.md](TO_ENTERPRISE.md)
- **Threat model &amp; ADRs** — [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) · [docs/adr/](docs/adr/README.md)
- **Support &amp; governance** — [SUPPORT.md](SUPPORT.md) · [GOVERNANCE.md](GOVERNANCE.md)
- **AI setup** — [AI_SETUP.md](AI_SETUP.md) · [OLLAMA_FIX.md](OLLAMA_FIX.md)
- **Contributing** — [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security &amp; Changelog** — [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

</details>

---

<div align="center">

**WirePulse** is MIT licensed. Built for defenders, blue teams, homelab engineers, and packet analysts.
<sub>Only monitor networks you own or are explicitly authorized to monitor.</sub>

</div>

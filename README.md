<div align="center">

# WirePulse

**Wireshark-class 3-pane packet inspection meets a Zero-Scroll Obsidian &amp; Crimson SOC wallboard, MITRE ATT&CK NDR, multi-provider AI triage (Ollama · Groq · Gemini · ChatGPT · DeepSeek · Custom API), and distributed fleet orchestration — in one self-hosted Python console.**

[![CI](https://github.com/z0uz/wirepulse/actions/workflows/ci.yml/badge.svg)](https://github.com/z0uz/wirepulse/actions/workflows/ci.yml)
[![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%E2%80%93%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Version 4.0.0](https://img.shields.io/badge/version-4.0.0-ffb000)](CHANGELOG.md)
[![Tests: 188 passing](https://img.shields.io/badge/tests-188%20passing-00e68a)](#development)
[![Docker ready](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-00d4ff)](LICENSE)

[60-Second Quick Start](#-60-second-quick-start) · [Live Demo Clip](#-visual-tour) · [Why WirePulse?](#-why-wirepulse) · [Architecture](#-architecture) · [Features](#-features) · [API](#-api--integrations) · [Security](#-security)

</div>

> [!WARNING]
> Only monitor networks you own or are explicitly authorized to monitor. Some optional start scripts
> use ARP spoofing (MITM). Read [SECURITY.md](SECURITY.md) before deploying.

<p align="center">
  <img src="docs/demo.gif" alt="WirePulse — Live SOC Wallboard, Galactic Wire Topology, Right-Click AI Packet Analysis, Cases, Audit &amp; Fleet Demo" width="100%">
  <br>
  <em>Full 1280×720 HD walkthrough: <a href="docs/demo.mp4"><code>docs/demo.mp4</code></a> · Static hero: <a href="docs/dashboard-overview.png"><code>docs/dashboard-overview.png</code></a></em>
</p>

---

## ⚡ 60-Second Quick Start

Try the entire **WirePulse** console — Zero-Scroll SOC wallboard, 3-pane Wireshark workbench, right-click AI packet analysis, detections, cases, and live galactic topology — **without root** using the bundled synthetic capture (`samples/demo.pcap`):

```bash
git clone https://github.com/z0uz/wirepulse.git
cd wirepulse
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Launch against the bundled demo capture (no root required)
python3 advanced_packet_monitor.py --replay samples/demo.pcap --password demo
# Open http://localhost:9000   →   user: admin · password: demo

# Or launch a public read-only demo sandbox (no login, all write APIs return 403)
python3 advanced_packet_monitor.py --demo
```

<details>
<summary><strong>Live capture, pip package &amp; Docker one-liners</strong></summary>

### Live capture (requires root or `CAP_NET_RAW`)

```bash
sudo python3 advanced_packet_monitor.py -i wlan0
sudo python3 advanced_packet_monitor.py -i eth0 --host 0.0.0.0 --password 'long-random-password'
```

### Install as a package

```bash
pip install '.[extras]'   # adds maxminddb + brotli; installs netmon, pcap-analyzer, netmon-intel
netmon --version
```

### Docker &amp; Compose

```bash
docker build -t netmon .
docker run -d --name netmon --restart unless-stopped \
  --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v netmon-data:/data -e NETMON_PASSWORD=change-me \
  netmon -i eth0
```

```bash
# Or with docker-compose.yml
NETMON_PASSWORD=change-me NETMON_INTERFACE=eth0 docker compose up -d --build

# Offline PCAP analysis needs no privileges
docker run --rm -v "$PWD":/cap netmon --pcap /cap/capture.pcap -o /cap/report.txt
```

**Optional system tools:** `sudo apt install tshark tcpdump` enables full `tshark -T pdml` / `-V` dissection, `tshark -Y` display filters, TLS `SSLKEYLOGFILE` decryption, and optional wire-speed `dumpcap` ring-buffer capture. Without `tshark`, NetMon automatically falls back to Scapy + its built-in Python filter engine.

**Optional AI:** Install [Ollama](https://ollama.com) locally (`ollama pull qwen2.5-coder:3b`) or configure OpenAI, Anthropic, or Gemini — see [AI_SETUP.md](AI_SETUP.md). Natural-language filtering and packet explanations also work offline via built-in deterministic heuristics.

</details>

---

## 🔥 Why WirePulse?

Wireshark is the gold standard for opening a file on your desktop and inspecting one protocol. **WirePulse** brings **Wireshark's 3-pane inspection workflow into the browser** and wraps it with everything Wireshark doesn't do: **a zero-scroll SOC wallboard, continuous live NDR, MITRE ATT&CK detections, redacted secret auditing, multi-provider AI triage, active containment, case management, and distributed fleet orchestration**.

| Capability | WirePulse | Wireshark |
|---|---|---|
| **3-pane packet workbench** (packet list + protocol tree + byte-linked Hex/ASCII) | ✅ Browser (virtualized grid, `j`/`k`/`/` nav) | ✅ Desktop GUI |
| **Display filters + autocomplete + syntax validation + coloring rules** | ✅ `tshark -Y` + cached Python fallback | ✅ Native |
| **TLS `SSLKEYLOGFILE` decryption** | ✅ Upload/manage in UI or env var | ✅ Preferences |
| **TCP Expert Info** (retransmissions, dup ACKs, zero-window, handshake RTT) | ✅ Live &amp; PCAP Diagnostics tab | ✅ Analyze menu |
| **Export HTTP Objects + SHA-256**, **Protocol Hierarchy**, **IO Graphs**, **Flow Ladder** | ✅ Interactive SVG + redaction-aware | ✅ Native |
| **Isolated Interactive PCAP Workbench** | ✅ Open `.pcap`/`.pcapng`/`.cap` alongside live capture | Single file per window |
| **AI natural-language filter bar + "Explain this packet"** | ✅ Local Ollama / Cloud LLM + offline fallback | — |
| **Always-on live capture + SQLite WAL history** | ✅ Continuous server + Prometheus `/metrics` + SSE | Desktop capture |
| **Detection engine + MITRE ATT&CK + Alert-to-Packet deep links** | ✅ 20 YAML rules + stateful behavioral detectors &amp; baselines | Display filters only |
| **Live Network Topology map** | ✅ 3D Galactic Wire Topology + Interactive SVG (click host/edge to filter) | — |
| **Cleartext credential audit with redaction** | ✅ Never stores, displays, or sends raw secrets | Shows raw values |
| **JA3 / JA4 / HASSH / DHCP / HTTP2 / TCP OS fingerprinting** | ✅ Built-in (`NETMON-019`) | Native dissectors |
| **Live Threat Intel + Active Response + SHA-256 Audit Log** | ✅ Abuse.ch / CISA KEV / Spamhaus, `iptables`/`nftables`/webhook, tamper-evident chain | — |
| **Case Management, STIX 2.1 &amp; Sigma/Suricata Rule Importer** | ✅ Full incident locker + 1-click STIX 2.1 + Zeek/EVE ingest | — |
| **Multi-Sensor Fleet, Pluggable Storage &amp; Linux eBPF** | ✅ Fleet hub/heartbeat, SQLite/ClickHouse/DuckDB, eBPF socket telemetry | — |
| **Alert grouping, allowlists, suppressions &amp; Slack/Discord/Telegram/Email** | ✅ Full lifecycle | — |
| **Multi-user API tokens (`admin`/`viewer`), OIDC SSO, `--demo` sandbox** | ✅ Production-ready Waitress server | — |

> **Best of both worlds:** When `tshark` and `dumpcap` are installed on the host, NetMon delegates deep PDML dissection, TLS decryption, display filters, and wire-speed ring-buffer capture directly to Wireshark's own engine while layering continuous detection, redaction, AI, and a browser console on top.

---

## 📸 Visual Tour

### Zero-Scroll Obsidian &amp; Crimson SOC Wallboard · Galactic Wire Topology · Interactive Attack Surface

All **14 tactical telemetry panels** fit on a single `100vh` screen with zero vertical scrolling, a collapsible sidebar menu (`Hide` / `Menu` or `[`), a 4-arm 3D spiral galaxy Wire Topology with shooting-star packet comets and hoverable host nodes, an interactive 6×10 Attack Surface heatmap with rich hover inspection cards, and a right-hand slide-over Packet Inspector Drawer.

| Interactive Attack Surface Hover &amp; Galactic Wire Topology | Right-Hand Slide-Over Packet Inspector Drawer |
|---|---|
| ![Interactive Attack Surface and Galactic Wire Topology](docs/dashboard-attack-surface.png) | ![Slide-Over Packet Inspector Drawer](docs/packet-inspection.png) |

### v4.0.0 NDR Operations: Case Locker · Threat Intel &amp; Active Response · Distributed Fleet

Full incident case management with STIX 2.1 export, live Abuse.ch / CISA KEV / Spamhaus threat feeds, dry-run/live `iptables`/`nftables` containment, SHA-256 hash-chained audit logs, Sigma/Suricata rule importing, and multi-sensor fleet orchestration — all built directly into the console.

| Incident Case Locker &amp; STIX 2.1 Export | Audit Log (SHA-256 Chain), Threat Intel &amp; Active Response |
|---|---|
| ![Incident Case Locker](docs/dashboard-cases.png) | ![Audit and Threat Intel](docs/dashboard-audit-intel.png) |

<p align="center">
  <img src="docs/dashboard-fleet-scale.png" alt="Distributed Edge Sensors, Storage Backends, Behavioral Baselines and eBPF Readiness" width="100%">
</p>

### 3-Pane Wireshark Workbench · AI Filter · Packet Explainer · Byte-Linked Hex

Open live capture or any uploaded `.pcap`/`.pcapng` side by side, translate natural language (`show failed DNS` → `dns.flags.rcode != 0`), explain any packet in plain English, and click any protocol layer or field to highlight its exact bytes in the Hex/ASCII pane.

<p align="center">
  <img src="docs/wireshark-workbench.png" alt="3-pane Wireshark workbench with AI filter, packet explainer, and byte-linked Hex/ASCII" width="100%">
</p>

### Live Network Topology Map &amp; Byte-Linked Protocol Inspector

| Interactive Live Network Topology (click any host/edge to filter) | Byte-Linked Protocol Tree + Hex/ASCII Highlighting |
|---|---|
| ![Live Network Topology Map](docs/topology-map.png) | ![Byte-linked protocol inspector](docs/byte-linked-inspector.png) |

| Redacted Secret &amp; Encryption Hygiene Audit | Standalone Packet Detail View |
|---|---|
| ![Secret audit](docs/dashboard-secret-audit.png) | ![Packet inspection](docs/packet-inspection.png) |

<details>
<summary><strong>More screenshots: PCAP Lab</strong></summary>

![PCAP Lab](docs/dashboard-pcap-tab.png)

</details>

---

## 🏗 Architecture

```mermaid
flowchart LR
    NIC["NIC / dumpcap Ring Buffer / PCAP Replay"] --> CAP["Capture + TCP Reassembly<br/>JA3 · JA4 · HTTP/2 · WebSocket"]
    PCAP["Uploaded .pcap / .pcapng"] --> WB["Isolated PCAP Workbench<br/>O(1) Indexed Reader"]

    CAP --> DET["Detection Engine<br/>20 YAML Rules + Baselines + Fingerprints"]
    CAP --> AUDIT["Redacted Secret Audit<br/>A+–F Hygiene Grade"]
    CAP --> DB[("SQLite WAL / ClickHouse / DuckDB<br/>Alerts · Cases · Audit Chain · Sites")]

    DET --> ALR["Alert Manager &amp; Cases<br/>Grouping · STIX 2.1 · Active Response"]
    ALR --> NOTIF["Slack · Discord · Telegram<br/>ntfy · Email · Webhooks"]

    CAP --> WEB["Flask Console · REST API · SSE<br/>SOC Wallboard · 3-Pane Workbench · Fleet"]
    WB --> WEB
    ALR --> WEB
    AUDIT --> WEB
    DB --> WEB

    WEB --> DIAG["Diagnostics Engine<br/>TCP Expert · Export Objects · IO Graph · Flow"]
    WEB --> TSHARK["tshark / Scapy<br/>PDML Tree · TLS Keylog · Cached Filters"]
    WEB --> AI["AI Analyst & Filter Bar<br/>Ollama / OpenAI / Anthropic / Gemini"]
```

---

## 🚀 Features

### 1. Wireshark-Parity 3-Pane Packet Workbench
- **Virtualized 3-pane layout**: Packet List (smooth 60 FPS virtual scrolling for 2,000–10,000+ buffered packets) + collapsible Protocol Layer Tree (`tshark -T pdml` with byte-offset Scapy fallback) + **byte-linked Hex/ASCII** highlighting.
- **Display filters with autocomplete &amp; live syntax validation**: supports `tshark -Y` plus a fast cached Python fallback, set membership (`tcp.port in {80 443}`), bare protocols (`dns`, `http`, `tls`), negation (`!(arp.opcode == 1)`), and strict unknown-field validation (`400` on invalid syntax).
- **Packet coloring rules &amp; keyboard workflow**: automatic color coding for SYN/RST, HTTP/DNS errors, TLS, and alerted packets; `j`/`k` packet navigation, `/` filter focus, `f` Follow Stream, and right-click *Apply as Filter* / *Prepare as Filter* / *Follow Stream*.
- **Follow TCP/UDP Stream**: bidirectional sequence-ordered reassembly with automatic secret redaction in both Live Capture and uploaded PCAP Workbench sessions.

### 2. Deep Diagnostics &amp; TLS Decryption
- **TLS `SSLKEYLOGFILE` decryption**: upload/manage a keylog file directly in the Diagnostics tab (`GET/POST/DELETE /api/tls/keylog`) or set `NETMON_TLS_KEYLOG_FILE`; NetMon automatically supplies preceding TCP handshake context frames to `tshark` so encrypted sessions decrypt cleanly.
- **TCP Expert Info**: detects retransmissions, duplicate ACKs, out-of-order segments, zero-window probes, RSTs, and measures SYN/SYN-ACK/ACK handshake RTT — with one-click jump directly to the offending packet.
- **Export Objects (HTTP)**: reconstructs HTTP response payloads (including chunked transfer encoding and proper HEAD/204/304 handling), computes SHA-256 hashes, scans full bodies for credential redaction, and offers one-click download.
- **Protocol Hierarchy, Multi-Filter IO Graphs &amp; Sequence Flow Diagrams**: interactive SVG charts to plot multiple display filters simultaneously and trace host-to-host packet ladders.

### 3. Beyond Wireshark: PCAP Workbench, AI Filter, Topology &amp; Scale
- **Interactive PCAP Workbench**: upload `.pcap`, `.pcapng`, or `.cap` files into isolated sessions (`/api/workbench/*`) and inspect them with the full 3-pane workbench, quick filters, Follow Stream, and Expert Info without touching live capture state.
- **AI Filter Bar &amp; Packet Explainer**: type plain English (`"show failed DNS"`, `"TCP resets to port 443"`) to compile a validated display filter, or click **Explain** on any packet for a plain-English breakdown (uses your configured LLM with sanitized metadata only, or works completely offline via built-in heuristics).
- **JA4 + Modern Protocols**: computes **JA4** alongside **JA3/JA3S** on TLS handshakes and tags HTTP/2 cleartext prefaces and WebSocket upgrades.
- **Alert-to-Packet Deep Links &amp; Live Network Topology Map**: click `Packets →` on any detection alert to jump straight into the 3-pane workbench filtered to that conversation, or click any host/edge on the interactive SVG topology map.
- **High-Speed Scale (`netmon/ring_capture.py`)**: `IndexedPcapReader` (O(1) random-access frame seek via 16-byte PCAP header scanning), `IndexedPcapRing` (on-disk rotating PCAP ring buffer with byte-offset index), optional wire-speed `dumpcap` capture wrapper, and LRU-cached display filter evaluation.

### 4. Continuous Detection, Alerting &amp; Redacted Secret Auditing
- **20 built-in MITRE ATT&CK rules** (`NETMON-001` … `NETMON-020`) + **YAML rule engine** with 17 operators (`eq`, `ne`, `in`, `not_in`, `contains`, `regex`, `cidr`, `not_cidr`, …), live dashboard rule editor, and stateful behavioral detectors (SYN scans, host sweeps, ARP spoofing, C2 beaconing, DNS tunneling/DGA/NXDOMAIN bursts, data exfiltration, ICMP tunneling, RST floods, malicious JA3/HASSH, and behavioral baseline anomalies).
- **Full alert lifecycle**: `new` → `acked` → `resolved`, notes, fingerprint grouping (`×N`), trusted CIDR/domain/MAC/rule allowlists, time-boxed suppressions, and non-blocking notifications to **Slack, Discord, Telegram, ntfy, Email (SMTP), and Webhooks**.
- **Privacy-first credential auditing**: detects cleartext HTTP Basic/Bearer/cookies, AWS/GitHub/GitLab/Slack/Google/JWT/PEM keys, and legacy cleartext protocols (FTP, Telnet, POP3, IMAP, SMTP, LDAP, Redis, SNMP v1/v2c) — **raw secret values are never stored in audit records, logged, displayed in the inspector, included in HTTP Export Objects, or sent to any LLM**, yielding an A+–F hygiene grade *(raw `.pcap` downloads via `/api/export.pcap` preserve original wire frames)*.

### 5. Enterprise NDR Platform (v4.0.0): Cases, Threat Intel, Active Response, Fleet &amp; Scale
- **Live Threat Intelligence Feeds (`netmon/threat_feeds.py`)**: ingests Abuse.ch Feodo Tracker, URLhaus, ThreatFox, CISA KEV, and Spamhaus DROP with scheduled refresh and instant IP/domain IOC matching.
- **Active Response &amp; Containment (`netmon/respond.py`)**: block/unblock hostile IPs via `iptables`, `nftables`, or outbound webhook with TTL expiration, RFC1918/loopback safety guards, and safe dry-run (`record`) mode by default.
- **Tamper-Evident Audit Log (`netmon/audit_log.py`)**: append-only SHA-256 hash-chained audit trail of operator and automated containment actions with live cryptographic integrity verification.
- **Incident Case Management &amp; STIX 2.1 (`netmon/cases.py`)**: group alerts and IOCs into structured cases (`open` / `investigating` / `resolved` / `closed`), add analyst notes, and export standard **STIX 2.1 JSON** threat bundles in one click.
- **Zeek / Suricata EVE Ingestion &amp; Rule Importer (`netmon/ingest.py`, `netmon/rule_import.py`)**: ingest Zeek JSON and Suricata EVE logs via API, and import community **Sigma YAML** or **Suricata `.rules`** directly into NetMon's detection engine.
- **Protocol Fingerprinting &amp; Behavioral Baselines (`netmon/fingerprint.py`, `netmon/baseline.py`)**: HASSH (SSH), DHCP Option 55, HTTP/2 SETTINGS, and passive TCP OS fingerprinting (`NETMON-019`), plus per-host behavioral profiling that flags anomalous traffic spikes and new destinations (`NETMON-020`).
- **Multi-Sensor Fleet, Pluggable Storage, eBPF &amp; OIDC SSO**: register distributed edge sensors with HMAC-authenticated heartbeats (`netmon/fleet.py`), configure ClickHouse/DuckDB analytical backends alongside SQLite (`netmon/storage_backends.py`), inspect Linux eBPF/BTF socket telemetry readiness (`netmon/ebpf_probe.py`), authenticate via OIDC SSO (`netmon/oidc.py`), or launch a safe read-only public sandbox with `--demo`.

---

## ⚙️ Configuration &amp; CLI

Every setting can come from environment variables or a YAML/JSON file (`--config FILE` or `NETMON_CONFIG`). Start from [`netmon.example.yaml`](netmon.example.yaml).

<details>
<summary><strong>Example YAML config &amp; common environment variables</strong></summary>

```yaml
host: 0.0.0.0
port: 9000
password_hash: "pbkdf2:sha256:260000$..."    # or NETMON_PASSWORD_HASH
secret_key: "..."                            # or auto-generated in DATA_DIR/session.key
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

| Variable | Description |
|---|---|
| `NETMON_HOST`, `NETMON_PORT` | Bind address (default `127.0.0.1`) and port (`9000`). Non-loopback binds require a password. |
| `NETMON_USER`, `NETMON_PASSWORD`, `NETMON_PASSWORD_HASH` | Dashboard login (default user `admin`). Prefer the PBKDF2 hash. |
| `NETMON_NO_AUTH=1` | Disable auth (localhost-only). |
| `NETMON_DATA_DIR` | Data folder (default `~/.local/share/netmon`): DB, reports, custom rules, keys. |
| `NETMON_UI_PACKETS`, `MONITOR_KEEP_PACKETS` | Live UI packet buffer (default `2000`) and raw packet retention (`10000`). |
| `NETMON_TLS_KEYLOG_FILE` | Path to an `SSLKEYLOGFILE` for `tshark` TLS decryption. |
| `NETMON_LLM_PROVIDER`, `NETMON_LLM_MODEL`, `NETMON_LLM_BASE_URL`, `NETMON_LLM_API_KEY` | AI provider (`auto`, `ollama`, `openai`, `anthropic`, `gemini`). |
| `NETMON_NOTIFY_*`, `NETMON_SMTP_*`, `NETMON_EMAIL_TO` | Notification channels and filtering. |
| `NETMON_TLS_CERT`, `NETMON_TLS_KEY` | Serve HTTPS directly (Werkzeug TLS; requires `cryptography`). |
| `NETMON_SERVER` | `auto` (Waitress if installed), `waitress`, or `werkzeug`. |
| `NETMON_RETENTION_DAYS` | Prune SQLite history older than this (default `30`, `0` = forever). |
| `NETMON_ALLOWLIST_CIDRS`, `_DOMAINS`, `_MACS`, `_RULES` | Trusted-asset allowlists (comma-separated). |

Full reference and production deployment recipes (systemd, reverse proxy, Prometheus, hardening): **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

</details>

<details>
<summary><strong>CLI flags, offline PCAP analyzer &amp; start scripts</strong></summary>

```bash
python3 advanced_packet_monitor.py [options]
```

| Option | Description |
|---|---|
| `-i, --interface IFACE` | Capture interface |
| `-p, --port PORT` | Dashboard port (default `9000`) |
| `--host HOST` | Bind address (default `127.0.0.1`; non-local binds enable auth) |
| `--password PASS` | Dashboard password (or `NETMON_PASSWORD` / `NETMON_PASSWORD_HASH`) |
| `--config FILE` | YAML/JSON config file |
| `--bpf FILTER` | Capture filter in tcpdump/BPF syntax |
| `--rules PATH` | Extra YAML rule file or directory (repeatable) |
| `--replay FILE` | Replay a `.pcap`/`.pcapng` into the live dashboard without root |
| `--demo` | Public read-only demo sandbox (no auth, blocks all write APIs with `403`, replays `samples/demo.pcap`) |
| `-w, --write FILE` | Append captured packets to a PCAP |
| `--tls-cert FILE`, `--tls-key FILE` | Serve HTTPS |
| `--update-intel` | Download threat blocklists and GeoIP/ASN databases, then exit |
| `--pcap FILE` | Offline raw-text PCAP analysis (`--skip`, `--filter`, `--extract`, `--engine`) |

```bash
# Standalone offline PCAP forensics
python3 advanced_packet_monitor.py --pcap capture.pcap -o report.txt
python3 advanced_packet_monitor.py --pcap capture.pcap --filter "host 10.0.0.5 and tcp port 80" --extract out/
python3 pcap_analyzer.py capture.pcap
```

| Start Script | Purpose |
|---|---|
| `start_passive_monitor.sh` | Promiscuous mode only — no network changes (safe) |
| `start_monitor_mode.sh` | Wi-Fi monitor mode on an external adapter (`wlan1`), main connection untouched |
| `monitor.sh` | Monitor mode on a USB adapter, restores Wi-Fi on exit |
| `start_complete_monitor.sh [iface]` | ARP-spoof MITM of the local subnet (authorized networks only) |
| `check_status.sh` | Checks capture, dashboard, and MITM status |

</details>

---

## 🛡 Built-in Detections (MITRE ATT&amp;CK)

Built-in rules live in [`netmon/rulepacks/builtin.yml`](netmon/rulepacks/builtin.yml). Add custom rules in `$NETMON_DATA_DIR/rules/` or via `--rules PATH` (or edit and hot-reload them live in the dashboard).

<details>
<summary><strong>All 20 built-in rules (NETMON-001 … NETMON-020) &amp; custom rule example</strong></summary>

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

Full rule schema and operators: **[docs/RULES.md](docs/RULES.md)**.

</details>

---

## 🔌 API &amp; Integrations

Authenticate with **API tokens** (`Authorization: Bearer nm_…` or `X-API-Key`), **HTTP Basic**, or a **session cookie** (+ `X-CSRF-Token` on mutations). Token roles: `admin` (full control) and `viewer` (read-only).

```bash
# Search live capture with a Wireshark display filter
curl -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter=http.host == "example.com" && tcp.port in {80 443}' \
  http://localhost:9000/api/packets/search

# Translate natural language into a display filter
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"prompt":"show failed DNS queries"}' \
  http://localhost:9000/api/ai/filter

# Stream live SSE events or scrape Prometheus metrics
curl -N -H "Authorization: Bearer $TOKEN" http://localhost:9000/api/events
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/metrics
```

<details>
<summary><strong>REST API endpoint summary</strong></summary>

| Group | Endpoints |
|---|---|
| **Workbench &amp; Inspection** | `GET /api/packets/search`, `GET /api/packet/<id>`, `GET /api/packet/<id>/tree`, `GET /api/packet/<id>/decode`, `GET /api/stream`, `GET /api/filter/fields`, `POST /api/filter/validate`, `GET /api/coloring-rules` |
| **Diagnostics &amp; TLS** | `GET/POST/DELETE /api/tls/keylog`, `GET /api/diagnostics/expert`, `GET /api/diagnostics/objects`, `GET /api/diagnostics/objects/<id>/download`, `GET /api/diagnostics/hierarchy`, `GET /api/diagnostics/io-graph`, `GET /api/diagnostics/flow-diagram` |
| **Interactive PCAP Workbench** | `GET /api/workbench/sessions`, `POST /api/workbench/open`, `GET /api/workbench/<sid>/packets`, `GET /api/workbench/<sid>/packet/<pid>/tree`, `GET /api/workbench/<sid>/expert`, `DELETE /api/workbench/<sid>` |
| **AI &amp; Topology** | `POST /api/ai/filter`, `POST /api/ai/explain-packet`, `GET /api/ai/status`, `POST /api/chat`, `GET /api/topology` |
| **Detections &amp; Rules** | `GET /api/alerts`, `GET/PATCH /api/alerts/<uid>`, `POST /api/alerts/<uid>/suppress`, `GET/POST /api/suppressions`, `GET/POST /api/rules`, `POST /api/rules/reload`, `POST /api/rules/validate`, `POST /api/rules/import` |
| **Cases &amp; STIX 2.1** | `GET/POST /api/cases`, `GET/PATCH /api/cases/<id>`, `POST /api/cases/<id>/notes`, `GET /api/cases/<id>/export?format=stix` |
| **Intel, Response &amp; Audit** | `GET /api/threat-intel/status`, `POST /api/threat-intel/refresh`, `GET /api/respond/blocks`, `POST /api/respond/block`, `DELETE /api/respond/block/<ip>`, `GET /api/audit-log`, `GET /api/audit-log/verify` |
| **Ingestion &amp; Baselines** | `POST /api/ingest/zeek`, `POST /api/ingest/eve`, `GET /api/baselines` |
| **Fleet, Storage &amp; eBPF** | `GET /api/fleet/sensors`, `POST /api/fleet/register`, `POST /api/fleet/heartbeat`, `DELETE /api/fleet/sensors/<id>`, `GET /api/storage/status`, `GET /api/ebpf/status` |
| **Operations &amp; Telemetry** | `GET /healthz`, `GET /metrics`, `GET /api/full-stats`, `GET /api/events`, `GET /api/capture/status`, `GET /api/capture/engine`, `POST /api/capture/pause`, `POST /api/capture/resume`, `GET/POST /api/tokens`, `GET /api/history`, `GET /api/incident`, `GET /auth/oidc/login` |

Full OpenAPI 3.0 spec &amp; examples: **[docs/API.md](docs/API.md)** · **[docs/openapi.yaml](docs/openapi.yaml)**.

</details>

---

## 🔒 Security

- **Localhost-first**: binds `127.0.0.1` by default; non-loopback binds automatically require authentication.
- **Hardened auth**: PBKDF2/scrypt password hashes, HMAC-signed `HttpOnly`/`SameSite=Lax` cookies, CSRF protection on cookie mutations, per-IP login lockout (`429` + `Retry-After`), SHA-256-hashed `admin`/`viewer` API tokens, and strict security headers (CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`).
- **Redaction by design**: credential-bearing payloads are masked across live rows, PCAP Workbench, protocol trees, Hex dumps, Follow Stream, exported HTTP objects, incident reports, and LLM prompts.
- **Production server**: Waitress WSGI by default (optional direct TLS via `--tls-cert`/`--tls-key` or behind an HTTPS reverse proxy).

See **[SECURITY.md](SECURITY.md)** for the full threat model and responsible disclosure policy.

---

## 🧪 Development

**Requirements:** Python 3.10–3.13.

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q                                                          # 188 tests
ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py
python3 scripts/smoke_test.py                                                 # full CLI + replay + API + SSE smoke test
```

Or use `make test`, `make lint`, `make smoke`, `make coverage`.

<details>
<summary><strong>Project layout</strong></summary>

```text
advanced_packet_monitor.py   entry point (live monitor, --pcap, --replay, --update-intel)
pcap_analyzer.py             standalone PCAP analyzer entry point
netmon/
  capture.py                 sniffing, decoding, JA3/JA4, HTTP/2, WebSocket, secret audit, replay
  dissect.py                 3-pane protocol tree (tshark -T pdml + byte-offset Scapy fallback)
  display_filter.py          Wireshark display filters (tshark -Y + cached Python engine + autocomplete)
  diagnostics.py             TCP Expert Info, RTT, Export Objects, Protocol Hierarchy, IO Graph, Flow Diagram
  workbench.py               isolated Interactive PCAP Workbench, AI filter/explainer, topology graph
  ring_capture.py            O(1) IndexedPcapReader, rotating IndexedPcapRing, optional dumpcap runner
  streams.py                 live TCP reassembly for HTTP, TLS ClientHello (JA3/JA4)
  secrets_audit.py           redacted credential & encryption hygiene audit
  detections.py              behavioral detectors + rule evaluation + allowlist checks
  rules.py                   YAML rule engine (17 operators, validation, overrides)
  rulepacks/builtin.yml      20 built-in MITRE ATT&CK rules (NETMON-001..020)
  alerts.py                  alert lifecycle, notes, grouping, suppressions
  cases.py                   incident case management, IOC tracking & STIX 2.1 export
  threat_feeds.py            Abuse.ch, CISA KEV & Spamhaus threat intelligence feeds
  fingerprint.py             HASSH, DHCP Option 55, HTTP/2 & passive TCP OS fingerprinting
  baseline.py                per-host behavioral profiling & anomaly detection
  respond.py                 active IP containment (iptables/nftables/webhook + dry-run)
  audit_log.py               append-only SHA-256 hash-chained audit trail
  ingest.py                  Zeek JSON & Suricata EVE log ingestion
  rule_import.py             Sigma YAML & Suricata .rules importer
  fleet.py                   multi-sensor fleet registration & heartbeat aggregation
  storage_backends.py        pluggable SQLite / ClickHouse / DuckDB storage adapters
  ebpf_probe.py              optional Linux eBPF / BTF socket telemetry probe
  oidc.py                    OIDC SSO authentication helper
  notify.py                  webhook / Slack / Discord / Telegram / ntfy / email
  auth.py                    password hashing, sessions, CSRF, lockout, API tokens/roles
  llm.py / ai.py             multi-provider LLM client & AI analyst
  web.py                     Flask console, REST API, SSE, auth, diagnostics & workbench routes
  store.py                   SQLite WAL history, alerts, suppressions, tokens, retention
  templates/                 Obsidian & Crimson zero-scroll SOC wallboard, login & packet pages
tests/                       pytest suite (188 tests across Python 3.10–3.13)
scripts/smoke_test.py        end-to-end smoke test
samples/demo.pcap            synthetic demo capture (safe, no real data)
docs/                        architecture, rules, API, OpenAPI, deployment, screenshots
```

</details>

---

## 📚 Documentation

- **Architecture &amp; data flow** — [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Rules reference** — [docs/RULES.md](docs/RULES.md)
- **API reference** — [docs/API.md](docs/API.md) · [docs/openapi.yaml](docs/openapi.yaml)
- **Deployment &amp; configuration** — [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **AI setup** — [AI_SETUP.md](AI_SETUP.md) · [OLLAMA_FIX.md](OLLAMA_FIX.md)
- **Contributing** — [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security** — [SECURITY.md](SECURITY.md)
- **Changelog** — [CHANGELOG.md](CHANGELOG.md)

---

## ⚖️ License

Use only on networks you own or are explicitly authorized to monitor. The authors are not responsible for misuse. Read [SECURITY.md](SECURITY.md) before deploying.

Licensed under the [MIT License](LICENSE) © 2026 Zaher El Siddik.

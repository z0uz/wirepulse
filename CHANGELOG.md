# Changelog

All notable changes to **WirePulse** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Internet-facing production hardening**: trusted reverse-proxy handling, allowed-host enforcement,
  HTTPS enforcement, Secure cookies/HSTS, fail-closed `NETMON_ENV=production` validation with
  `--check-production`, raw `--env-file` loader, nginx/Caddy TLS configs, hardened production
  Compose stack, `.env.production.example`, and secret-safe `.dockerignore`.
- **Central RBAC and scoped tokens**: default-deny endpoint/method permission map with 8 system roles
  (`owner`, `admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`),
  scoped/expiring API tokens, expired-token rejection, token create/revoke audit, and updated token UI.
- **Security/governance docs**: threat model v2, initial ADRs (0001–0013), enterprise roadmap, public
  roadmap, support/governance docs, ADR template/index, and architecture refresh.
- **Open-source repository preparation**: unified branding/repository URLs, contributor/support
  metadata, CODEOWNERS, cargo Dependabot, and release SBOM/checksum/signing hardening.

### Security

- Viewer/demo payloads are stripped by `raw:read` permission; older packet detail fallback rebuilds
  metadata from the raw ring without un-redacting credential-bearing frames.
- Firewall unblock now fails closed when `NETMON_ALLOW_FIREWALL=1` is not set.
- Rust sensor/parser previews and raw JSONL events redact cleartext credentials and URL query secrets.
- Fixed capture connection-tracking variable shadowing regression (`detail_cache`).

## [4.0.0] - 2026-12-22

The NDR & Open-Source Platform release: upgrades NetMon from a single-host packet monitor into a
full zero-scroll SOC wallboard with live threat intel, active response, case management, multi-sensor
fleet aggregation, pluggable storage, eBPF kernel telemetry, and a read-only `--demo` mode.

### Added

- **Obsidian & Crimson Zero-Scroll `100vh` SOC Wallboard**: all 14 operational panels fit on one
  screen without scrolling, with a collapsible sidebar (`Hide`/`Menu` + `[`), 4-arm 3D spiral galaxy
  Wire Topology with shooting-star packet comets and host hover tooltips, interactive 6×10 Attack
  Surface vector heatmap with hover cards, right-hand slide-over Packet Inspector Drawer, and `⌘K`
  Command Palette.
- **Dedicated Phase 1–3 Dashboard Views**:
  - **Cases**: full incident case management with status transitions (`open` / `investigating` /
    `resolved` / `closed`), IOC tracking, and 1-click **STIX 2.1 JSON** bundle export.
  - **Audit & Intel**: hash-chained tamper-evident audit log viewer with live chain integrity
    verification, Abuse.ch / CISA KEV / Spamhaus threat feed refresh, Active Response IP
    block/unblock (`iptables`/`nftables`/webhook with dry-run & TTL), and Sigma/Suricata rule
    importer.
  - **Fleet & Scale**: multi-sensor fleet registration & health table, pluggable storage backend
    status (SQLite / ClickHouse / DuckDB), and Linux eBPF/BPF socket telemetry status.
- **Public Read-Only Demo Mode (`--demo` / `NETMON_DEMO_MODE=1`)**: runs without auth, replays
  `samples/demo.pcap` by default, and enforces read-only access (`403` on all write/mutating APIs)
  for safe public sandbox hosting.
- **Phase 1–3 Backend Modules**:
  - Live Threat Intel Feeds (`netmon/threat_feeds.py`), HASSH/DHCP/HTTP2/TCP OS Fingerprinting
    (`netmon/fingerprint.py`, `NETMON-019`), Tamper-Evident Audit Log (`netmon/audit_log.py`),
    Active Response (`netmon/respond.py`), and multi-arch `ghcr.io` release workflow.
  - Zeek / Suricata EVE Ingestion (`netmon/ingest.py`), Behavioral Host Baselines
    (`netmon/baseline.py`, `NETMON-020`), Case Management & STIX 2.1 (`netmon/cases.py`),
    Sigma/Suricata Rule Importer (`netmon/rule_import.py`), and OIDC SSO (`netmon/oidc.py`).
  - Multi-Sensor Fleet Aggregation (`netmon/fleet.py`), Pluggable Storage Backends
    (`netmon/storage_backends.py`), and Optional Linux eBPF Telemetry (`netmon/ebpf_probe.py`).
- **Trusted-asset allowlists** (`netmon/allowlist.py`, `allowlist:` config section /
  `NETMON_ALLOWLIST_*`): suppress noise for trusted CIDRs, domains, MACs and rule IDs while still
  alerting on internal→external flows.
- **Alert grouping**: `GET /api/alerts?grouped=1` groups repeated alerts by fingerprint with
  counts and first/last-seen spans; dashboard detections view has a "Group similar" toggle.
- **SQLite retention**: WAL mode, extra indexes, automatic hourly pruning (`NETMON_RETENTION_DAYS`,
  default 30 days) and clean shutdown flush/close.
- **Token roles**: `viewer` tokens are read-only (GET only, no token management); `admin` tokens
  keep full control.
- **Graceful shutdown**: SIGTERM/SIGINT closes SQLite after a final flush and closes the PCAP
  writer.
- **Wireshark-style packet inspection**: Scapy protocol layer tree + raw frame hex in
  `/api/packet/<id>`, deep `tshark -V` dissection at `/api/packet/<id>/decode`, live
  **Follow TCP/UDP Stream** at `/api/stream`, and full Wireshark display filters on
  `/api/packets/search?filter=...` (`tshark -Y` with a Python fallback parser).
- **Bloomberg terminal-style dashboard**: dense amber/cyan monochrome-grid theme, live ticker tape,
  UTC clock, role badge, grouped-alert badges and matching login/packet-detail pages.
- **3-pane Wireshark workbench & deep diagnostics**: byte-linked protocol tree + Hex/ASCII
  highlighting, display-filter autocomplete & live validation, packet coloring rules, keyboard
  navigation, TLS `SSLKEYLOGFILE` decryption, TCP Expert Info + handshake RTT, HTTP Export Objects
  with SHA-256, Protocol Hierarchy, multi-filter IO Graphs, and Sequence Flow Diagrams.
- **Interactive PCAP Workbench, AI Filter & Scale**: isolated `.pcap`/`.pcapng`/`.cap` sessions in
  the 3-pane UI, natural-language AI filter translation & packet explainer, JA4 fingerprinting,
  HTTP/2 & WebSocket visibility, Alert-to-Packet deep links, live Network Topology map, PCAP
  byte-offset indexer, rotating ring buffer, optional `dumpcap` backend, cached filter results, and
  virtualized packet grid.

### Fixed

- Hardened session-cookie parsing, API input validation, rule reload atomicity, alerted-update
  queue race, forwarded-traffic device accounting, LLM message alternation and bounded in-memory
  maps.

## [3.0.0] - 2026-12-21

The flagship release: from a packet viewer into a self-hosted network detection and response
console. Fully backward compatible with v2 CLI flags, environment variables, HTTP Basic auth and
the `/api/full-stats` response shape.

### Added — Detection engine

- **YAML rule engine** (`netmon/rules.py`) with a documented schema, 17 field operators
  (`eq`, `ne`, `in`, `not_in`, `contains`, `not_contains`, `startswith`, `endswith`, `regex`,
  `not_regex`, `gte`, `lte`, `gt`, `lt`, `exists`, `cidr`, `not_cidr`), `all`/`any` condition
  blocks, nested field lookup, dedupe fingerprints and safe message templating.
- **18 built-in detection rules** (`netmon/rulepacks/builtin.yml`, `NETMON-001` … `NETMON-018`)
  covering port scans, host sweeps, ARP spoofing, threat-intel hits, cleartext/legacy services,
  cleartext credential exposure, C2 beaconing, DNS tunneling, DGA domains, NXDOMAIN bursts,
  data exfiltration, legacy TLS, malicious JA3 fingerprints, ICMP tunneling, RST floods,
  scanner user-agents and long DNS queries.
- **Stateful behavioral detectors** (`netmon/detections.py`): sliding-window SYN scan and host
  sweep tracking, beacon interval/jitter analysis, DNS entropy/length/type analysis, DGA scoring,
  ARP table change detection, JA3 blocklist matching (`netmon/data/ja3_blocklist.txt`),
  private→public upload ratio tracking, ICMP payload tracking and RST flood detection.
- **MITRE ATT&CK mapping** (`netmon/mitre.py`): every rule maps to ATT&CK technique IDs that are
  expanded to `{id, technique, tactic}` in alerts and reports.
- **Custom rules**: drop YAML files in `$NETMON_DATA_DIR/rules/` or pass `--rules PATH`
  (repeatable). Custom rules can override or disable built-in rules by `id`.
- **Live rule management**: `GET/POST /api/rules`, `POST /api/rules/reload`,
  `POST /api/rules/validate`, `GET /api/rules/<id>`, plus a rule editor in the dashboard.
- **Alert lifecycle** (`netmon/alerts.py`): `new` → `acked` → `resolved` statuses, analyst notes,
  filtering/search, dedupe cooldowns, and time-boxed **suppressions** by rule/source/destination.
- **Packet search**: `GET /api/packets/search` with free text, protocol, IP and port filters.
- **Capture pause/resume**: `POST /api/capture/pause`, `POST /api/capture/resume`,
  `GET /api/capture/status`.

### Added — Alerting & observability

- **Notification channels** (`netmon/notify.py`): generic webhooks (JSON payload), Slack,
  Discord, Telegram, ntfy and email (SMTP/STARTTLS/SSL), with severity threshold, per-rule
  cooldown, bounded async delivery queue and `POST /api/notify/test`.
- **Server-Sent Events** at `GET /api/events`: live `alert`, `alert_update`, `secret_leak`,
  `suppression`, `capture`, `rules`, `stats` events with periodic stats snapshots and keep-alives.
- **Prometheus metrics** at `GET /metrics` (text exposition 0.0.4): packets, bytes, errors,
  protocol mix, alerts by severity, per-rule hits, detection stats, HTTP requests, PCAP jobs,
  notifications and LLM calls. Public only with `NETMON_METRICS_PUBLIC=1`.
- **Health endpoint** at `GET /healthz` (unauthenticated) for load balancers and containers.

### Added — Multi-provider AI analyst

- **Pluggable LLM client** (`netmon/llm.py`) supporting **Ollama**, **OpenAI-compatible** APIs
  (OpenAI, Azure OpenAI, Groq, OpenRouter, LM Studio, vLLM, …), **Anthropic** and **Gemini**,
  with provider auto-detection, availability status and call statistics.
- **Streaming AI chat** in the dashboard (`POST /api/chat` with SSE streaming) grounded in the
  live capture context, alerts and domains. Secret values are never included.
- **Incident reports** (`netmon/incident.py`, `GET/POST /api/incident`): Markdown, HTML
  (printable, self-contained, HTML-escaped) and JSON with alert overview, severity/status
  breakdown, MITRE ATT&CK coverage, redacted credential findings, hygiene posture and optional
  AI assessment.
- `GET /api/ai/status` for provider, model, availability and stats.

### Added — Security & operations

- **Login page** with signed, HttpOnly, SameSite=Lax session cookies and **CSRF protection** for
  cookie-authenticated mutations (`X-CSRF-Token`).
- **Hashed passwords**: `NETMON_PASSWORD_HASH` (Werkzeug PBKDF2) as an alternative to plaintext;
  plaintext passwords are also hashed in memory.
- **Login lockout** per IP (`NETMON_LOGIN_MAX_FAILURES`, default 8 failures per 5 minutes → 429
  with `Retry-After`).
- **API tokens**: `nm_…` bearer tokens stored as SHA-256 hashes, usable via
  `Authorization: Bearer` or `X-API-Key`; managed at `/api/tokens` and in the dashboard.
- **Optional TLS**: `--tls-cert` / `--tls-key` (or `NETMON_TLS_CERT`/`NETMON_TLS_KEY`).
- **Production WSGI server**: Waitress by default when installed, Werkzeug fallback;
  `--server auto|waitress|werkzeug`.
- **YAML/JSON config file**: `--config FILE` or `NETMON_CONFIG` with env-var precedence;
  see `netmon.example.yaml`.
- **Security headers**: CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Cache-Control: no-store`.
- **Log rotation** (`netmon.log`, 5 MB × 3) and configurable `NETMON_LOG_LEVEL`.
- **BPF capture filter** (`--bpf` / `NETMON_BPF`).
- **Docker** image with healthcheck, non-blocking Waitress server, OCI labels and Compose file.
- **systemd** unit in `deploy/netmon.service`, `Makefile` and pre-commit configuration.

### Added — Dashboard

- New **Detections** tab: alert triage, severity/status filters, search, notes, acknowledge /
  resolve, one-click suppression, suppression manager, rule browser and custom rule editor.
- New **AI Analyst** tab: provider status, streaming chat with capture context.
- New **Reports** tab: incident report preview, AI assessment, Markdown/HTML download.
- New **Settings** tab: effective configuration, thresholds, auth mode, notification status and
  test button.
- New **API Tokens** tab: create, list and revoke tokens.
- **SSE live updates** with polling fallback, **packet search**, pause/resume button, sign-out
  button and MITRE badges on alerts.
- Login page (`netmon/templates/login.html`) matching the dashboard design.

### Added — Packaging, docs & quality

- Version `3.0.0`, **MIT license**, PyYAML and Waitress dependencies, optional `tls`/`extras`/`dev`
  dependency groups, package data for templates, rulepacks and JA3 blocklist.
- Documentation set: `docs/ARCHITECTURE.md`, `docs/RULES.md`, `docs/API.md`, `docs/openapi.yaml`,
  `docs/DEPLOYMENT.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, updated `SECURITY.md` and `README.md`.
- CI upgraded: Python 3.9–3.13 matrix, Ruff, pytest-cov, CLI/API smoke tests, Docker build job;
  CodeQL and release workflows; Dependabot; issue/PR templates.
- Test suite expanded from 25 to 123 tests covering rules, detections, alert lifecycle,
  notifications, auth, LLM providers, incident reports, SSE, metrics, web v3 endpoints and TLS
  ClientHello parsing.

### Changed

- Alerts now carry `uid`, `rule_id`, `status`, `timestamp`, `fingerprint`, `mitre`, `evidence`,
  `remediation` and `event_type`; the in-memory alert buffer holds up to 200 alerts.
- Legacy ad-hoc alerts are skipped while the detection engine is active (the engine supersedes
  them with richer alerts); `--no-detections` restores the old behavior.
- `netmon/ai.py` now delegates to the multi-provider `LLMClient`; `OLLAMA_URL`, `OLLAMA_MODEL`
  and the existing AI endpoints keep working.
- SQLite schema gained migrations for alert lifecycle, suppressions and API tokens.
- `/api/full-stats` keeps every existing key and adds `paused`, `alert_counts` and `detections`.
- Dashboard shows version `3.0.0` and no longer depends on external CDNs.

### Fixed

- HTTP reassembly and TLS ClientHello parsing handle GREASE values, TLS 1.3 supported_versions
  and expose full TLS details (version, ALPN, cipher count, JA3) to the detection engine.
- DNS queries carry `qtype` and `rcode` so tunneling/NXDOMAIN detectors work on live and
  replayed traffic.
- Cross-origin state-changing requests are blocked even when authentication is disabled.
- Open-redirect protection on the `next` parameter of `/login`.

### Security

- See `SECURITY.md` for the threat model, hardening checklist and how to report vulnerabilities.

## [2.0.0] - 2026-12-20

### Added
- `netmon` package with `netmon`, `pcap-analyzer` and `netmon-intel` console scripts.
- Dashboard password protection with HTTP Basic auth (auto-generated password for non-local
  binds, localhost-only guard in no-password mode, cross-origin POST blocking).
- Background PCAP analysis jobs with progress, preview, report download and AI assessment.
- Live TCP stream reassembly for HTTP requests and TLS ClientHello/SNI (including out-of-order
  segments), feeding the live HTTP and TLS views.
- SQLite history for alerts, DNS, HTTP, devices and sites with the **History** tab.
- Threat intelligence blocklists (abuse.ch Feodo, Emerging Threats, Spamhaus DROP, CERT.pl) and
  IP/domain enrichment (MAC vendor OUI, GeoIP country and ASN via DB-IP lite).
- Redacted cleartext secret & encryption hygiene audit with A+–F grading and Markdown/JSON
  export.
- Dockerfile, GitHub Actions CI, pytest suite and `pyproject.toml` packaging.

## [1.0.0] - 2026-12-19

### Added
- Initial release: Scapy live capture (IPv4, IPv6, ARP, ICMP, TCP, UDP, DNS, HTTP, TLS SNI,
  Wi-Fi monitor mode), Flask dashboard with live throughput/protocol charts, devices,
  connections, packets, DNS/sites, HTTP views, alerts, PCAP export/replay, Ollama traffic
  summaries and the standalone raw-text PCAP analyzer (`--pcap` / `pcap_analyzer.py`) with
  tshark/Scapy engines, stream reassembly, credential extraction and start scripts.

[3.0.0]: https://github.com/z0uz/wirepulse/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/z0uz/wirepulse/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/z0uz/wirepulse/releases/tag/v1.0.0

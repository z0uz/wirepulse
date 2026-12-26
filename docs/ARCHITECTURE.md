# WirePulse Architecture

WirePulse is a self-hosted **network detection and response (NDR) console** written primarily in
Python (Flask + Scapy) with an optional Rust parser/sensor core. It combines live or replay packet
capture, a Wireshark-style browser workbench, MITRE ATT&CK-aligned detections, alerting, AI-assisted
triage, incident cases, audit logging, optional active response, and a distributed fleet hub.

> This document describes the current v4 architecture. For security boundaries and threats see
> [`docs/security/THREAT_MODEL.md`](security/THREAT_MODEL.md); for enterprise evolution see
> [`TO_ENTERPRISE.md`](../TO_ENTERPRISE.md) and [`docs/adr/`](adr/README.md).

## High-Level Topology

```
            Internet / monitored network
                         │
              TLS reverse proxy (nginx/Caddy)
              trusted X-Forwarded-* headers
                         │ loopback HTTP
                         ▼
   ┌──────────────────────────────────────────────────────────────┐
   │ Web/API process — Flask app served by Waitress/Werkzeug       │
   │  proxy trust → Host allowlist → HTTPS check → auth/RBAC →    │
   │  CSRF → permission map → Flask routes → SSE/static/UI         │
   └───────┬──────────────────────┬───────────────────────────────┘
           │                      │
           │                      ├──► Outbound integrations (optional)
           │                      │    OIDC IdP, LLM providers, threat feeds,
           │                      │    webhooks/SMTP, storage backends, audit anchor
           │                      ▼
           │            ┌──────────────────────────────┐
           │            │ Persistence                  │
           │            │ SQLite WAL (netmon.db)       │
           │            │ audit_log.db + local anchor  │
           │            │ reports/PCAP/keylogs/fleet   │
           │            │ optional CH/DuckDB/Postgres  │
           │            └──────────────────────────────┘
           │
           ▼
   ┌──────────────────────────────────────────────┐
   │ Capture / ingest pipeline                    │
   │  Scapy sniff or replay                       │
   │  optional dumpcap PCAPNG ring backend        │
   │  Rust parser/sensor (optional)               │
   │  decode → TCP reassembly → secret redaction  │
   └───────────────────────┬──────────────────────┘
                           ▼
   ┌──────────────────────────────────────────────┐
   │ Detection & response pipeline                │
   │  behavioral detectors + YAML rules + Sigma/  │
   │  Suricata import + baselines/fingerprints    │
   │  → alerts → notifications/AI/audit/SSE       │
   └──────────────────────────────────────────────┘
```

## Process Model (Current Single-Node Baseline)

- **Main/WSGI process:** configuration, authentication/RBAC, Flask API/dashboard, SSE stream,
  background threads (capture, AI worker, notifier queue, PCAP jobs, threat-feed refresh).
- **Capture thread:** Scapy `sniff()`/replay or opt-in dumpcap ring watcher; packet processing is
  kept non-blocking for network I/O.
- **Shared state:** protected in-memory structures in `netmon/state.py` plus SQLite for
  history/alerts/tokens/suppressions and `audit_log.db` for the hash-chained audit trail.
- **Optional Rust core/sensor:** `rust/wirepulse_core` exposes a PyO3 parser and a Linux
  `wirepulse-sensor` binary (AF_PACKET live capture with optional classic BPF filter). Python keeps
  the full Scapy fallback for exotic protocol/stream cases.

The enterprise roadmap replaces single-node SQLite/in-memory pieces with PostgreSQL, ClickHouse,
object storage, shared Redis/Valkey state, and durable worker queues; see `TO_ENTERPRISE.md` and
ADRs `0001`–`0005`.

## Module Responsibilities

| Area | Modules | Responsibility |
|---|---|---|
| Entry point & config | `netmon/cli.py`, `netmon/config.py` | CLI/env/YAML config, `--check-production`, `--env-file`, server startup, logging, graceful shutdown |
| Production policy | `netmon/production.py`, `netmon/proxy.py` | Fail-closed production validation, trusted reverse-proxy IP/scheme resolution |
| Web/API | `netmon/web.py` | Flask routes, SSE, uploads/downloads, CSP/security headers, CSRF/origin checks, rate limits/body caps |
| Identity & access | `netmon/auth.py`, `netmon/roles.py`, `netmon/oidc.py` | Password hashing, signed sessions, OIDC PKCE/JWKS, login throttle, hashed/scoped/expiring API tokens, central permission catalog/role matrix |
| Capture & parsing | `netmon/capture.py`, `netmon/streams.py`, `netmon/ring_capture.py` | Live/replay capture, protocol decoding, TCP reassembly for HTTP/TLS, bounded packet rings, dumpcap backend |
| PCAP workbench | `netmon/pcap_analyzer.py`, `netmon/dissect.py`, `netmon/display_filter.py`, `netmon/workbench.py`, `netmon/tshark_limit.py` | Offline PCAP reports, tshark/Scapy protocol tree, display filters, isolated uploaded capture sessions, tshark concurrency control |
| Detection & intel | `netmon/detections.py`, `netmon/rules.py`, `netmon/fingerprint.py`, `netmon/baseline.py`, `netmon/enrich.py`, `netmon/threat_feeds.py`, `netmon/ingest.py`, `netmon/rule_import.py` | Behavioral detectors, YAML rules, JA3/JA4/HASSH/DHCP/HTTP2/OS fingerprints, baselines, GeoIP/ASN, feeds, EVE/Zeek ingest, Sigma/Suricata import |
| Alerting & cases | `netmon/alerts.py`, `netmon/cases.py`, `netmon/notify.py`, `netmon/incident.py` | Alert lifecycle/suppression, case locker/STIX export, notifications, Markdown/HTML incident reports |
| AI analyst | `netmon/ai.py`, `netmon/llm.py` | Provider abstraction (Ollama/OpenAI-compatible/Anthropic/Gemini), metadata summaries/chat/streaming, packet/filter assistance |
| Response & fleet | `netmon/respond.py`, `netmon/fleet.py`, `netmon/ebpf_probe.py`, `netmon/flight_recorder.py` | Guarded iptables/nftables/webhook containment, fleet heartbeat/edge agent, eBPF readiness probe, evidence snapshots |
| Persistence & audit | `netmon/store.py`, `netmon/audit_log.py`, `netmon/storage_backends.py`, `netmon/jobs.py` | SQLite WAL history/tokens/suppressions, optional ClickHouse/DuckDB/PostgreSQL mirrors, SHA-256 audit chain + anchors, PCAP report jobs |
| Frontend | `netmon/templates/*.html`, `netmon/static/app.js`, `netmon/static/packet_detail.js` | Zero-scroll SOC wallboard, topology/workbench UI, login/packet pages; self-hosted assets, no CDN |
| Verification | `tests/`, `scripts/`, `.github/workflows/` | 280+ pytest tests, Rust tests, smoke/fuzz/soak, OpenAPI route check, CI/CodeQL/security/SBOM/Docker |

## Request Authorization Flow

1. `proxy.apply_forwarded_headers()` resolves client IP/scheme only from `NETMON_TRUSTED_PROXIES`.
2. `NETMON_ALLOWED_HOSTS` and HTTPS enforcement run before any handler.
3. Body-size caps and demo-mode read-only guards run early.
4. Authentication resolves one of: Basic auth, API token (`Authorization: Bearer` / `X-API-Key`),
   or signed session cookie. API tokens carry a role and optional scopes/expiry; revocation and
   expiry reject authentication.
5. Session-authenticated mutations require `X-CSRF-Token`; cross-origin mutations are rejected.
6. `netmon/roles.py:required_permissions(endpoint, method)` maps every non-public Flask route to
   explicit permission(s). Missing/unknown mappings fail closed.
7. Effective permissions are the role permissions (or scoped token intersection); routes check the
   full required set, raw packet/evidence endpoints require `raw:read`, and viewer/demo payloads
   are stripped unless `raw:read` is held.
8. Sensitive actions write hash-chained audit records with actor, role, target and client IP.

## Capture & Detection Pipeline

1. Scapy sniff/replay (or dumpcap ring / Rust sensor) yields packets.
2. Packet decoder extracts L2–L7 metadata, HTTP/DNS/TLS/FTP/SMTP/Telnet details, TCP streams, and
   fingerprints. Cleartext credential findings are redacted before storage/display.
3. Bounded packet/ring buffers and detail caches update live state; raw frames may be kept for the
   workbench and exports subject to configured limits.
4. `DetectionEngine` evaluates stateful detectors and YAML rules, applies allowlists/suppressions
   and cooldown, writes alerts to live state/SQLite and publishes events.
5. Notifications are queued; AI analysis uses metadata/redacted findings only; optional containment
   actions run only through guarded adapters with audit logging.

## Storage & Data Handling

- **SQLite WAL** (`DATA_DIR/netmon.db`): alerts, alert lifecycle, history (DNS/HTTP/devices/sites),
  suppressions, API tokens (hashed SHA-256, role, scopes, expiry). Optional retention pruning.
- **Audit** (`DATA_DIR/audit_log.db`): append-only SHA-256 hash chain, optional local anchor file
  and remote HMAC-signed anchor POST. WORM/independent checkpoints are an enterprise roadmap item.
- **Local files** (`DATA_DIR`): uploaded PCAP workbench sessions, generated reports, flight-recorder
  evidence snapshots, uploaded TLS keylog (`0600`), session signing key, fleet state, blocklists.
- **Optional external mirrors** (`netmon/storage_backends.py`): ClickHouse HTTP, DuckDB, PostgreSQL
  for queued telemetry; not yet primary transactional stores.
- **Redaction:** secret audit findings and decoded previews are redacted; raw packet endpoints are
  admin/`raw:read` only; viewer/demo roles receive sanitized telemetry.

## Production Deployment

- Default bind is `127.0.0.1`. Non-loopback binds require authentication.
- `NETMON_ENV=production` enables fail-closed validation (`--check-production` or startup refusal):
  strong password/hash, explicit `NETMON_SECRET_KEY`, allowed hosts, trusted proxies/TLS setup,
  HTTPS required, no public metrics/no-auth/demo mode, loopback bind behind proxy.
- Reference deployment assets: `docker-compose.prod.yml`, `deploy/nginx/wirepulse.conf`,
  `deploy/Caddyfile`, `deploy/netmon.service`, `.env.production.example` and
  [`docs/DEPLOYMENT.md`](DEPLOYMENT.md).
- Container production stack uses loopback binding with host networking for capture, read-only
  rootfs, dropped capabilities except `NET_RAW`/`NET_ADMIN`, `no-new-privileges`, tmpfs `/tmp`, and
  a named data volume.

## Frontend

The dashboard is served from Flask templates plus local static JS (`app.js` and
`packet_detail.js`), with no third-party CDNs. It provides the SOC wallboard, topology, alert/case
views, packet workbench, diagnostics, AI chat, settings/tokens, and audit views. CSP and security
headers are set on all responses. Strict CSP cleanup (removing remaining inline event handlers and
unsafe `innerHTML` patterns) and accessibility work are tracked in the enterprise roadmap and
`TO_ENTERPRISE.md` (see `E6.7`, `E10.*`).

## Testing & CI

- `python -m pytest -q` — unit/API/security tests with isolated `NETMON_DATA_DIR`.
- `ruff check ...`, `python -m compileall -q netmon tests`.
- `scripts/check_openapi_routes.py` — verifies Flask routes are covered in `docs/openapi.yaml`.
- `scripts/smoke_test.py` and `scripts/fuzz_soak.py` — end-to-end CLI/API/SSE smoke and replay
  fuzz/soak.
- Rust: `cargo test --locked` in `rust/wirepulse_core`.
- GitHub Actions: lint, Python 3.10–3.13 test matrix with coverage, Rust build/tests, security
  audit/SBOM, Docker build/smoke, CodeQL, and release workflow.
- Live external integration tests (ClickHouse/PostgreSQL/DuckDB/OIDC/firewall) are env-gated; see
  [`docs/INTEGRATIONS.md`](INTEGRATIONS.md).

## Known Gaps / Roadmap

Current single-node constraints and the enterprise/open-source evolution are detailed in
[`TO_ENTERPRISE.md`](../TO_ENTERPRISE.md), [`ROADMAP.md`](../ROADMAP.md), and the ADRs. Main known
gaps: strict CSP/XSS cleanup, MFA/session revocation, custom RBAC roles, HA/PostgreSQL/ClickHouse
data layer, WORM audit, fleet mTLS/signed updates, and full live-dependency CI.

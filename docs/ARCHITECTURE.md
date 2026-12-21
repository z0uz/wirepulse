# Architecture

Advanced Packet Monitor v3 is a single Python process with a Scapy capture thread, a background
detection/AI pipeline, and a Flask web application served by Waitress (or Werkzeug). Everything
is stored locally; the only outbound network calls are optional (threat-intel downloads, LLM
providers, notifications).

```
                       ┌────────────────────────────────────────────────────────────┐
 pcap file ──replay──▶ │  Capture thread (netmon/capture.py)                        │
 NIC ──sniff()────────▶ │   decode → streams (HTTP/TLS) → secrets audit → state      │
                       └───────────────┬───────────────────────────────┬────────────┘
                                       │ packet_info + extra_events    │ alerts
                                       ▼                               ▼
                       ┌───────────────────────────────┐   ┌──────────────────────────┐
                       │ DetectionEngine (detections.py)│   │ AlertManager (alerts.py)  │
                       │  detectors → events → RuleSet  │──▶│  lifecycle, notes,        │
                       │  cooldown · suppression · MITRE│   │  suppressions             │
                       └───────┬───────────────┬───────┘   └────────────┬─────────────┘
                               │               │                        │
                     notify.submit()     events.bus.publish()      store (SQLite)
                               ▼               ▼                        │
                       ┌──────────────┐  ┌──────────────────┐           │
                       │ Notifier     │  │ SSE /api/events  │           │
                       │ webhook/slack│  └──────────────────┘           │
                       │ discord/tg/  │                                 │
                       │ ntfy/email   │                                 │
                       └──────────────┘                                 │
                                                                        ▼
   browser ◀── dashboard (single HTML + inline JS, SSE + polling) ──▶ Flask app (web.py)
   curl/CI ◀── REST API / OpenAPI ◀──────────────────────────────────▶  auth (Basic/session/token)
   Prometheus ◀── GET /metrics ────────────────────────────────────────▶  metrics.py
```

## Modules

| Module | Responsibility |
|---|---|
| `netmon/cli.py` | Entry point: preloads `--config`, parses CLI flags, sets up logging, starts capture + ARP scanner thread, configures auth and serves the WSGI app. |
| `netmon/config.py` | All settings from env vars and an optional YAML/JSON config file (env takes precedence). Imported by every module. |
| `netmon/capture.py` | `AdvancedPacketMonitor`: Scapy sniffing or pcap replay, packet decoding into normalized `packet_info` dicts, TCP reassembly via `StreamAssembler`, redacted secrets audit, state updates, alert emission, pcap writing, pause flag. |
| `netmon/streams.py` | Lightweight TCP reassembly for HTTP headers and TLS ClientHello records (out-of-order tolerant). `parse_client_hello()` extracts SNI, ALPN, supported version (incl. TLS 1.3), cipher count and JA3; `last_tls` exposes details to the capture thread. |
| `netmon/state.py` | Thread-safe in-memory `monitor_data` (packets, stats, devices, connections, sites, HTTP, alerts deque of 200, secret leaks, AI summary) guarded by `monitor_data['lock']`. |
| `netmon/detections.py` | `DetectionEngine`: stateful behavioral detectors → normalized events → rule matching → alerts (cooldown, suppression, MITRE, evidence). Tracks stats for `/metrics`. |
| `netmon/rules.py` | `Rule`, `RuleSet`, `validate_rule_dict`, field operators, safe templating, built-in + custom loading/overrides. |
| `netmon/rulepacks/builtin.yml` | 18 built-in YAML rules (`NETMON-001` … `NETMON-018`). |
| `netmon/mitre.py` | ATT&CK technique lookup (`T1046` → `{id, technique, tactic}`). |
| `netmon/alerts.py` | `AlertManager`: list/filter/get alerts, status transitions (`new`/`acked`/`resolved`), notes, suppression CRUD and matching, counts. |
| `netmon/notify.py` | `Channel` subclasses (webhook, Slack, Discord, Telegram, ntfy, email), `Notifier` with severity filter, per-rule cooldown and bounded async queue, `format_alert_text()`. |
| `netmon/events.py` | `EventBus`: thread-safe pub/sub used by SSE clients and alert/update broadcasts. |
| `netmon/store.py` | SQLite persistence (`netmon.db`) with schema migrations: history tables (alerts, dns, http, devices, sites), alert lifecycle columns, suppressions, API tokens. No-ops gracefully when `NETMON_PERSIST=0`. |
| `netmon/auth.py` | Password hashing/verification (Werkzeug PBKDF2), HMAC-signed session cookies, CSRF comparison, per-IP `LoginThrottle`, API token generation/verification (SHA-256 hashes, SQLite or in-memory fallback). |
| `netmon/llm.py` | `LLMClient`: unified chat/stream/status for Ollama, OpenAI-compatible, Anthropic and Gemini with provider auto-detection. |
| `netmon/ai.py` | `AIAnalyzer` singleton wrapping `LLMClient`: background live summaries, PCAP report assessment, incident assessment, chat/streaming, status. |
| `netmon/incident.py` | Incident context builder and Markdown / self-contained HTML renderers (escaped, printable). |
| `netmon/metrics.py` | Prometheus text exposition (0.0.4) with no extra dependency. |
| `netmon/web.py` | Flask app: authentication middleware (Basic, session cookie + CSRF, API token, lockout), dashboard, REST API, SSE, `/healthz`, `/metrics`, security headers, cross-origin blocking. |
| `netmon/jobs.py` | Background PCAP analysis jobs: progress, preview, report download, TTL cleanup. |
| `netmon/pcap_analyzer.py` | Offline raw-text PCAP report engine (tshark or Scapy). |
| `netmon/enrich.py` | MAC vendor lookup (OUI), GeoIP/ASN (MaxMind/DB-IP `.mmdb`), threat-intel blocklists and `--update-intel`. |
| `netmon/secrets_audit.py` | Redacted cleartext secret/credential and encryption-hygiene audit with A+–F grading. |
| `netmon/templates/` | `advanced_dashboard.html` (single-file dashboard with inline CSS/JS, no CDN), `login.html`, `packet_detail.html`. |

## Threading model

| Thread | Created by | Work |
|---|---|---|
| Main | `cli.main()` | Config, capture startup, WSGI server (`waitress.serve` or Werkzeug). |
| Capture | `start_monitor()` / Scapy | `sniff()` loop or `replay_file()`; calls `process_packet()` sequentially per packet. |
| ARP scanner | `start_monitor()` (live only) | Periodic ARP scan of the local subnet for device discovery. |
| AI worker | `ai.py` | Periodic traffic summary when AI is configured (`NETMON_AI_INTERVAL`, default 30 s). |
| Notifier | first `Notifier.submit()` | Drains the bounded queue and posts to channels; never blocks capture. |
| Flask request threads | Waitress/Werkzeug | Dashboard/API requests. Shared state is protected by `monitor_data['lock']`, `AlertManager.lock`, `EventBus` subscriber locks and `metrics._lock`. |
| PCAP jobs | `JobManager` | Background report generation for uploaded captures. |

Capture must stay non-blocking: detection evaluation is pure in-memory work, notifications are
queued, and AI calls happen in the AI worker or request threads.

## Packet pipeline

1. `sniff()` (optionally with a BPF filter) or `replay_file()` yields a Scapy packet.
2. `process_packet()` checks `is_paused()`; when paused the packet is ignored (capture thread stays alive).
3. Decoders extract link/network/transport info into `packet_info` (`src_ip`, `dst_ip`,
   `protocol`, `size`, `payload_size`, `details`, `http_info`, `payload`).
   - TCP payloads go through `StreamAssembler.feed()`, which returns complete HTTP heads and the
     SNI of a ClientHello; `last_tls` carries full TLS details (version, ALPN, cipher count, JA3).
   - DNS details include `qtype`, `rcode`, `query`; ICMP includes type/code/payload size.
4. `secrets_audit` scans for cleartext credentials; findings are stored redacted and exposed as
   `credential_exposure` events to the detection engine.
5. `monitor_data` is updated (packets deque, stats, protocol counters, devices, connections,
   sites, HTTP, secret leaks).
6. If the detection engine is active (`NETMON_DETECTIONS=1`, default), `engine.evaluate(packet_info,
   extra_events=...)` runs. Each returned alert gets `uid`, `status`, `timestamp`, is appended to
   `monitor_data['alerts']`, persisted via `store`, and published on `events.bus` (`alert`).
   Without the engine (`--no-detections`), the legacy inline alerts still fire.
7. When a notification channel is configured, alerts are queued to the `Notifier`.

## Detection engine

`DetectionEngine.evaluate()` runs stateful detectors over each packet and produces events. A
`RuleSet` matches events against enabled rules. For each match:

- **Cooldown** — fingerprint = `rule_id|dedupe fields…`; suppressed for `ALERT_COOLDOWN` seconds.
- **Suppression** — checked via `AlertManager.is_suppressed(rule_id, src, dst)`.
- **Alert** — built with rendered title/message, MITRE expansion, tags, evidence (scalar event
  fields), remediation, references, fingerprint.

State is bounded: per-key dictionaries/deques are cleared when they exceed 20 000 keys, cooldown
entries when they exceed 50 000, and all windows are time-bounded.

## Alert lifecycle & storage

- Live alerts live in `monitor_data['alerts']` (deque, max 200) and are also written to SQLite
  (`alerts` table) when persistence is on.
- `AlertManager` updates the live deque and the DB row by `uid`; `counts()` feeds the dashboard
  badges and `/api/full-stats`.
- Suppressions and API tokens are stored in SQLite (`suppressions`, `api_tokens`); when
  `store.store is None` (tests or `NETMON_PERSIST=0`) they fall back to process memory.
- Older alerts remain queryable through the history API (`/api/history?type=alerts`).

## Authentication & authorization

```
Request ──▶ before_request (_check_access)
              ├─ non-GET with foreign Origin → 403 (always)
              ├─ /login, /logout, /healthz → public
              ├─ /metrics when METRICS_PUBLIC → public
              ├─ auth disabled → allow only localhost Host header, else 403
              └─ auth enabled → _authenticate_request():
                   1. Basic auth header → verify against in-memory hash/plain (legacy compatible)
                   2. Bearer / X-API-Key → sha256(token) lookup, must not be revoked
                   3. session cookie → HMAC verify, expiry, username match
                 if session: non-GET requires X-CSRF-Token == cookie csrf
```

- **Sessions**: `create_session()` builds `base64url(json{u, exp, csrf}).base64url(hmac_sha256)`
  using the key from `NETMON_SECRET_KEY` or a generated `DATA_DIR/session.key` (0600).
- **CSRF**: only enforced for cookie-authenticated mutations; Basic and token clients are exempt.
- **Lockout**: `LoginThrottle` keeps failure timestamps per IP (`LOGIN_WINDOW` = 300 s,
  `LOGIN_MAX_FAILURES` default 8) and returns `429` with `Retry-After`.
- **Passwords**: plaintext `NETMON_PASSWORD` is hashed in memory at `configure_auth()` for login
  verification while remaining usable for Basic auth. `NETMON_PASSWORD_HASH` allows hash-only
  deployments. `--no-auth` and no-password local mode keep working as in v2.

## Real-time updates

- **SSE** `GET /api/events` subscribes to `events.bus` (bounded per-subscriber queue, slow
  consumers drop events rather than blocking publishers). Events: `hello`, `alert`,
  `alert_update`, `secret_leak`, `suppression`, `suppression_removed`, `capture`, `rules`,
  `token_created`, plus `stats` snapshots every 5 s and keep-alives every 10 s.
- The dashboard opens an `EventSource` (cookies are sent automatically) and falls back to its
  original polling loop if SSE is unavailable.

## AI layer

`LLMClient` resolves the provider (`auto` inspects `NETMON_LLM_MODEL` / API keys, defaulting to
Ollama), normalizes messages, calls the provider-specific REST API with `requests` and exposes:

- `chat(messages, temperature, max_tokens)` → text
- `chat(..., stream=True)` / `stream_chat(...)` → generator of text chunks (SSE parsing)
- `status()` → `{provider, model, base_url, configured, available, error, stats}`
- `list_models()` → available models (Ollama `/api/tags`, OpenAI-compatible `/models`)

`AIAnalyzer` adds NetMon-specific prompts and context: live traffic summaries, PCAP report
assessments and incident assessments. Only metadata and redacted findings are sent; raw payloads
and credential values never leave the host.

## Offline PCAP analysis

The `--pcap` path and the dashboard's PCAP Lab share `pcap_analyzer.py`: tshark dissectors when
available, Scapy otherwise. Sections: info, hierarchy, conversations, endpoints, dns, http, tls,
credentials, iocs, alerts, tshark, streams, packets. Dashboard uploads are processed by
`JobManager` in background threads with progress, a 2 MB preview, TTL cleanup and optional AI
assessment.

## Frontend

`netmon/templates/advanced_dashboard.html` is a single self-contained file (no external CDNs,
inline CSS/JS, CSP-friendly `'unsafe-inline'`). Views: Overview, Activity, Secret Audit, Devices,
Connections, Packets, Sites, HTTP, Detections, AI Analyst, Reports, PCAP Lab, History, Settings,
API Tokens. Mutations go through `apiFetch()` (adds `X-CSRF-Token`). Lazy loading on view switch,
SSE-driven refresh with polling fallback.

## Testing strategy

- `tests/conftest.py` redirects `NETMON_DATA_DIR` to a temp directory before `netmon` imports.
- Unit tests cover rules, detectors, alert lifecycle, notifications, auth primitives, LLM
  providers (mocked `requests`), incident rendering and TLS ClientHello parsing.
- Web tests use Flask's `test_client()` with fixtures that save/restore `web.AUTH` and isolate
  singleton state. SSE is tested through the bus and formatting helper rather than an unbounded
  stream read.
- 123 tests; CI runs them on Python 3.9–3.13 with coverage, plus CLI/API smoke tests and a Docker
  build.

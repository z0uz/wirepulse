# HTTP API Reference

The dashboard and API are served by the same Flask application (default `http://127.0.0.1:9000`).
A machine-readable OpenAPI 3.0 description lives in [`docs/openapi.yaml`](openapi.yaml).

- **JSON** is used for all API endpoints unless noted. Errors look like `{"error": "..."}` with an
  appropriate 4xx/5xx status.
- The legacy `/api/full-stats` shape is preserved from v2; v3 only adds keys.
- Static paths and the login page use cookies; scripts should use **API tokens** or **HTTP Basic**.

## Authentication

| Method | Header / cookie | CSRF required? | Notes |
|---|---|---|---|
| API token | `Authorization: Bearer nm_…` or `X-API-Key: nm_…` | No | Create at `POST /api/tokens` (or dashboard → API Tokens). Only the SHA-256 hash is stored. System roles: `owner`/`admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`; optional `scopes` subset and `expires_in_days` (1–3650). Authorization is enforced per endpoint/method by the central permission map; expired/revoked tokens are rejected. |
| HTTP Basic | `Authorization: Basic base64(user:password)` | No | Backward compatible with v2. Default user `admin`; password from `--password` / `NETMON_PASSWORD` / `NETMON_PASSWORD_HASH`. |
| Session cookie | `netmon_session=…` (set by `POST /login`) | **Yes** for non-GET | Send `X-CSRF-Token: <csrf_token>` (or `csrf_token` form/JSON field). Token is returned by login and `GET /api/session`. |

Public paths: `GET /login`, `POST /login`, `GET/POST /logout`, `GET /healthz`. `GET /metrics` is
public only when `NETMON_METRICS_PUBLIC=1`.

When authentication is disabled (`--no-auth` / local default), the dashboard answers only to
`localhost`/`127.0.0.1`/`::1` host names; other `Host` headers get `403`. Cross-origin
state-changing requests (foreign `Origin`) are always rejected with `403`.

Unauthenticated API requests get `401` with `WWW-Authenticate: Basic realm="netmon"`; unauthenticated
HTML page requests are redirected to `/login?next=…`.

### Examples

```bash
# HTTP Basic
curl -u admin:secret http://localhost:9000/api/alerts

# API token
TOKEN=$(curl -s -u admin:secret -H 'Content-Type: application/json' \
  -d '{"label":"ci"}' http://localhost:9000/api/tokens | jq -r .token)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/api/full-stats

# Session login + CSRF
curl -c jar -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"secret"}' http://localhost:9000/login
CSRF=$(curl -s -b jar http://localhost:9000/api/session | jq -r .csrf_token)
curl -b jar -H "X-CSRF-Token: $CSRF" -X POST http://localhost:9000/api/capture/pause
```

## Authentication & session endpoints

### `GET /login`

Returns the HTML login page. Redirects to `/` when no password is required.

### `POST /login`

Accepts JSON (`{"username": "...", "password": "...", "next": "/"}`) or form data.

| Status | Response |
|---|---|
| `200` (JSON) | `{"ok": true, "user": "admin", "csrf_token": "..."}` + `Set-Cookie: netmon_session=…; HttpOnly; SameSite=Lax` |
| `302` (form) | Redirect to the sanitized `next` path (default `/`) + session cookie |
| `401` | `{"error": "Invalid username or password."}` |
| `429` | `{"error": "Too many failed attempts. Try again in N seconds.", "retry_after": N}` + `Retry-After` header |

Failed attempts are counted per client IP (`NETMON_LOGIN_MAX_FAILURES`, default 8, within 300 s).

### `POST /logout`, `POST /api/logout`, `GET /logout`

Clears the session cookie. `/api/logout` (and JSON requests) return `{"ok": true}`; browser
requests are redirected to `/login`.

### `GET /api/session`

```json
{
  "auth_required": true,
  "authenticated": true,
  "user": "admin",
  "via": "session",
  "csrf_token": "…",
  "hashed_password": false,
  "version": "4.0.0"
}
```

`via` is one of `basic`, `token`, `session`, or `none` (when authentication is disabled).

## Core & monitoring

### `GET /` — dashboard

Returns the single-page dashboard HTML (`netmon/templates/advanced_dashboard.html`).

### `GET /healthz` — public health check

```json
{"status": "ok", "version": "4.0.0", "paused": false, "uptime_seconds": 123.4}
```

### `GET /metrics` — Prometheus metrics

Text exposition format 0.0.4 (`text/plain; version=0.0.4; charset=utf-8`). Requires authentication
unless `NETMON_METRICS_PUBLIC=1`.

Metric families include:

- `netmon_build_info{version="4.0.0"}`, `netmon_uptime_seconds`
- `netmon_packets_total`, `netmon_bytes_total`, `netmon_errors_total`, `netmon_secret_leaks_total`
- `netmon_devices`, `netmon_connections`, `netmon_packets_per_second`
- `netmon_packets_by_protocol_total{protocol="…"}`
- `netmon_alerts_in_buffer{severity="…"}`
- `netmon_detections_evaluated_total`, `netmon_detection_events_total`, `netmon_alerts_raised_total`,
  `netmon_alerts_suppressed_total`, `netmon_rule_hits_total{rule_id="…"}`
- `netmon_pcap_jobs{status="…"}`
- `netmon_notifications_total{outcome="queued|sent|failed|filtered|dropped"}`
- `netmon_llm_calls_total{outcome="…"}`
- `netmon_http_requests_total{method="…",endpoint="…",status="…"}`

### `GET /api/full-stats`

Everything the dashboard needs in one request. Query parameters: `since=<packet id>` returns only
packets with a larger id (incremental polling).

Response keys (v2 keys preserved, v3 additions marked ✨):

| Key | Description |
|---|---|
| `timestamp`, `since`, `version` | Metadata (`version` is `"4.0.0"`). |
| `paused` ✨ | Whether capture processing is paused. |
| `packets` | Packets in the buffer (filtered by `since`). |
| `devices` | Device list with vendor enrichment. |
| `errors` | Last 20 decode errors. |
| `top_talkers`, `top_connections`, `top_ports`, `protocols` | Aggregates. |
| `dns_queries`, `http_requests`, `visited_sites`, `activity_stream` | Recent activity. |
| `alerts` | Alerts in memory (newest last), now with `uid`, `rule_id`, `status`, `mitre`, `evidence`, `remediation`, `fingerprint`. |
| `alert_counts` ✨ | `{"new": n, "acked": n, "resolved": n}`. |
| `secret_leaks`, `hygiene` | Redacted cleartext findings and A+–F hygiene posture. |
| `stats` | Counters plus `uptime_seconds`, `packets_per_second`, `bytes_per_second`. |
| `detections` ✨ | `{evaluated, events, alerts, suppressed, rules_loaded}` when the engine is active. |

### `GET /api/ai-analysis`

Latest background AI traffic summary (`{"analysis": "...", "last_update": "...", ...}`).

### `GET /api/packet/<id>` / `GET /packet/<id>`

JSON details or HTML detail page for one captured packet.

## Real-time events (SSE)

### `GET /api/events`

Server-Sent Events stream (`text/event-stream`). Works with cookie sessions (browser `EventSource`),
tokens and Basic auth. Events are `event: <kind>` + `data: <json>` frames:

| Event | Payload |
|---|---|
| `hello` | `{"version": "4.0.0", "ts": "..."}` |
| `alert` | New alert object (same shape as in `/api/full-stats`). |
| `alert_update` | Updated alert object after `PATCH /api/alerts/<uid>`. |
| `secret_leak` | Redacted leak finding. |
| `suppression`, `suppression_removed` | Suppression record / `{"id": "..."}`. |
| `capture` | `{"paused": true|false}`. |
| `rules` | `{"total": n, "enabled": n}` after reload/save. |
| `token_created` | `{"id": n, "label": "..."}`. |
| `stats` | Live snapshot (`timestamp`, `stats`, `alerts` last 25, `alert_counts`, `paused`, `detections`), sent at least every 5 s. |

Comment frames `: keep-alive` are sent every 10 s when idle. The server sends `retry: 3000` on
connect.

```bash
curl -N -u admin:secret http://localhost:9000/api/events
```

## Alerts & suppressions

### `GET /api/alerts`

Query parameters: `status=new|acked|resolved`, `severity=info|low|medium|high|critical`,
`rule_id=NETMON-001`, `q=<text>` (matches title, message, rule id, source, destination),
`limit` (default 200), `offset` (default 0), `grouped=1` (group repeated alerts by fingerprint;
each row then includes `count`, `first_seen`, `last_seen`, `group_key` and the latest alert's `uid`).

```json
{
  "alerts": [
    {
      "uid": "3f2c9a1b7d4e5f60",
      "rule_id": "NETMON-001",
      "title": "TCP SYN Port Scan",
      "type": "TCP SYN Port Scan",
      "severity": "high",
      "message": "192.168.1.50 sent SYN to 20 ports on 192.168.1.10 within 60s",
      "timestamp": "2026-12-21T10:00:00",
      "status": "new",
      "note": "",
      "src": "192.168.1.50",
      "dst": "192.168.1.10",
      "event_type": "syn_scan",
      "mitre": [{"id": "T1046", "technique": "Network Service Discovery", "tactic": "Discovery"}],
      "tags": ["scan", "discovery", "network"],
      "remediation": "Restrict exposed services...",
      "references": ["https://attack.mitre.org/techniques/T1046/"],
      "evidence": {"ports": 20, "window": 60, "proto": "TCP"},
      "fingerprint": "NETMON-001|192.168.1.50|192.168.1.10"
    }
  ],
  "counts": {"new": 1, "acked": 0, "resolved": 0}
}
```

### `GET /api/alerts/<uid>`

Returns one alert (404 if unknown).

### `PATCH /api/alerts/<uid>`

Update lifecycle status and/or note. Body: `{"status": "acked", "note": "investigating"}` — at
least one of `status` or `note` is required. `status` must be `new`, `acked` or `resolved`.
Returns the updated alert; publishes `alert_update` on SSE. `400` for invalid status or empty
body, `404` for unknown uid.

### `POST /api/alerts/<uid>/suppress`

Create a suppression from an alert. Optional body: `{"minutes": 60, "note": "...", "rule_id": "...",
"src": "...", "dst": "..."}` — defaults to the alert's `rule_id`, `src`, `dst` and 60 minutes.
Returns `201 {"suppression": {...}}`.

### `GET /api/suppressions`

List active suppressions (expired ones are pruned). A suppression object:

```json
{"id": "9a1c…", "rule_id": "NETMON-001", "src": "192.168.1.50", "dst": "",
 "created": 1797840000.0, "until": 1797843600.0, "note": "authorized scanner"}
```

### `POST /api/suppressions`

Body: `{"rule_id": "NETMON-001" | "*", "src": "", "dst": "", "minutes": 60, "note": ""}`.
Empty `src`/`dst` match any. Returns `201` with the suppression.

### `DELETE /api/suppressions/<id>`

`200 {"deleted": "<id>"}` or `404`.

## Detection rules

### `GET /api/rules`

```json
{
  "rules": [
    {"id": "NETMON-001", "title": "TCP SYN Port Scan", "description": "...", "severity": "high",
     "event": "syn_scan", "when": {}, "dedupe": ["src", "dst"], "message": "...",
     "mitre": [{"id": "T1046", "technique": "Network Service Discovery", "tactic": "Discovery"}],
     "tags": ["scan"], "remediation": "...", "references": ["..."], "enabled": true,
     "source": "builtin"}
  ],
  "errors": [],
  "sources": ["netmon/rulepacks/builtin.yml", "/home/user/.local/share/netmon/rules"],
  "total": 18,
  "enabled": 18,
  "detections_enabled": true
}
```

### `GET /api/rules/<rule_id>`

One rule (public form) or `404`.

### `POST /api/rules/validate`

Validate a rule object, a list of rules, a `{"rules": [...]}` document, or raw YAML
(`Content-Type: application/yaml` / `text/plain`).

```bash
curl -u admin:secret -H 'Content-Type: application/json' \
  -d '{"id":"CUSTOM-1","title":"Test","severity":"low","event":"dns_query",
       "when":{"all":[{"field":"domain","endswith":".test"}]}}' \
  http://localhost:9000/api/rules/validate
# 200 {"valid": true, "rules": [{...}], "errors": []}
# 400 {"valid": false, "rules": [], "errors": ["rule CUSTOM-1: ..."]}
```

### `POST /api/rules`

Validate and save a custom rule. It is inserted (or replaces the rule with the same `id`) in
`$NETMON_CUSTOM_RULES_DIR/custom.yml`, and the active engine is reloaded. Returns
`201 {"rule": {...}, "reloaded": 19}`; `400` with `{"error": "..."}` when invalid.

### `POST /api/rules/reload`

Reload built-in and custom rule files from disk. Returns the same payload as `GET /api/rules`.

## API tokens

### `GET /api/tokens`

List tokens (hashes are never returned): `[{"id": 1, "label": "ci", "role": "admin",
"created": 1797840000.0, "last_used": null, "revoked": 0}]`.

### `POST /api/tokens`

Body: `{"label": "ci"}` or with RBAC options `{"label": "monitoring", "role": "auditor", "scopes": ["metrics:read", "telemetry:read"], "expires_in_days": 90}`.
Returns `201` with the plaintext token **once** (hashes is stored, never returned):

```json
{"id": 1, "label": "monitoring", "role": "auditor", "scopes": ["metrics:read", "telemetry:read"],
 "expires_at": "2027-03-24T12:00:00+00:00", "token": "nm_…", "created": "2026-12-24T12:00:00"}
```

Invalid roles, unknown/out-of-role scopes and invalid expiry return `400`. Requires `tokens:write`
(owner/admin by default; `security_admin` can read tokens but not issue/revoke them).

### `DELETE /api/tokens/<id>`

Revokes a token: `200 {"revoked": 1}` or `404`.

## AI analyst

### `GET /api/ai/status`

```json
{
  "provider": "ollama",
  "model": "qwen2.5-coder:3b",
  "base_url": "http://localhost:11434",
  "configured": true,
  "available": true,
  "error": "",
  "stats": {"calls": 3, "ok": 3, "errors": 0, "streams": 1},
  "last_analysis": "2026-12-21T10:00:00"
}
```

`available` reflects a live probe (Ollama `/api/tags`, or presence of an API key for cloud
providers). `provider` is `ollama`, `openai`, `anthropic` or `gemini`.

### `POST /api/chat`

Chat with the AI analyst. Body:

```json
{"messages": [{"role": "user", "content": "What should I investigate first?"}],
 "stream": false, "context": true}
```

- The last 20 messages are used; content is capped at 8 000 characters.
- With `context: true` (default) and no system message supplied, a system prompt with the live
  traffic summary, recent alerts and top domains is prepended.
- Non-streaming response: `{"reply": "...", "provider": "ollama", "model": "..."}`; `503` with
  `{"error": "..."}` when the provider is unavailable.
- Streaming (`"stream": true`): `text/event-stream` with `data: {"delta": "..."}` frames, a final
  `data: {"done": true, "provider": "...", "model": "..."}`, or `data: {"error": "..."}` on failure.

```bash
curl -N -u admin:secret -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Summarize the top risks"}],"stream":true}' \
  http://localhost:9000/api/chat
```

### `GET /api/incident` / `POST /api/incident`

Generate an incident report. Parameters (query string for GET, JSON body for POST):

| Name | Values | Default |
|---|---|---|
| `format` | `md` (alias `markdown`), `html`, `json` | `md` |
| `ai` | `1`/`true`/`yes`/`on` to include an AI assessment | off |
| `download` | `1` to send `Content-Disposition: attachment` | inline |

- `md` → `text/markdown; charset=utf-8`, filename `netmon_incident_YYYYMMDD_HHMMSS.md`
- `html` → `text/html; charset=utf-8`, self-contained printable report with escaped content
- `json` → the full context (`alerts`, `severity_counts`, `status_counts`, `mitre`, `hygiene`,
  `secret_leaks`, `top_talkers`, `top_sites`, `top_connections`, `detections`, `stats`, …) plus
  `ai_assessment` when requested

`400` for unsupported formats.

```bash
curl -u admin:secret 'http://localhost:9000/api/incident?format=html&ai=1&download=1' -o incident.html
```

## Packet search & capture control

### `GET /api/packets/search`

Search the in-memory packet buffer (newest first). Parameters: `q` (free text across IPs,
protocol, SNI, DNS query, ports, HTTP host/path/method/user-agent and payload), `protocol`,
`src` (substring), `dst` (substring), `port` (sport or dport), `limit` (1–500, default 100),
`offset` (default 0).

```json
{"packets": [...], "total": 3, "limit": 100, "offset": 0, "buffer_size": 1042}
```

### `GET /api/capture/status`

`{"paused": false, "packets": 1042}`.

### `POST /api/capture/pause` / `POST /api/capture/resume`

Pause or resume packet processing (packets arriving while paused are dropped; the capture thread
keeps running). Returns `{"paused": true|false}` and publishes a `capture` SSE event.

## Configuration & notifications

### `GET /api/config`

Effective non-secret configuration: `version`, `host`, `port`, `tls`, `data_dir`, `persist`,
`keep_packets`, `pcap_max_upload_mb`, `detections`, `rules_loaded`, `custom_rules_dir`, `bpf`,
`interface`, `metrics_public`, `llm` (`provider`, `model`, `base_url`, `configured`, `available`,
`error` — never the API key), `notify` (channels without secrets, `min_severity`, stats),
`thresholds`, and `auth` (`mode`, `hashed_password`, `session_hours`, `login_max_failures`).

### `POST /api/notify/test`

Sends a test alert synchronously to every configured channel. Returns
`{"results": [{"channel": "...", "kind": "slack", "ok": true}], "notify": {...}}`, or `400` when
no channels are configured.

## History, enrichment, PCAP & exports (v2 endpoints)

| Endpoint | Description |
|---|---|
| `GET /api/history?type=alerts\|dns\|http\|devices\|sites&q=text&limit=200&offset=0` | Search persisted SQLite history (`400` if `NETMON_PERSIST=0`). |
| `GET /api/enrich?q=<ip, domain or MAC>` | GeoIP/ASN, MAC vendor and blocklist status. |
| `POST /api/pcap/analyze` | Upload a capture (`file` form field; optional `skip`, `sections`, `filter`, `display_filter`, `no_hex`, `max_packets`, `preview_bytes`). Returns `202` with a job; add `?sync=1` to wait for the preview. |
| `GET /api/pcap/jobs`, `GET /api/pcap/jobs/<id>` | Job list / status (`?summary=1` includes the summary). |
| `GET /api/pcap/preview/<id>` | First part of a finished report plus JSON summary (`?bytes=N`, default 5 MB). |
| `GET /api/pcap/report/<id>`, `DELETE /api/pcap/report/<id>` | Download (`?inline=1` to view) or delete a report. |
| `POST /api/pcap/ai/<id>` | AI threat assessment of a finished report (`?refresh=1` to regenerate). |
| `GET /api/export.pcap` | Download the live capture buffer as pcap. |
| `GET/POST /api/export/report` | `POST` starts a background analysis job for the live buffer; `GET` waits and downloads the `.txt` report. |
| `GET /api/audit/report?format=md\|json` | Redacted cleartext hygiene & secret-exposure report. |

## Status codes & headers

- `200`/`201`/`202` success, `400` validation error, `401` unauthenticated, `403` forbidden
  (CSRF, cross-origin, localhost-only mode), `404` not found, `429` login lockout, `503` AI
  provider unavailable.
- Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Content-Security-Policy` and (except SSE) `Cache-Control: no-store`.

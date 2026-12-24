# WirePulse / NetMon — Full Code & Security Audit

**Audit date:** 2026-12-22  
**Repository:** `z0uz/wirepulse` (originally `advanced-packet-monitor`)
**Commit audited:** `53b4d4d` (`ui(cases): render full AI investigation report inline inside C1 Incident Case Locker`)  
**Version:** `4.0.0`  
**Scope:** 137 tracked files, ~20.6k lines of Python/templates/tests, configuration, Docker/systemd assets, CI, and documentation.

---

## 1. Executive Summary

WirePulse is an unusually ambitious and feature-rich project. The core capture → detection → alert →
dashboard → API pipeline is well structured, the UI is polished, the test suite passes (195 tests),
and there is a clear security mindset around redaction, auth tokens, CSRF, and audit logging.

However, the v4 expansion added a large number of features faster than they were hardened. The audit
found **multiple high-severity issues** in the newest modules, including:

1. **OIDC SSO is broken and insecure** — the callback calls a non-existent function, JWT claims are
   not verified, and OIDC users become admin by default if no admin group is configured.
2. **Active containment can leave firewall rules behind** and does not implement the documented
   nftables / RFC1918 safety behavior.
3. **Raw PCAP / evidence / decrypted data is readable by viewer tokens and public demo mode**,
   despite the product's strong redaction claims.
4. **Decompression bombs and unthrottled `tshark` subprocesses** create realistic memory/CPU DoS
   paths, even for read-only viewer tokens.
5. **Several advertised features are incomplete, stubbed, or not wired in** (audit log entries for
   Flight Recorder, baseline persistence, threat-feed auto-refresh, storage backends, dumpcap,
   OIDC callback, a missing stream endpoint used by the UI).

**Bottom line:** This is a strong **homelab / trusted-LAN / demo** tool today. It is **not ready for
untrusted or public exposure** until the P0 findings below are fixed. With focused hardening it can
become a credible self-hosted NDR/SOC console.

### Overall ratings

| Dimension | Rating | Notes |
|---|---:|---|
| **Overall quality** | **6.5 / 10 (C+ / B-)** | Broad, impressive feature set; uneven maturity across v4 modules |
| **Security** | **6.0 / 10 (C)** | Strong core auth/redaction; high-risk gaps in OIDC, containment, raw capture exposure, DoS |
| **Code quality / maintainability** | **6.5 / 10 (C+)** | Clear module split and tests; `web.py` (2.6k LOC) and dashboard template (8.6k LOC) are very large |
| **Reliability** | **6.0 / 10 (C)** | WAL, graceful shutdown, good tests; race conditions, unwired persistence, missing validation |
| **Feature breadth / UX** | **8.0 / 10 (B+)** | Excellent breadth and visual polish; some features broken or over-claimed |
| **Test quality** | **7.0 / 10 (B-)** | 195 passing tests, good feature coverage; no fuzzing/load/coverage gate, key paths untested |
| **Documentation accuracy** | **5.5 / 10 (C-)** | Visually excellent README, but several documented features/endpoints do not exist as described |
| **Production readiness** | **5.5 / 10 (C-)** | Safe for localhost/lab; requires P0 remediation before internet/LAN exposure |

**Recommended deployment stance right now:** localhost, demo capture, or a strictly trusted private
network with a strong password, no OIDC, no firewall containment mode, and no untrusted viewer tokens.

---

## 2. Audit Methodology

Performed:

- Static review of every module in `netmon/`, templates, configuration, Docker/Compose, CI, and docs
- Route/auth/role review across all Flask endpoints
- Review of all shell/subprocess/network/file I/O sinks
- Review of secret handling and redaction paths
- Review of the test suite and feature tests for false confidence
- Verification runs:
  - `python -m pytest -q` → **195 passed** (18.89s)
  - `ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py` → **clean**
  - `python -m compileall -q netmon scripts advanced_packet_monitor.py pcap_analyzer.py` → **OK**
- Dependency inventory:
  - `scapy 2.5.0` (note: `pyproject.toml` requires `>=2.6.1,<3` — environment mismatch)
  - `flask 3.0.0`, `requests 2.34.2`, `pyyaml 6.0.3`, `werkzeug 3.1.5`
  - `waitress`, `maxminddb`, `brotli` not installed in this environment
  - `tshark 4.6.10` available

Not performed (recommended next): coverage measurement (`pytest-cov` plugin unavailable in the current
interpreter), fuzzing of parsers, dynamic pen-testing, load/soak testing, and dependency CVE scanning
(`pip-audit`/`bandit` not installed).

---

## 3. Positive Findings / Strengths

- **Clean modular architecture** for capture, streams, secrets audit, detections, rules, alerts,
  auth, notifications, store, jobs, LLM and web layers.
- **No `shell=True`**, no `eval`/`exec`, no `pickle`; subprocesses use argv lists.
- **SQL is parameterized** in `store.py`, `cases.py`, `audit_log.py`; dynamic table/column names are
  from fixed allowlists.
- **Strong baseline auth**:
  - PBKDF2/scrypt password hashing via Werkzeug
  - HMAC-signed session cookies with expiry + CSRF tokens
  - SHA-256-hashed API tokens with `admin` / `viewer` roles
  - Per-IP login throttling (`429` + `Retry-After`)
  - Cross-origin mutation blocking and good security headers
- **Redaction-by-design** for core packet payloads, HTTP headers, URL query secrets, incident reports,
  and LLM metadata; secret-audit findings are metadata-only.
- **Graceful shutdown + SQLite WAL + retention pruning** were implemented cleanly.
- **Test suite is substantial** (195 tests) and covers many core and feature behaviors.
- **UI/UX** is genuinely impressive: 3-pane Wireshark-style workbench, byte-linked tree/hex,
  topology, cases, MITRE matrix, attack theater, command palette.
- **No real secrets committed** in the audited tree (only test fixtures/placeholders and synthetic demo data).

---

## 4. Findings by Severity

Severity legend: **Critical** = remote compromise / auth bypass; **High** = serious security or
safety failure; **Medium** = meaningful risk or broken security feature; **Low** = minor hardening or
correctness.

### HIGH-01 — OIDC SSO is broken and authentication validation is unsafe

**Files:** `netmon/web.py:2169-2187`, `netmon/oidc.py:27-32, 60-122`

1. `auth_oidc_callback()` calls `auth.issue_session(...)`, but **`issue_session` does not exist** in
   `netmon/auth.py` (only `create_session` exists). Every successful OIDC callback raises
   `AttributeError` → 500, so SSO login cannot work.
2. `decode_jwt_claims()` simply base64-decodes the JWT payload. It does **not** verify:
   - signature (JWS/JWKS)
   - `iss`, `aud`, `exp`, `nbf`, `iat`
   - `nonce` (no nonce is generated or sent in the auth request either)
   - HTTPS requirement for discovery/token endpoints
3. `role = 'admin' if (not self.admin_group or self.admin_group in groups) else 'viewer'`
   means **if `NETMON_OIDC_ADMIN_GROUP` is not set, every authenticated OIDC user becomes admin**.
   If `groups` is a string, `in` is a substring check.
4. Session is issued as `AUTH['user']` (`admin`) rather than the OIDC user, losing identity and audit
   attribution.
5. `state` is stored only in process memory, so multi-process deployments break.

**Impact:** High/Critical if OIDC is enabled — broken login at best, forged/privileged identity at worst.  
**Fix:** disable/remove OIDC until properly implemented; validate JWT signature via JWKS, `iss`, `aud`,
`exp`, `nbf`, nonce, HTTPS; fail closed when admin group is unset; use `create_session`/`issue_session`
consistently and persist the OIDC identity; add end-to-end callback tests.

---

### HIGH-02 — Raw PCAP, evidence snapshots and decrypted data are exposed to viewer tokens and public demo mode

**Files:** `netmon/web.py:221-262`, `netmon/web.py:1870-1892`, `netmon/web.py:2242-2279`, `netmon/web.py:603-630`, `netmon/web.py:528-592`, `netmon/flight_recorder.py`

- Viewer role is implemented as "GET allowed, non-GET blocked". That gives viewer tokens read access to:
  - `/api/export.pcap` (raw packets, including cleartext credentials)
  - Flight Recorder evidence snapshots (raw `.pcap` downloads)
  - reconstructed HTTP objects (`/api/diagnostics/objects/<id>/download`)
  - `/api/packet/<id>` full records and protocol trees / decrypted TLS trees when a keylog is loaded
  - process attribution (`/api/processes`: usernames, process names, container IDs)
  - audit log (`/api/audit-log`) and cases (`/api/cases`)
- Public `--demo` mode blocks only non-GET requests. It still allows the same GET endpoints. The CLI
  permits `--demo --replay <arbitrary.pcap>` or `--demo -i <iface>`, so a "read-only public sandbox"
  can expose raw captured credentials, raw PCAP downloads, and Flight Recorder evidence to anyone.
- Flight Recorder writes raw `.pcap` files to `DATA_DIR/evidence/` without explicitly setting
  `0600`/directory `0700` permissions; cases DB (`cases.db`) and baseline JSON also lack explicit
  `0600` hardening (unlike `store.py`/`audit_log.py`).

**Impact:** High for public/demo or multi-user deployments; violates the "never stores/displays raw
secrets" product claim (raw ring buffer and raw exports are inherently raw).  
**Fix:** in demo mode block all raw/export/evidence/object/process/audit/case/decrypt endpoints or
force a sanitized synthetic capture; add explicit `raw:export` / `evidence:read` permissions (viewer
default should not include them); chmod evidence dirs/files to `0700`/`0600`; document that raw
PCAP/evidence can contain cleartext secrets and is a privileged capability.

---

### HIGH-03 — Active containment safety and firewall semantics are incomplete

**Files:** `netmon/respond.py:27-35, 55-63, 113-182`

- `_validate_target_ip()` rejects only loopback, unspecified and multicast. It allows blocking the
  host's own non-loopback IP, the default gateway, DNS, or critical infrastructure; docs claim
  "RFC1918/loopback safety guards" which is not implemented (private IPs are allowed; own/gateway IPs
  are not checked).
- `_firewall_cmd()` supports only `iptables`/`ip6tables`, despite docs and docstrings claiming
  `nftables` support.
- `block_ip()` always appends (`-A INPUT ... -j DROP`), so repeated blocks create duplicate rules.
- `unblock_ip()` pops the block record first, runs `-D` once, **ignores return code**, and returns
  success even if the firewall rule could not be removed (e.g., duplicate rules or missing rule).
  The UI then reports "unblocked" while traffic may still be dropped.
- Firewall rules only cover `INPUT`, not `FORWARD` (gateway/bridge deployments) or `OUTPUT`.
- Webhook failure in `block_ip()` raises out of the manager after no block record is stored; behavior
  is inconsistent with record mode.

**Impact:** High if `NETMON_ALLOW_FIREWALL=1` is enabled; medium otherwise (record/webhook modes are safer).  
**Fix:** require explicit allowlist/self-IP/gateway protection; implement nftables or remove claims;
check existing rules/idempotency; verify firewall command result before removing block state; use a
managed chain with rule counters; test real block/unblock behavior.

---

### HIGH-04 — Decompression bombs and unbounded object cache (memory DoS)

**Files:** `netmon/diagnostics.py:296-306`, `netmon/web.py:603-630`, `netmon/pcap_analyzer.py:253-267`

- `diagnostics._parse_http_exchanges()` calls `gzip.decompress(body)` / `zlib.decompress(body)` with
  **no output size limit**. A crafted gzip/deflate HTTP response in captured traffic can expand to
  gigabytes and exhaust memory.
- `pcap_analyzer.decode_body()` similarly decompresses gzip/deflate/brotli without an output cap.
- `/api/diagnostics/objects` caches up to 100 objects × 5 MB = ~500 MB in `_objects_cache`, and the
  request reconstructs objects from up to 10,000 raw packets synchronously.
- `MAX_CONTENT_LENGTH` is 500 MB globally (`web.py:30`), so unauthenticated public endpoints
  (`/login`, `/api/fleet/heartbeat`, OIDC callback) can receive very large bodies too.

**Impact:** Medium/High — a single captured packet or crafted upload can OOM or stall the server;
viewer tokens can trigger object reconstruction repeatedly.  
**Fix:** bounded streaming decompression (e.g., `zlib.decompressobj().decompress(data, max_length)` and
cap total output); cap `_objects_cache` total bytes and evict LRU; add per-route body limits (small for
login/JSON, larger only for PCAP upload); run heavy diagnostics in background jobs with concurrency limits.

---

### HIGH-05 — Audit log is incomplete and Flight Recorder audit entries silently fail

**Files:** `netmon/flight_recorder.py:139-145`, `netmon/audit_log.py:62-97,150-155`, `netmon/web.py`

- `flight_recorder.capture_snapshot()` calls `audit_log.record(...)`, but `audit_log` has no
  module-level `record()` — only `get_audit_log().record()`. It also passes `details=` instead of
  `detail=`. The exception is swallowed, so **every snapshot audit entry is silently lost**.
- `_audit()` covers only ~16 actions. Missing sensitive actions include: login/logout, token
  create/revoke, rule create/save/validate/reload, PCAP uploads/downloads/deletes, `/api/export.pcap`,
  evidence downloads/deletes (deletes audited, downloads not), TLS keylog upload/delete, AI provider
  config/chat/explain/investigate (investigate audited), case exports/downloads, carver lookups
  (audited), demo reads, and settings changes.
- Hash chain is tamper-evident only against accidental edits; anyone with DB write access can
  recompute the chain. There is no external anchor/signing.
- Actor attribution uses `AUTH['user']` (often `admin`) even for OIDC users and API tokens, reducing
  forensic value.

**Impact:** Medium/High for compliance/forensics; misleading security claim.  
**Fix:** use `audit_log.get_audit_log().record(..., detail=...)`; add a wrapper helper; expand audit
coverage; include token label/OIDC subject; document hash-chain limitations; add audit tests.

---

### MEDIUM-01 — Read-only viewer tokens can spawn `tshark` processes without limits

**Files:** `netmon/web.py` routes `/api/filter/validate`, `/api/packets/search`, `/api/packet/<id>/tree`,
`/api/diagnostics/io-graph`, `/api/diagnostics/flow-diagram`, `/api/workbench/...`; `netmon/display_filter.py:560-655`, `netmon/dissect.py:152-166`

- Many GET endpoints accept a display filter or packet id and run `tshark` with `subprocess.run(..., timeout=20)`.
- There is no rate limit, semaphore, or per-user quota; a viewer token can issue concurrent requests
  and exhaust CPU/process slots.
- `_PCAP_CACHE` is a single global temp file path. Concurrent filter requests can unlink/replace the
  cached PCAP while another `tshark` process is reading it (`display_filter.py:560-578`). The result
  cache key uses packet ids and `id()` values, which is not a robust content/session key and can
  return stale results or cross-session collisions under memory reuse.
- `api_filter_validate` can invoke tshark even for unauthenticated? (auth required, but viewer allowed).

**Impact:** Medium — authenticated DoS / race condition.  
**Fix:** global `threading.BoundedSemaphore` around tshark calls, per-IP/user rate limiting, cache
temp files per request or keep them alive until process completion, use content/version hashes in
cache keys, avoid global single-file cache; consider `subprocess` timeout/limits.

---

### MEDIUM-02 — Unwired / incomplete advertised features

The v4 README and UI advertise several features that are not actually wired or are stubs:

| Claim | Reality |
|---|---|
| OIDC SSO | Callback crashes (`auth.issue_session` missing); JWT unverified; default admin |
| Flight Recorder audit entries | Silent failure (`audit_log.record` missing) |
| Baseline persistence | `BaselineProfiler.save()` is only called by `reset()`, never after learning; baselines are lost on restart |
| Auto-refreshing threat feeds | `ThreatIntelManager.start_background_sync()` is never called; only manual `/api/threat-intel/refresh` |
| Abuse.ch / CISA KEV / Spamhaus / ThreatFox feeds | `DEFAULT_FEEDS` contains only Feodo, URLhaus, SSLBL; CISA KEV/Spamhaus/ThreatFox are absent |
| Pluggable storage (ClickHouse/DuckDB/Postgres) | `write_events()` is never called from capture/store; SQLite/Postgres `write_events` are no-ops; no DuckDB backend exists |
| Wire-speed `dumpcap` ring-buffer capture | `DumpcapRunner` and `IndexedPcapRing` exist but are never used by `capture.py`/`cli.py`; `/api/capture/engine` reports backend `scapy` |
| Linux eBPF socket telemetry | Only capability detection + script text generation; no actual bpftrace execution/ingestion |
| `nftables` containment | Only iptables/ip6tables implemented |
| Fleet HMAC-authenticated heartbeats | Uses static bearer `X-NetMon-Sensor-Key` (hashed at rest), not per-request HMAC signing |
| README endpoints `/api/cases/<id>/notes`, `/api/audit-log/verify`, `/api/ingest/zeek` | Routes do not exist (use PATCH case note, `/api/audit-log` chain, `/api/ingest/eve?format=zeek`) |
| README test count 188 | Actual suite has 195 passing tests |

**Impact:** Medium — over-trust and operational surprise; some features appear functional in UI but
are not end-to-end.  
**Fix:** either complete wiring or clearly mark as experimental/preview in README and UI; add
integration tests that assert persistence/auto-refresh/storage writes; align docs with routes.

---

### MEDIUM-03 — Resource exhaustion / performance risks in capture and API

**Files:** `netmon/capture.py:482-1192`, `netmon/state.py:10`, `netmon/web.py:1022-1144`, `netmon/proc_attrib.py`

- `monitor_data['packets']` now holds up to `UI_PACKETS=2000` full packet dicts, including `layers`
  and `raw_hex` (up to 64 KB hex per frame). Worst-case memory for the decoded packet buffer can be
  hundreds of MB; `/api/full-stats` serializes up to 2000 packets every 2 seconds (initial load or
  `since` reset), which is heavy on browser/network.
- `raw_packets` holds 10,000 full Scapy packet objects; combined with decoded buffers and diagnostic
  caches memory use is significant.
- `proc_attrib.lookup()` runs on the capture thread for every live TCP/UDP packet and refreshes by
  walking `/proc/net/*` and `/proc/<pid>/fd/*` for every PID at most every 1.5 s; on a busy host this
  can stall capture and contend on locks.
- `api_workbench_open` parses up to 10,000 packets synchronously in the request thread; sessions hold
  full packet lists + raw Scapy packets (8 sessions max, no byte cap).
- `api_ai_investigate` / `api_ai_explain_packet` / `api_chat` call external LLMs synchronously in
  request threads (timeouts up to 120 s) without concurrency limits.
- `api_diagnostics_objects` and `/api/carver/objects` scan up to 1500–10,000 raw packets on each GET.

**Impact:** Medium — DoS/performance degradation on large captures or busy networks.  
**Fix:** store `raw_hex`/`layers` only in a bounded detail cache (e.g., last 200 packets) instead of
every buffered packet; paginate `/api/full-stats` or stream deltas; run diagnostics/carver/workbench
in background jobs; move process attribution off the capture thread with async refresh; cap
workbench session bytes; add LLM request semaphore.

---

### MEDIUM-04 — Missing / wrong packet fields in AI context and missing drawer stream route

**Files:** `netmon/web.py:833-877, 2450-2520`, `netmon/templates/advanced_dashboard.html:7994-8015`

- `api_ai_explain_packet` builds `safe_meta` with top-level `src_port`, `dst_port`, `dns_query`,
  `tls_sni`, `tcp_flags`, `ja3`, `ja4`, `hassh`, `os_guess` — but `packet_info` stores these in
  `details` (e.g., `details['sport']`, `details['dport']`, `details['query']`, `details['sni']`,
  `details['flags']`). Most fields sent to the LLM are `None`.
- `api_ai_investigate` has the same mismatch in `related_pkts`.
- The packet slide-over drawer calls `GET /api/packet/<id>/stream`, which **does not exist** (the
  actual route is `/api/stream?packet_id=<id>`), and expects `client_to_server`/`c2s` keys while the
  real endpoint returns `directions.c2s`/`directions.s2c`. The drawer's Follow TCP Stream always fails.
- `api_workbench_diff` does `body = request.get_json(silent=True) or {}` then `body.get(...)`; a JSON
  array/string body causes a 500 instead of 400.
- `/api/rules/import` does `errors.extend(errs)` where `validate_rule_dict` returns `(rule, error_str)`;
  a string is extended into individual characters in the `errors` array.
- `/api/respond/block` does `(body.get('ip') or '').strip()`, causing 500 for non-string `ip`.
- `/api/fleet/heartbeat` casts payload stats with `int()`/`float()` without type guards; malformed
  sensor payloads can 500.

**Impact:** Medium (functionality broken / poor error handling) and low security risk.  
**Fix:** centralize packet field extraction; add route alias `/api/packet/<id>/stream` or update UI;
use `_json_body()` consistently; validate types; fix error accumulation; add tests.

---

### MEDIUM-05 — Secret redaction has limits; raw ring buffer and offline analyzer still expose secrets

**Files:** `netmon/secrets_audit.py:350-489`, `netmon/capture.py:1130-1185`, `netmon/pcap_analyzer.py:973-990`, `netmon/web.py:1870-1892`, `netmon/carver.py:116-180`

- Live packet redaction detects patterns only on the first ~4 KB of payload and only when the sample
  is sufficiently printable; secrets later in a large payload or encoded/binary data are not detected
  and can remain in `raw_hex` / `/api/packet/<id>` / `/api/export.pcap`.
- Raw `-w` PCAP writes, `/api/export.pcap`, Flight Recorder snapshots, and `pcap_analyzer` raw reports
  intentionally contain raw traffic and can include cleartext credentials. This is acceptable for a
  forensic tool **only** with explicit warnings and access controls, not as a default read capability.
- `carver.carve_live_artifacts()` includes decoded DNS exfil text in `note`, which may reveal
  exfiltrated content; intentional for analysis but should be documented.
- `pcap_analyzer` report credentials section prints raw credential values by design.

**Impact:** Medium — privacy/compliance risk; product marketing overstates "never stores/shows raw
secrets" without qualifying raw PCAP/evidence/offline reports.  
**Fix:** make raw capture/evidence export admin-only and audited; add explicit warning in UI/docs;
chmod evidence files; add `--redact` option to pcap analyzer; clarify README/SECURITY wording.

---

### MEDIUM-06 — Dependency / supply-chain / reproducibility gaps

- `pyproject.toml`/`requirements.txt` use broad version ranges (`requests>=2.31`, `pyyaml>=6.0`,
  `waitress>=3.0`) with no lockfile or hash pinning; no `pip-audit`/SBOM in CI.
- Current environment has `scapy 2.5.0` while project requires `>=2.6.1,<3`; behavior may differ from CI.
- Optional `tshark`/`tcpdump`/`bpftrace`/`iptables`/`nft` are auto-detected; versions vary widely.
- CI installs dependencies without lock; `release.yml` builds/pushes container image; no cosign/SBOM.
- No rate limiting / brute-force protection on OIDC/fleet heartbeat beyond login throttle.

**Impact:** Low/Medium — supply-chain drift and environment mismatch.  
**Fix:** lock dependencies (e.g., `uv`/`pip-compile` with hashes), pin CI tool versions, add
`pip-audit`/Dependabot, add SBOM, align runtime/CI Python/Scapy versions.

---

### LOW-01 — Additional code quality / robustness findings

- `netmon/cases.py` opens SQLite without `chmod 0600`, `PRAGMA synchronous=NORMAL` or `busy_timeout`;
  `baseline.py` and `flight_recorder` evidence files also lack explicit permissions.
- `netmon/oidc.py` discovery cache ignores endpoint changes while issuer same; no `https` scheme
  check; token endpoint URL taken directly from discovery.
- `netmon/llm.py` Gemini API key is placed in the URL query string (can leak in proxy/access logs);
  `verify_connection` treats HTTP 404 as success for OpenAI/Anthropic; runtime `base_url` is
  admin-controlled and can be pointed at internal services (SSRF by admin).
- `netmon/web.py` `_security_headers` uses CSP with `'unsafe-inline'` for scripts/styles (required by
  inline templates, but weaker than nonces/hashes).
- `netmon/web.py` `api_ingest_eve` has no explicit record/body cap; `api_workbench_open` error text
  includes raw exception messages.
- `netmon/display_filter.py` fallback Python parser supports a subset of Wireshark fields; invalid
  regex in filters can raise `FilterError` as expected, but regex performance on user-supplied regex
  is unbounded.
- `netmon/respond.py` docstring says nft, code only iptables; `README` overstates several features.
- `netmon/templates/advanced_dashboard.html` is ~8,600 lines with inline JS and 100+ `innerHTML`
  assignments; although most values are escaped and full-stats is `deepEscape`d, the attack surface
  for future XSS regressions is large. Prefer `textContent`/DOM APIs and CSP nonces.
- Tests do not cover the broken OIDC callback, Flight Recorder audit entry, `/api/packet/<id>/stream`,
  rule-import error format, concurrent tshark/cache races, decompression bombs, or demo raw exports.

---

## 5. Security Control Matrix

| Control area | Status | Assessment |
|---|---|---|
| Password storage / hashing | Good | PBKDF2 via Werkzeug; plaintext hashed in memory |
| Session cookies | Good | HMAC-signed, HttpOnly, SameSite=Lax, Secure when HTTPS, expiry |
| CSRF | Good | Required for session-authenticated mutations; cross-origin blocked |
| API tokens | Good | SHA-256 at rest, revocable, roles admin/viewer |
| Authorization granularity | Weak | Viewer can read raw PCAP/evidence/process/audit/decrypt views; demo exposes GETs |
| OIDC SSO | **Broken / unsafe** | Missing `issue_session`, unverified JWT, default admin, no nonce |
| Login throttling | Good | Per-IP lockout with Retry-After |
| TLS | Optional | Native Werkzeug TLS or reverse proxy; docs present |
| Security headers / CSP | Good but weak CSP | `unsafe-inline` scripts/styles |
| Secret redaction | Partial | Strong for detected cleartext in live views; raw PCAP/evidence/offline reports still raw; 4 KB scan limit |
| Audit logging | Partial / buggy | Flight Recorder calls fail; many sensitive actions unlogged; DB-writer tamper possible |
| Active response | Risky | Firewall mode incomplete/safety gaps; default record mode safe |
| Input validation | Mixed | Many endpoints robust; several 500s on malformed JSON/types |
| DoS resistance | Weak | Global 500 MB body limit, unbounded decompression, unthrottled tshark, large in-memory buffers |
| Dependency hygiene | Medium | Broad unpinned ranges; no lockfile/SBOM/CVE scan; env version mismatch |
| Secrets in repo | Good | No real secrets found; placeholders/test fixtures only |

---

## 6. Priority Remediation Plan

### P0 — Before exposing to any untrusted network / public demo / multi-user SOC

1. **Fix or disable OIDC** (remove routes if not fixed; implement JWKS/JWT validation, nonce, issuer,
   audience, exp, HTTPS; require admin group explicitly; use `create_session`/`issue_session`; persist
   OIDC identity).
2. **Lock down raw data endpoints**:
   - demo mode: disable `/api/export.pcap`, `/api/recorder/**`, `/api/diagnostics/objects/**`,
     `/api/processes`, `/api/audit-log`, `/api/cases`, `/api/tls/keylog`, `/api/stream` or force a
     sanitized synthetic source;
   - viewer role: default deny raw/export/evidence/decrypt/process/audit; add granular permissions.
3. **Harden containment** (`respond.py`): protect own IP/gateway/private ranges, idempotent rules,
   verify unblock success before dropping state, implement nftables or remove claims, test.
4. **Fix Flight Recorder audit call** (`get_audit_log().record(..., detail=...)`) and add audit
   coverage for logins, tokens, rule edits, PCAP exports/downloads, keylog changes, case exports.
5. **Bound decompression and memory**: cap gzip/deflate/brotli output; cap `_objects_cache` bytes;
   per-route body limits; move heavy diagnostics to bounded background jobs.
6. **Add concurrency limits** around `tshark` and fix `_PCAP_CACHE` race/caching key.
7. **Fix broken routes/fields**: `/api/packet/<id>/stream` or update drawer; packet field keys in AI
   context; `api_workbench_diff` body validation; `rules/import` error list; `respond` IP type;
   fleet heartbeat type validation.
8. **Harden file permissions** for evidence, cases DB, baseline JSON, and document raw-data risk.

### P1 — Next sprint

- Wire or clearly label as preview: baseline persistence (`save()`), threat-feed background sync,
  storage backends (implement writes or remove claims), dumpcap backend, eBPF execution, CISA KEV /
  Spamhaus / ThreatFox feeds, fleet HMAC signing.
- Align README/docs/API/OpenAPI with actual routes and features; update test count (195).
- Reduce memory footprint of `monitor_data['packets']` (separate detail cache for layers/raw_hex,
  paginate full-stats); move `/proc` attribution off capture thread.
- Add rate limiting for OIDC/fleet/LLM/tshark endpoints; add concurrency semaphores for LLM calls.
- Split `web.py` and dashboard template into modules/components; replace `innerHTML` where practical;
  add CSP nonces/hashes.

### P2 — Maturity / production hardening

- Add fuzzing for PCAP/HTTP/TLS/DNS/display-filter parsers; load/soak tests with synthetic captures.
- Add pytest-cov coverage gate; add tests for all P0 regressions and negative security cases.
- Add dependency lockfile + `pip-audit`/Dependabot + SBOM + signed container images.
- Externalize audit chain anchoring / signed logs for compliance.
- Add true multi-user RBAC, per-route permissions, SSO/SCIM, and least-privilege evidence access.
- Decide GPL/libwireshark strategy; keep tshark subprocess boundary or adopt GPL deliberately.
- Add graceful degradation / bounded queues for notifications, storage, LLM, and capture.

---

## 7. Final Verdict

**Rating: 6.5 / 10 (C+ / B-) — promising, feature-rich, but not yet production-safe for hostile
environments.**

WirePulse already does many things well: it captures and reassembles traffic, detects meaningful
behavioral/rule-based threats, presents an unusually complete browser SOC console, and has a solid
auth/redaction foundation with a passing 195-test suite. The core architecture is worth keeping.

The risk is **breadth outrunning hardening**. The v4 additions (OIDC, active response, fleet, cases,
audit log, raw evidence, workbench, AI auto-investigation, decompression paths) introduce real
high-severity issues, and several documented features are incomplete or not wired. For a homelab or
trusted internal lab, it is usable and impressive. For a public demo, internet-facing deployment, or
regulated SOC, treat the HIGH findings as release blockers and complete the P0 remediation first.

---

## 8. Post-Remediation Verification — commit `ce8f525`

The remediation commit fixed several P0 items, but **not all are closed** and two regressions were
introduced. Verification: **201 tests passed**, `ruff` clean, `compileall` clean.

| Audit item | Status after `ce8f525` | Notes |
|---|---|---|
| OIDC callback missing `issue_session` | **Fixed** | Now calls `auth.create_session()` |
| OIDC JWT validation | **Still HIGH** | Signature/JWKS is still not verified (`decode_jwt_claims` only base64-decodes); missing `nonce`/`exp` claims skip validation (`if claims.get(...) is not None`); tests use a fake `.fakesig` JWT; OIDC session still uses `AUTH['user']` instead of OIDC subject |
| OIDC HTTPS + fail-closed admin | **Fixed** | HTTPS enforced on issuer/endpoints; unset admin group now yields `viewer` |
| Demo/viewer raw exports | **Partially fixed** | `/api/export.pcap`, `/api/processes`, `/api/tls/keylog`, evidence/object downloads blocked; **still open**: `/api/packet/<id>` (`raw_hex`/`layers`), `/api/packet/<id>/decode`, `/api/packet/<id>/tree`, `/api/packets/search` payload/hex, `/api/stream`; `--demo --replay arbitrary.pcap` still allowed |
| Containment safety | **Mostly fixed** | Private/gateway/own-IP protection, idempotent `-I`/`-C` rule check, unblock error check added; still iptables/ip6tables only (no nftables), `INPUT` chain only; web unblock `RuntimeError` returns 500 |
| Decompression bombs | **Partially fixed** | diagnostics gzip/deflate capped at 5 MB; pcap_analyzer gzip/deflate capped at 10 MB; **brotli still decompresses fully before size check**; `_objects_cache` still can hold ~500 MB |
| Flight Recorder audit | **Fixed** | Module-level `audit_log.record()` wrapper added; `detail=` fixed; chmod `0700`/`0600` added |
| Audit coverage | **Partial** | Still many unaudited sensitive actions; actor identity still generic `AUTH['user']`; hash chain still recomputable by DB writer |
| tshark concurrency | **Partial** | Semaphore + per-request temp PCAP added only in `display_filter.filter_packets`; `web.py:475` decode, `dissect.py:166` tree, `display_filter.validate_filter` still unthrottled |
| Packet stream drawer | **Still broken** | New `/api/packet/<id>/stream` alias returns `client_to_server`/`c2s` as **dicts**, not text, and omits `c2s_bytes`/`s2c_bytes`; drawer renders `[object Object]` |
| AI packet fields | **Fixed** | Ports/query/SNI/flags now fall back to `details` |
| Workbench diff / respond IP / rules import / fleet stats | **Fixed** | Input validation and error accumulation corrected |
| New regression: upload limit | **NEW BUG (High/Medium)** | `_UPLOAD_PATHS` lists `/api/pcap/upload`, but real route is `/api/pcap/analyze`; PCAP uploads > 2 MB now return `413 request body too large` |
| Baseline persistence | **Fixed** | Periodic save every 60 s added |
| Case DB permissions/WAL | **Fixed** | `0600`, WAL, `synchronous=NORMAL`, busy timeout |
| README test count | **Fixed** | Updated to 201 |
| Unwired features / README overclaims | **Still open** | Threat feed auto-refresh, CISA KEV/Spamhaus/ThreatFox, DuckDB/storage wiring, dumpcap ring buffer, eBPF execution, nftables, README endpoints/feature claims remain |
| Resource/performance (UI_PACKETS raw_hex, /proc on capture thread, sync workbench/LLM) | **Still open** | P1/P2 items untouched |
| Secret redaction limits / raw PCAP evidence | **Still open** | 4 KB scan limit, raw offline analyzer/export behavior, carver decoded notes, docs qualification |
| Dependency lock/CVE/fuzzing/coverage | **Still open** | No lockfile/SBOM/CVE scan; pytest-cov unavailable in env; no fuzz/load tests |

**Updated verdict:** P0 remediation is **partially complete**. The most important remaining blockers
are OIDC signature verification, complete raw-data access lockdown for viewer/demo, the PCAP upload
route regression, the stream drawer shape bug, brotli/object-cache DoS, and unthrottled tshark calls
outside the filter path. Do not treat the system as production-safe yet.


---

## 9. Round-2 Remediation Verification

Verification after fixing the remaining blockers listed in section 8:

- **216 tests passed** (`python -m pytest -q`)
- `ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py` clean
- `python -m compileall -q netmon tests` clean
- `git diff --check` clean
- Rust parser tests included; Scapy fallback remains the default.

| Audit item | Status after round-2 fixes | Notes |
|---|---|---|
| OIDC JWT signature | **Fixed** | `verify_jwt_signature()` validates RS256/384/512 against JWKS (pure Python) and ES256/384/512 via optional `cryptography`; `alg=none` and unmatched keys fail closed. `complete_login()` verifies signature before claims. |
| OIDC mandatory claims | **Fixed** | Missing `exp`, `nonce`, `sub`, or `iss` now raises instead of skipping validation. Tests use real signed RS256 tokens and a generated JWKS; forged signatures are rejected. |
| OIDC session identity | **Fixed** | Sessions are created with the OIDC `sub` (`info['subject']`), `_authenticate_request()` accepts signed subject sessions, `/api/session` reports the actor, and audit/containment attribution uses `g.auth_user`. |
| Viewer/demo raw access | **Fixed** | `/api/packet/<id>`, `/decode`, `/tree`, `/stream`, `/api/packets/search`, `/api/workbench/*`, `/api/export.pcap`, `/api/processes`, `/api/tls/keylog`, evidence and object downloads all return `403` for viewer/demo roles. `--demo` and `NETMON_DEMO_MODE=1` reject live interfaces, `--write`, and arbitrary `--replay` files; only bundled `samples/demo.pcap` is allowed. |
| PCAP upload regression | **Fixed** | `_UPLOAD_PATHS` now includes `/api/pcap/analyze`; a >2 MB multipart PCAP upload returns `202`, not `413`. |
| Stream alias response | **Fixed** | `/api/packet/<id>/stream` now returns `client_to_server`/`server_to_client`/`c2s`/`s2c` as text and includes `c2s_bytes`/`s2c_bytes` from the `directions` payload. |
| Brotli / object-cache DoS | **Fixed** | `pcap_analyzer.decode_body()` stream-decompresses brotli with a 10 MB output cap and fails closed when no streaming API is available. `diagnostics.extract_objects()` and `_objects_cache` are capped at 64 MB (configurable cache constant); metadata reports `cached`/`cached_bytes`. |
| tshark throttling | **Fixed** | Shared `netmon/tshark_limit.py` semaphore (`TSHARK_SEM`, 4 slots) is used by display-filter search, filter validation, `/api/packet/<id>/decode`, protocol-tree PDML (including workbench trees), and pcap_analyzer tshark calls. |
| Containment | **Fixed** | `respond.py` supports `nftables` (dedicated `inet wirepulse` table/sets/chains covering `input` + `forward`) and `iptables`/`ip6tables` (INPUT + FORWARD), with idempotent checks, verified unblock, and web routes catching `RuntimeError` with `502`. `NETMON_FIREWALL_BACKEND` can force a backend. |
| Threat feed auto-refresh | **Fixed (wired)** | `NETMON_THREAT_FEEDS=1` starts the existing background sync in `cli.start_monitor()`; shutdown stops it. README no longer claims CISA KEV/ThreatFox; Spamhaus DROP remains part of `enrich.py` blocklists. |
| Storage backend wiring / DuckDB | **Fixed (optional export)** | `store.Store.flush()` mirrors queued alerts/DNS/HTTP to configured ClickHouse/DuckDB/PostgreSQL backends; DuckDB and PostgreSQL adapters perform writes when their optional drivers are installed. SQLite remains the local UI/history store and default. |
| README / endpoint claims | **Fixed** | Removed dumpcap live-backend, CISA KEV/ThreatFox, and full-storage-replacement overclaims; clarified Scapy live capture, dumpcap command-builder availability, eBPF probe/manual script, optional telemetry export, `GET /api/filter/validate`, case notes via PATCH, and `/api/ingest/zeek` alias. |
| Secret scanning coverage | **Improved** | `scan_packet_for_leaks()` scans up to 1 MB per packet in 64 KB overlapping windows instead of only the first 4 KB; raw secrets remain redacted/never returned. |
| nftables claims | **Fixed** | Implemented as above; no longer docs-only. |

### Remaining non-blocking / P1-P2 items

These are known follow-ups and are not claimed as closed:

- Live capture still uses Scapy; dumpcap ring-buffer ingestion is a command builder/availability probe, not the active backend.
- eBPF is a capability probe + bpftrace script generator; WirePulse does not launch bpftrace automatically.
- CISA KEV and ThreatFox feeds are not implemented (claims removed). Spamhaus DROP is supported via `--update-intel`/`enrich.py`; Abuse.ch Feodo/URLhaus/SSLBL are in `threat_feeds.py`.
- `monitor_data['packets']` still stores `layers`/`raw_hex` in the `UI_PACKETS` deque; a separate bounded detail cache would reduce worst-case memory.
- `/proc` attribution still runs on the live capture thread (TTL-cached); moving it to a worker would reduce capture jitter.
- Workbench uploads and LLM requests remain synchronous/background-job based; no global LLM semaphore.
- No dependency lockfile/SBOM/CVE scan, fuzzing harness, or coverage gate yet.
- OIDC `state`/`nonce` pending state is still process-memory only (multi-process deployments need shared state).
- Audit hash chain remains tamper-evident but recomputable by a DB writer (external anchoring not implemented).

**Updated verdict:** the P0 blockers from section 8 are now addressed with regression tests. The project is substantially hardened for a trusted lab / internal deployment. The remaining items are feature-wiring and production-maturity work (dumpcap/eBPF execution, memory/CPU tuning, supply-chain/fuzzing/coverage), not open P0 security holes from this audit.

---

## 10. Round-3 Hardening & Verification

Verification after the follow-up hardening batch:

- **224 tests passed** (`python -m pytest -q`)
- **Coverage:** 76.94% (`--cov-fail-under=70`; CI gate added)
- `ruff check ...` clean
- `python -m compileall -q netmon tests` clean
- `cargo test --locked` in `rust/wirepulse_core` — 3 Rust tests passed
- `pip-audit -r requirements.txt` — no known vulnerabilities

| Follow-up item | Status | Notes |
|---|---|---|
| Rust CI coverage | **Fixed** | CI now has a `rust` job: `cargo test --locked`, `maturin build --release`, wheel install, and a Python smoke assertion against `samples/demo.pcap`. Rust unit tests cover demo PCAP parsing, packet limits, and malformed frames. |
| Supply-chain check | **Fixed (baseline)** | CI `security` job runs `pip-audit -r requirements.txt`; Dependabot config already covers pip, GitHub Actions, and Docker. Lockfile/SBOM generation remains future work. |
| Coverage gate | **Fixed** | `pyproject.toml` and CI enforce `fail_under=70`; current total is ~77%. |
| Fuzzing harness | **Fixed (smoke baseline)** | Added deterministic fuzz smoke tests for display filters, decompression, HTTP parsers, secret scanner, and diagnostics HTTP exchange parser. Not a long-running OSS-Fuzz campaign. |
| Memory / packet detail cache | **Fixed** | `monitor_data['packets']` now stores only compact packet metadata. `layers`/`raw_hex`/`raw_frame_len` live in bounded `packet_details` (`NETMON_DETAIL_PACKETS`, default 200). `/api/packet/<id>`, `/decode`, `/tree`, search filters, and diagnostics still get details for cached packets; redaction also clears the cached detail. |
| Storage integration test | **Improved** | Added a real localhost HTTP round-trip test for the ClickHouse HTTP backend; DuckDB/Postgres still require optional drivers/live servers for full integration. |
| OIDC crypto coverage | **Improved** | Added ES256 JWKS/signature verification test alongside RS256 and negative tests. Real IdP end-to-end still needs a staging provider. |
| Containment safety test | **Improved** | Added a test proving unblock fails closed and keeps the block record when firewall verification shows the rule still present. Real root firewall changes still require a disposable VM/container test. |

### Remaining after round 3

- Rust remains a classic-PCAP parsing MVP; live capture, pcapng/non-Ethernet, application-layer/stream parity, Flight Recorder ring writes, and `wirepulse-sensor` are not implemented.
- Dumpcap is still an availability/command-builder probe (not the active live capture backend); eBPF remains a capability probe + manual bpftrace script.
- CISA KEV/ThreatFox feeds are not implemented (README claims removed); Spamhaus DROP is via `enrich.py`.
- `/proc` attribution still runs on the capture thread; workbench/LLM calls remain synchronous/background-job based.
- OIDC pending state is process-memory only; no real IdP E2E test.
- Viewer/demo can still read case/audit metadata by design; decide if that needs tightening.
- Audit chain external anchoring, lockfile/SBOM, full fuzz/soak campaigns, and docs/OpenAPI route-vs-spec automation remain future work.

---

## 11. Round-4 Hardening & Verification

Verification after the round-4 feature/hardening batch:

- **232 tests passed**
- `ruff check ...` clean
- `python -m compileall -q netmon tests` clean
- Rust `cargo test --locked` — 4 tests passed
- `pip-audit -r requirements.txt` — no known vulnerabilities
- Coverage gate remains 70% (current total ~77%)

| Remaining item from §10 | Status | Notes |
|---|---|---|
| `/proc` attribution on capture thread | **Fixed** | `proc_attrib.AttributionWorker` runs lookups on a bounded daemon queue; `capture.ingest_event()` only submits work and never scans `/proc` on the capture thread. |
| LLM concurrency | **Fixed** | Global `LLM_SEM` limits concurrent `chat`/stream calls (`NETMON_LLM_MAX_CONCURRENCY`, default 2). |
| Workbench concurrency | **Improved** | `WORKBENCH_OPEN_SEM` bounds concurrent synchronous PCAP parsing (2 at a time); uploads remain synchronous for API/UI compatibility. |
| OIDC shared pending state | **Fixed** | Pending state/nonce/verifier entries are persisted to `NETMON_OIDC_STATE_FILE` (default `DATA_DIR/oidc_pending.json`, `0600`) with file locking and atomic replace; single-use state works across client processes. Empty path forces memory-only mode. |
| eBPF execution | **Implemented (opt-in runner)** | Added `TlsUprobeRunner` to launch `bpftrace` with the generated script and stream parsed events to a callback; not auto-started by capture. |
| ThreatFox / CISA KEV | **Implemented (optional feeds)** | `parse_threatfox_json()` + optional ThreatFox feed when `NETMON_THREATFOX_AUTH_KEY` is set; `parse_cisa_kev_json()` + optional CISA KEV feed when `NETMON_CISA_KEV=1`. Cached, counted, and matchable via `match_cve()`. |
| Audit chain external anchoring | **Implemented (optional)** | `NETMON_AUDIT_ANCHOR_FILE` / `anchor_path` stores the latest chain tip outside the DB; `verify_chain()` detects a DB writer recomputing the whole chain. |
| Rust PCAPNG support | **Improved** | Rust parser now reads PCAPNG enhanced/packet/simple blocks in addition to classic PCAP, with Rust unit tests and Python wrapper coverage. |
| Lockfile / SBOM | **Improved** | Added `requirements.lock` (uv-compiled) and CI CycloneDX SBOM artifact generation (`sbom-cyclonedx`) alongside `pip-audit`. |

### Remaining after round 4

- Rust is still a parsing MVP: no live capture, application-layer/stream reassembly parity, Flight Recorder ring writes, or `wirepulse-sensor` binary.
- Dumpcap remains a probe/command-builder decision (Scapy is the active live backend); eBPF runner is opt-in/manual, not wired into capture by default.
- Real IdP login, real-host firewall changes, and live ClickHouse/DuckDB/Postgres servers still require external integration environments.
- Workbench uploads remain synchronous (now concurrency-bounded); full async job conversion would change the API/UI flow.
- Viewer/demo can still read case/audit metadata by design; policy decision needed if that should be admin-only.
- OpenAPI/docs still need a full route-vs-spec pass (a script found ~65 newer routes not yet documented in `docs/openapi.yaml`).
- Full long-running fuzz/soak campaigns and real CVE/SBOM policy enforcement remain future work.

---

## 12. Round-5 Feature Completion & Verification

Verification after the round-5 batch:

- **236 tests passed, 5 opt-in external integration tests skipped by default**
- `ruff check ...` clean
- `python -m compileall -q netmon tests` clean
- Rust `cargo test --locked` — **8 tests passed**
- `wirepulse-sensor --version` and `--analyze-pcap samples/demo.pcap` verified
- `pip-audit -r requirements.txt` / `requirements.lock` — no known vulnerabilities
- `scripts/smoke_test.py` — passed
- `scripts/check_openapi_routes.py` — **OpenAPI covers all 106 Flask routes**

| Remaining item from §11 | Status | Notes |
|---|---|---|
| Rust live capture | **Implemented (opt-in Linux)** | `wirepulse_core.capture_live()` / `live_capture_events()` use AF_PACKET raw sockets (CAP_NET_RAW/root required); unknown interfaces fail closed. Python wrapper `rust_backend.capture_live()` added. |
| Rust stream parity | **Implemented (TCP/HTTP/TLS-SNI baseline)** | Rust `TcpReassembler` handles out-of-order/duplicate segments, reassembles streams, extracts HTTP method/host/path/status and TLS SNI; exposed via `parse_pcap_flows()` and sensor JSONL output. |
| `wirepulse-sensor` | **Implemented** | New Rust binary `wirepulse-sensor` supports `--version`, `--analyze-pcap`, and Linux `--interface/--count/--timeout-ms` JSONL live capture. CI builds and smoke-tests it. |
| Dumpcap active backend | **Implemented (opt-in)** | `DumpcapLiveCapture` starts dumpcap rotating PCAPNG output and tails new packets; wired via `--capture-backend dumpcap` / `NETMON_CAPTURE_BACKEND=dumpcap`, with `/api/capture/engine` reporting the active backend. Scapy remains the default. |
| Real integration environments | **Prepared** | Added `tests/test_external_integrations.py` with env-gated ClickHouse, PostgreSQL, DuckDB, OIDC discovery/JWKS, and real firewall block/unblock tests (`NETMON_TEST_*`). They skip safely in normal CI and run when real services are configured. |
| Full OpenAPI route pass | **Fixed** | Documented all 65 missing routes/methods in `docs/openapi.yaml`; added `scripts/check_openapi_routes.py`, test, and CI drift check. Newly added path stubs use generic response schemas. |
| Long-running fuzz/soak | **Implemented harness** | Added `scripts/fuzz_soak.py` (timed/iteration parser fuzzing + replay soak); CI runs a short fuzz/soak smoke and the script can run for arbitrary `--seconds`. |

### Remaining after round 5

- Rust live capture is Linux-only and currently has no BPF filter argument; `wirepulse-sensor` emits JSONL rather than pushing to the Python fleet hub directly.
- Rust stream parity is a baseline (TCP reassembly + HTTP request/status + TLS SNI), not full Scapy HTTP/2/JA3/JA4/HASSH parity.
- Dumpcap backend tails PCAPNG with Scapy and remains opt-in; Scapy is still the default live backend.
- Real IdP/firewall/storage tests are env-gated and require external services/root; they are not exercised by default CI.
- OpenAPI additions are generic schemas for newer routes; richer request/response schemas are a documentation-quality follow-up.
- Viewer/demo can still read case/audit metadata by design.
- Continuous long-running fuzz/soak in CI (beyond smoke) and SBOM/lockfile policy enforcement remain operational decisions.

---

## 13. Round-6 Policy, Security & Operations Completion

Verification after the final follow-up batch:

- **239 tests passed, 5 opt-in external integration tests skipped by default**
- Coverage gate 70% (current ~77%)
- `ruff`, `compileall`, Rust tests, OpenAPI route check, fuzz/soak smoke, smoke test all clean
- `pip-audit` clean

| Remaining item from §12 | Status | Notes |
|---|---|---|
| Viewer/demo case/audit metadata policy | **Fixed** | `/api/cases*` and `/api/audit-log*` are now admin-only; viewer/demo receive `403`. Existing demo guard test updated. |
| Audit anchoring default | **Improved** | If `NETMON_AUDIT_ANCHOR_FILE` is not set, an anchor file is created beside the DB (`<db>.anchor.json`, `0600`); external/shared path can still be configured. |
| CSP / response hardening | **Improved** | Added `object-src 'none'`, `frame-src 'none'`, `worker-src 'self'`, `manifest-src 'self'`, COOP, CORP, `X-Permitted-Cross-Domain-Policies`, Permissions-Policy, and HSTS on HTTPS. `unsafe-inline` remains for existing inline template scripts; full nonce/external-script migration is still a frontend refactor. |
| CISA KEV alerting | **Fixed** | HTTP paths/user-agents/payloads are scanned for `CVE-YYYY-NNNN` references and matched against CISA KEV/`match_cve()`, emitting the existing `NETMON-019` threat-intel alert event. |
| `wirepulse-sensor` fleet integration | **Implemented** | Added `scripts/sensor_bridge.py` to consume sensor JSONL packet events, aggregate stats, and POST authenticated heartbeats to `/api/fleet/heartbeat` (with local HTTP round-trip test). |
| Continuous soak | **Implemented** | Added scheduled weekly `Fuzz Soak` workflow (`.github/workflows/soak.yml`) plus short CI smoke. |
| External integration staging | **Documented** | Added `docs/INTEGRATIONS.md` with concrete commands/checklists for OIDC, real firewall, ClickHouse/Postgres/DuckDB, Rust sensor, and dumpcap staging validation. |

### Remaining after round 6

- Full CSP nonce/external-script migration and removal of inline `innerHTML` usage in the large dashboard template.
- True external audit anchoring (remote/WORM sink) beyond the configurable anchor file.
- Real IdP/firewall/storage staging runs still require external services/root and are not part of default CI.
- Continuous long fuzz/soak campaigns in CI (weekly workflow is a 3-minute smoke soak, not a dedicated fuzzing cluster).
- Rust stream parity beyond TCP reassembly + HTTP request/status + TLS SNI; Rust live capture BPF filter and HTTPS fleet push (bridge uses Python stdlib HTTPS).

---

## 14. Final 10/10 Hardening Pass

Verification after the final hardening pass:

- **243 tests passed, 5 opt-in external integration tests skipped by default**
- Coverage gate 70% (current **77.00%**)
- `ruff`, `compileall`, OpenAPI route check, fuzz/soak smoke, smoke test all clean
- Rust `cargo test --locked` — **9 tests passed**
- `pip-audit` clean

| Final gap | Status | Notes |
|---|---|---|
| Inline `<script>` blocks | **Fixed** | Dashboard and packet-detail inline scripts extracted to `netmon/static/app.js` and `packet_detail.js` (packaged in `pyproject.toml`). CSP now uses `script-src 'self'; script-src-elem 'self'; script-src-attr 'unsafe-inline'` so inline `<script>` elements are disallowed while legacy inline event handlers still work. |
| Remote/WORM audit anchoring | **Implemented** | `NETMON_AUDIT_ANCHOR_URL` + `NETMON_AUDIT_ANCHOR_SECRET` POST signed checkpoints (`{id, entry_hash, ts}`) to an external sink; tested against a local HTTP sink with HMAC verification. |
| OIDC end-to-end HTTPS validation | **Implemented (local IdP)** | Added `tests/test_oidc_e2e.py` with a real self-signed HTTPS mock IdP covering discovery, authorization URL, token exchange, JWKS fetch, RS256 verification, claims, and viewer role. External provider staging remains an operational step. |
| Real firewall command execution | **Improved** | Added real-subprocess test with fake iptables/ip6tables binaries validating INPUT+FORWARD block/unblock and state cleanup (no root/kernel mutation in CI). |
| Rust live capture BPF | **Implemented** | `wirepulse-sensor --bpf FILTER` compiles classic BPF via `tcpdump -ddd` and attaches via `SO_ATTACH_FILTER`; Rust unit test covers compile/error handling. |
| Sensor fleet integration | **Implemented** | `scripts/sensor_bridge.py` aggregates sensor JSONL and posts authenticated fleet heartbeats; local HTTP round-trip test. |
| CISA KEV alerting | **Implemented** | CVE references in HTTP paths/user-agents/payloads match CISA KEV and emit `NETMON-019`. |
| Viewer/demo metadata policy | **Fixed** | Cases and audit-log endpoints are admin-only. |
| Test isolation | **Improved** | Fixed `test_packet_search` to restore global packet buffer after synthetic packet insertion. |

### True remaining residuals (mostly external / frontend-refactor scope)

- `innerHTML` still appears in the large dashboard JS for rendering; data is generally passed through `escapeHtml`, but a full DOM/Trusted-Types rewrite is a future frontend project.
- `script-src-attr 'unsafe-inline'` remains because the dashboard uses inline event handlers; migrating all handlers to delegated listeners is the last CSP step.
- Real external IdP/firewall/kernel/ClickHouse/Postgres/DuckDB environments still require staging runs (`docs/INTEGRATIONS.md`); local mock/fake/subprocess tests cover protocol/command behavior.
- Continuous large-scale fuzzing/soak beyond the weekly 3-minute workflow remains an operational choice.
- Rust stream parity is TCP reassembly + HTTP request/status + TLS SNI + BPF live capture; full Scapy HTTP/2/JA3/JA4/HASSH parity and direct HTTPS hub push from Rust (bridge uses Python stdlib HTTPS) are not implemented.

---

## 15. Critical Production Review Fixes

A final production-focused review found and fixed these critical issues only (no style-only changes):

- **Connection tracking regression:** the detail-cache variable shadowed `details`, so TCP ports/flags stopped being recorded. Renamed the cache local and added a regression test.
- **Viewer/demo payload exposure:** `/api/full-stats` still returned cleartext packet payloads/hex dumps. `_public_packet()` now strips payload and hex dump for viewer/demo while preserving sanitized telemetry.
- **Rust sensor credential leakage:** `wirepulse-sensor` flow previews and raw JSONL events could contain FTP/SMTP/Telnet/HTTP credentials and URL query secrets. Added preview redaction, raw event redaction, and HTTP sensitive-query masking (`password=[REDACTED]`, etc.), verified on the demo capture.
- **Firewall unblock safety:** if a firewall-mode block existed while `NETMON_ALLOW_FIREWALL` was disabled, unblock silently removed only the in-memory record and left the host blocked. It now fails closed with `PermissionError`; the web route returns `403`.
- **Older packet detail/decode regression:** when verbose details aged out of the small detail cache, `/api/packet/<id>` and `/decode` could falsely report redaction. `_find_packet_info()` now rebuilds frame metadata from the raw ring when available (without ever un-redacting credential frames).

Verification after the review fixes:

- **247 tests passed, 5 opt-in external integration tests skipped by default**
- Rust `cargo test --locked`: **10 passed**
- Sensor output checked against the demo capture: no cleartext credentials or `password=hunter2` query leakage
- `ruff`, `compileall`, OpenAPI route check, fuzz/soak smoke, and `scripts/smoke_test.py` all passed
- Coverage: **77.08%** (70% gate)

---

## 16. Topology Polish, Production Hardening & CI Reliability

This section records the most recent UI and production/CI improvements. The audit file is retained; no prior sections were removed.

### T1 Topology visual and performance improvements

Commits `0673578` and `d6101ac` upgraded the **T1 Live Network Topology Map**:

- Added a twinkling starfield, ion dust, aurora ribbons, central singularity reactor rings, gateway orbiting satellites, scan beam, oscilloscope trace, and glass HUD panels for hosts/links/threats/zoom.
- Fixed the jammed layout with larger radial spacing, iterative collision relaxation, and collision-aware label placement (below/above/left/right). Important nodes still always receive labels.
- Made default edges subtler and reduced photon-packet count/trails so threat/hover states stand out instead of overwhelming the mesh.
- Removed overlapping canvas sector text and preserved the cleaner HUD legend.
- Reduced rendering cost: fewer particles, simpler dust rendering, shorter trails, and capped canvas device-pixel ratio at 1.5.
- Verified visually with Playwright/Chromium: no console or page errors, populated HUD counters, and visibly cleaner spacing/labels.

### Critical production fixes

Commit `1a5f9ec` fixed production-impacting bugs found during review:

- **Connection tracking regression:** the packet detail-cache variable shadowed protocol `details`, causing TCP ports/flags to stop being recorded. The cache local was renamed and covered by a regression test.
- **Viewer/demo raw payload exposure:** `/api/full-stats` now strips `payload` and `hex_dump` for viewer/demo roles while retaining sanitized telemetry. Raw packet/stream/tree/evidence endpoints remain admin-only.
- **Rust sensor credential leakage:** `wirepulse-sensor` flow previews and raw JSONL events are now redacted for FTP/SMTP/Telnet/HTTP credentials. Sensitive URL query values (for example `password=hunter2`) are masked. Verified on the demo capture.
- **Firewall unblock safety:** unblock now fails closed with `PermissionError` if a firewall-mode block exists while `NETMON_ALLOW_FIREWALL` is disabled, preventing a false “unblocked” state while the host remains blocked.
- **Older packet inspection regression:** `_find_packet_info()` rebuilds frame metadata from the raw ring when verbose details age out of the bounded detail cache, without ever un-redacting credential-bearing frames.

### CI reliability fix

Commit `7923436` resolved the Python 3.10 CI timeout:

- The failure was an **Ubuntu apt mirror timeout while installing `tshark`/`tcpdump`**, not an application hang.
- `tshark` is now installed only on the Python 3.12 matrix job; Python 3.10/3.11/3.13 use the built-in Scapy/display-filter fallback instead of waiting for slow apt downloads.
- The new CI run passed all matrix jobs, Rust, lint, Docker, and security checks: https://github.com/z0uz/wirepulse/actions/runs/51312697619

### Verification snapshot

- **247 tests passed, 5 opt-in external integration tests skipped by default**
- Coverage: **77.08%** (70% gate)
- Rust `cargo test --locked`: **10 passed**
- `ruff`, `compileall`, JS `node --check`, OpenAPI route check, fuzz/soak smoke, and `scripts/smoke_test.py` all passed
- `pip-audit -r requirements.txt` and `requirements.lock`: no known vulnerabilities
- CI: **success** — https://github.com/z0uz/wirepulse/actions/runs/51312697619

### Remaining non-critical follow-ups

- Frontend still uses inline event handlers (`script-src-attr 'unsafe-inline'`) and `innerHTML`; a full delegated-listener/DOM migration is a separate frontend refactor.
- Real IdP, firewall/kernel, and external storage staging validation still requires external services/root; local mock/fake/subprocess tests cover the command/protocol behavior.
- Rust stream parity is a strong baseline (TCP reassembly, HTTP request/status, TLS SNI, BPF live capture), not full Scapy HTTP/2/JA3/JA4/HASSH parity.
- Large-scale dedicated fuzzing infrastructure beyond the weekly soak workflow remains an operational choice.


---

## 17. Internet-Facing Production Hardening

**Date:** 2026-12-23

**Status:** Repository remains **private**; production deployment assets and fail-closed runtime hardening are ready for a TLS-fronted internet-facing deployment.

### Reverse-proxy trust and client identity

- Added `netmon/proxy.py` with strict trusted-proxy resolution. `X-Forwarded-For` and `X-Forwarded-Proto` are honored **only** when the immediate TCP peer is in `NETMON_TRUSTED_PROXIES`; chain walking stops at the first untrusted hop, so forged left-hand XFF entries are ignored.
- Real client IP/scheme now drive login rate limiting, audit records, Secure cookies, HSTS and HTTPS redirects when behind nginx/Caddy.
- Found and fixed a production-only issue: **Waitress 3.0.2 strips untrusted `X-Forwarded-*` headers by default**. The Waitress invocation now passes `clear_untrusted_proxy_headers=False` and the app applies its own strict trusted-peer policy. `waitress>=3.0.2` is now required.
- Added `NETMON_REQUIRE_HTTPS` enforcement (`308` for GET/HEAD, `403` for plaintext API/form writes), Secure cookies under HTTPS/production enforcement, and kept `/healthz` available for local probes.

### Host-header and production validation

- Added `NETMON_ALLOWED_HOSTS` (exact hosts or `*.example.com`; bare `*` rejected) to block Host-header poisoning/DNS rebinding. Loopback Host is accepted only for loopback peers (container/local health checks).
- Added fail-closed `netmon/production.py` validation with `NETMON_ENV=production` and `--check-production` CLI flag. It rejects demo/no-auth mode, public metrics, missing/weak/default passwords, missing/short `NETMON_SECRET_KEY`, missing/overbroad allowed-host or trusted-proxy settings, non-loopback bind behind a proxy, missing TLS/proxy configuration, and non-HTTPS production configs. Startup exits non-zero before capture if invalid.
- Added raw `--env-file` dotenv loading that preserves `$` in PBKDF2 hashes without shell expansion, plus tests for hash preservation.

### Deployment assets and secret hygiene

- Added `.env.production.example`, `docker-compose.prod.yml`, `deploy/nginx/wirepulse.conf`, and `deploy/Caddyfile`.
- Production compose uses raw `env_file`, loopback-only binding (`127.0.0.1:9000`) with host networking for capture, read-only rootfs, `cap_drop: ALL` + only `NET_RAW`/`NET_ADMIN`, `no-new-privileges`, tmpfs `/tmp`, named data volume and healthcheck.
- Updated `.dockerignore` to exclude `.env*`, `*.env`, config/cert/secret files, databases and session logs so production secrets cannot be baked into images. Verified the built image contains no `.env*` files.
- Nginx config provides TLS 1.2/1.3, HTTP→HTTPS redirect, per-IP rate limits (login/OIDC 10 req/min burst 5, general 20 req/s burst 60), SSE buffering disabled, upload cap, proxy header forwarding, and upstream `Server`/`Via`/`X-Powered-By` fingerprint hiding. Caddy config provides automatic HTTPS with equivalent streaming/body/header settings.
- Updated `docs/DEPLOYMENT.md`, `netmon.example.yaml`, `deploy/netmon.service` comments and README production pointers. Repo visibility remains private.

### Verification snapshot

- **275 tests passed, 5 opt-in external integration tests skipped by default**
- Coverage: **77.33%** (70% gate)
- Rust `cargo test --locked`: **10 passed**
- `ruff`, `compileall`, OpenAPI route check (106 routes), fuzz/soak smoke, `scripts/smoke_test.py`, `nginx -t` on generated TLS config, `docker compose -f docker-compose.prod.yml config` and production `--check-production` all passed.
- Live container check with Waitress + mounted updated source: `/healthz` 200, unknown Host 400, HTTP `/login` 308 → HTTPS, trusted-proxy HTTPS login 200, Secure/HttpOnly/SameSite cookie + HSTS present.
- Remaining production operations: actual DNS/TLS certificate issuance, host firewall rules and external IdP/storage/firewall integration validation are deployment-environment steps, not repository code gates.

---

## 18. Identity & RBAC Foundation

**Date:** 2026-12-24

**Scope:** Roadmap Phase 1 (`E1.1`–`E1.3` scoped tokens) — centralized RBAC and token governance.

### Implemented

- **Central permission catalog and system roles** (`netmon/roles.py`):
  - Default-deny permission map covering all 106 Flask routes with per-method permissions.
  - System roles: `owner`, `admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`.
  - Separation of duties: token issuing/revoking (`tokens:write`) is limited to owner/admin; `security_admin` has security operations without token issuing; `analyst` gets investigation/raw access without containment; `responder` adds `response:execute`; `viewer` is sanitized read-only; `auditor` gets audit read/verify/export + case/token metadata read; `integration` gets ingest + read-only telemetry.
- **Central authorization enforcement** (`netmon/web.py`):
  - Every authenticated/non-public request is checked against the endpoint/method permission map; unknown endpoints/methods fail closed.
  - Raw packet payloads are only returned to identities with `raw:read` (viewer/auditor/integration remain sanitized).
  - Demo mode uses viewer permissions; local no-auth mode retains admin behavior.
- **Scoped and expiring API tokens** (`netmon/auth.py`, `netmon/store.py`):
  - Optional `scopes` (validated subset of role permissions), optional `expires_in_days` (1–3650), expiry enforcement on every verification, and expired-token rejection/status.
  - SQLite migration adds `scopes`/`expires_at` token columns for existing databases; memory backend parity retained.
  - Token create/revoke API audit events; `GET /api/session` returns effective permissions for the current identity.
  - Token UI updated with all system roles, optional scopes and expiry, plus scopes/expires/expired status in the table.
- **Documentation:** `docs/DEPLOYMENT.md`, `docs/API.md`, `docs/openapi.yaml`, `README.md`, `TO_ENTERPRISE.md` progress, and `docs/security/THREAT_MODEL.md` §6/§11 updates.

### Verification

- New `tests/test_rbac.py` covers route/method permission coverage, role separation-of-duties invariants, role enforcement across representative endpoints, scoped token narrowing/rejection, expiry enforcement and API validation.
- **280 tests passed, 5 opt-in external integration tests skipped by default**
- Coverage: **77.40%** (70% gate)
- `ruff` and OpenAPI route coverage checks passed.
- Remaining Phase 1 work: admin-defined custom roles, token rotation/IP metadata, MFA/WebAuthn, SAML/SCIM, and server-side session revocation.

# WirePulse Threat Model v2

| Field | Value |
|---|---|
| Document ID | TM-002 |
| Version | 2.0 |
| Status | Draft for security/architecture review |
| Date | 2026-12-23 |
| Baseline | WirePulse v4.0.0, commit `10dec55` (internet-facing production hardening) + RBAC slice 2026-12-24 |
| Owner | Security Architecture / Platform Engineering (assign named owners in Phase 0) |
| Review cadence | Every major release, significant architecture change, or at least quarterly |
| Related documents | [`TO_ENTERPRISE.md`](../../TO_ENTERPRISE.md), [`docs/DEPLOYMENT.md`](../DEPLOYMENT.md), [`SECURITY.md`](../../SECURITY.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/adr/`](../adr/) |

> This threat model covers the current v4 single-node/edge-sensor architecture and identifies the
> security requirements that the enterprise roadmap must satisfy. It intentionally distinguishes
> **implemented controls** from **planned mitigations**. Roadmap references (for example `E1.4`,
> `E2.2`) point to [`TO_ENTERPRISE.md`](../../TO_ENTERPRISE.md).

---

## 1. Executive Summary

WirePulse is a high-value security system: it captures raw network traffic, may hold TLS keylogs
and cleartext credential findings, executes optional triage through external AI providers, and can
change host firewall state. A compromise can therefore expose network metadata and credentials,
silence detections, forge audit/case data, or disrupt connectivity.

The current baseline is substantially hardened for a **single-tenant, self-hosted, TLS-fronted
deployment**: PBKDF2/scrypt passwords, HMAC-signed Secure sessions, CSRF protection, per-IP login
throttling, OIDC with signature/claim validation, API tokens stored hashed, strict production
startup validation, trusted-proxy headers, host allowlisting, HTTPS enforcement, CSP/security
headers, admin/viewer separation, upload limits, tshark concurrency limits, dry-run firewall
response defaults, and hash-chained audit logging.

The largest remaining risks are **enterprise capability gaps rather than single-node auth defects**:

1. **Identity depth:** system RBAC, route-level permissions, scoped/expiring tokens and token audit
   are now implemented; MFA, SAML, SCIM, custom/tenant roles and session revocation remain
   (TM-IA-02, TM-IA-04, TM-IA-05, TM-IA-11).
2. **Frontend XSS/CSP weakness:** inline event handlers and `innerHTML` require `unsafe-inline`
   script attributes/styles; stored untrusted packet/alert/case content can become XSS if any sink
   is missed (TM-API-04, TM-IA-03, ADR-0013).
3. **Single-node durability and audit trust:** SQLite/local files/in-memory throttles; audit anchor
   writes are best-effort and can fail silently; no HA, DR, WORM storage, or legal hold
   (TM-DATA-01–06, ADR-0001/0002/0003/0012).
4. **Untrusted input and subprocess blast radius:** PCAP/archive/parser inputs and optional
   `tshark` subprocesses can trigger parser bugs or resource exhaustion; `tshark` has concurrency
   limits and per-call timeouts, but still needs hard CPU/memory/filesystem sandboxing
   (TM-PARSE-01–05).
5. **Outbound integration egress:** webhook/notification URLs, AI base URLs, OIDC discovery and
   storage backends can become SSRF or data-egress paths if misconfigured; AI prompts include
   metadata, not raw payloads, but still need tenant policy, redaction proof, quotas and
   human-in-the-loop rules (TM-INT-01–06, TM-RESP-04, ADR-0011).
6. **Fleet trust:** sensors authenticate with bearer keys hashed at the hub, but there is no mTLS,
   replay protection, enrollment/rotation, config management or signed update channel
   (TM-FLEET-01–05, ADR-0009).
7. **Supply chain and host privilege:** containers need raw sockets (`NET_RAW`/`NET_ADMIN`) and do
   not yet have signed images/provenance/SBOM enforcement, seccomp/AppArmor profiles, or pinned
   base-image digests (TM-OPS-01–04).
8. **Future multi-tenant risk:** multi-tenancy is not implemented yet. If added without a strict
   tenant key at every repository/cache/metrics/SSE/export boundary, it would create the highest
   severity cross-customer data leak risk (TM-TEN-01–04, ADR-0008).

**Security posture statement:** suitable for controlled production on networks the operator owns,
with TLS at a trusted reverse proxy and strict secrets management. **Not yet suitable as a
multi-tenant or regulated enterprise platform** until the P0 items in Section 7 are completed.

---

## 2. System Context and Data Flows

### 2.1 Components

| Component | Code / Asset | Security Role |
|---|---|---|
| Reverse proxy / edge | nginx or Caddy (`deploy/nginx/wirepulse.conf`, `deploy/Caddyfile`) | TLS termination, HTTP→HTTPS, rate limits, trusted-header injection, upstream fingerprint hiding |
| Web/API server | Flask app in `netmon/web.py` served by Waitress or Werkzeug (`netmon/cli.py`) | Authentication, RBAC, REST/SSE, streaming uploads, dashboard/static serving |
| Identity/auth layer | `netmon/auth.py`, `netmon/oidc.py`, `netmon/proxy.py` | Password/session/CSRF/token/OIDC verification, per-IP throttle, trusted proxy resolution |
| Production policy | `netmon/production.py`, `netmon/config.py` | Fail-closed config validation, environment and secret settings |
| Capture engine | `netmon/capture.py`, `netmon/streams.py`, `netmon/ring_capture.py`, Rust core/sensor | Scapy/dumpcap packet capture/replay, decoding, TCP stream reassembly, redaction, capture ring |
| Parser / workbench | `netmon/pcap_analyzer.py`, `netmon/dissect.py`, `netmon/display_filter.py`, `netmon/workbench.py`, `netmon/tshark_limit.py` | PCAP/PCAPNG parsing, tshark/Scapy PMDL, display filters, upload workbench, subprocess limiting |
| Detection engine | `netmon/detections.py`, `netmon/rules.py`, `netmon/baseline.py`, `netmon/fingerprint.py`, `netmon/threat_feeds.py`, `netmon/enrich.py` | Behavioral/rule detections, fingerprinting, baselines, threat intel, alerts |
| AI analyst | `netmon/ai.py`, `netmon/llm.py` | Metadata/redacted-finding summaries and chat with external or local LLM providers |
| Notification / response | `netmon/notify.py`, `netmon/respond.py`, `netmon/fleet.py` | Outbound alerts, webhook/firewall response, fleet heartbeat/agent |
| Persistence | `netmon/store.py`, `netmon/audit_log.py`, `netmon/storage_backends.py`, `netmon/jobs.py` | SQLite WAL history/tokens/audit, local report/PCAP files, optional ClickHouse/DuckDB/PostgreSQL mirrors |
| UI | `netmon/templates/*.html`, `netmon/static/app.js`, `netmon/static/packet_detail.js` | Browser SOC dashboard, packet workbench, topology, settings |
| Deployment | `Dockerfile`, `docker-compose.prod.yml`, `deploy/netmon.service`, `.env.production.example` | Host/container runtime, volumes, capabilities, config/secrets injection |

### 2.2 High-Level Data Flow

```text
                Internet / untrusted network
                          │
                    TLS (443) / 80->443
                          ▼
                ┌─────────────────────┐
                │ Reverse proxy       │  rate limits, Host/TLS headers
                │ nginx / Caddy       │  hides upstream Server
                └────────┬────────────┘
                         │ loopback HTTP + X-Forwarded-* (trusted peer)
                         ▼
        ┌──────────────────────────────────────┐
        │ Flask / Waitress (127.0.0.1:9000)    │
        │ proxy trust → Host allowlist → HTTPS │
        │ authn/authz → CSRF → API handlers    │
        └───────┬───────────────┬──────────────┘
                │               │
                │               ├──────────────► Outbound integrations
                │               │                (OIDC IdP, LLM, threat feeds,
                │               │                 webhooks, SMTP, storage, audit anchor)
                │               ▼
                │      ┌──────────────────────┐
                │      │ SQLite WAL + local   │◄── backups/volume (sensitive!)
                │      │ reports/PCAP/audit   │
                │      └──────────────────────┘
                ▼
   ┌───────────────────────────┐       ┌───────────────────────────┐
   │ Capture thread (raw sock) │──────►│ Detection / alert engine  │
   │ Scapy / dumpcap / sensor  │       │ AI / notify / event bus   │
   └─────────────┬─────────────┘       └─────────────┬─────────────┘
                 │ raw PCAP / packet metadata         │ SSE / REST
                 ▼                                    ▼
        Host NIC / tap / mirror               Browser SOC dashboard
        or uploaded PCAP/archive              (credentials via TLS/session)
```

### 2.3 Data Classification

| Data | Examples | Sensitivity | Notes |
|---|---|---|---|
| Raw packets / payloads | PCAP, workbench frames, HTTP/TLS decrypted content, credentials in cleartext | **Critical** | May contain PII, secrets, regulated data; redaction is not a substitute for access control |
| TLS keylogs / decrypted evidence | `SSLKEYLOGFILE`, `/api/tls/keylog`, decrypted streams | **Critical** | Ability to decrypt captured traffic; admin/raw-only today |
| Authentication secrets | Password hashes, session signing key, API token hashes, OIDC client state, sensor key hashes | **Critical** | Compromise enables full control or token forgery |
| Integration secrets | LLM API keys, webhook URLs/secrets, SMTP password, storage/IdP credentials, audit anchor secret | **Critical** | Must move to secret manager and never enter images/logs |
| Audit trail | Actor, role, action, target, IP, detail, hash chain/anchor | **High** | Integrity-critical; tamper evidence must survive host/DB compromise |
| Cases / evidence | Analyst notes, IOCs, exported STIX, report attachments | **High** | Contains investigation context and sensitive indicators |
| Alerts / telemetry metadata | IPs, domains, HTTP hosts/paths, DNS, flow stats, devices/MACs, user attribution | **High** | Privacy-sensitive even without payloads |
| Configuration / deployment | `netmon.yaml`, env file, allowed hosts, trusted proxies, rules | **High** | Misconfiguration can expose raw data or disable controls |
| Operational telemetry | Metrics, logs, health, sensor inventory | **Medium** | May reveal topology and incident activity; redact secrets |
| Public/demo | Bundled synthetic `samples/demo.pcap` | **Low** | Must never mix with real captures |

### 2.4 Actors

| Actor | Trust | Goals / Capabilities |
|---|---|---|
| Anonymous internet client | Untrusted | Probe login/API, exploit parser or auth flaws, DDoS, brute force |
| Authenticated viewer | Low trust | Read telemetry; attempts to exceed role via raw/export/search bugs |
| Authenticated admin/analyst | High trust, human risk | Full control; phishing/session theft/insider mistakes; approval separation needed |
| Compromised browser session | Untrusted after theft | Call APIs with victim cookie/CSRF; XSS persistence; exfiltrate data |
| Compromised or malicious edge sensor | Semi-trusted | Send heartbeats/alerts; spoof traffic data; replay; attempt hub access |
| Malicious uploader / PCAP provider | Untrusted input | Crafted PCAP/PCAPNG/ZIP/HTTP/rule/YAML to crash, exhaust resources, or exploit parsers |
| Local host user / root | High (assume trusted OS, but defend) | Read local files, alter DB/audit, inspect env, modify binaries/firewall |
| External IdP / metadata server | Configured dependency | Authenticate users; misconfiguration/compromise can grant access |
| LLM provider | External processor | Receives metadata summaries; prompt injection/deliberate exfil risk if prompts/tools expand |
| Notification/webhook/storage endpoints | External/configurable | Receive sensitive alert/case metadata; SSRF targets if URLs attacker-influenced |
| Supply-chain attacker | Untrusted upstream | Compromised dependency/image/action updates |
| Future tenant user (not yet implemented) | Untrusted relative to other tenants | Attempt cross-tenant read/write via any API, cache, metric, SSE, export, or job |

---

## 3. Trust Boundaries and Entry Points

### 3.1 Trust Boundaries

| ID | Boundary | Controls / Notes |
|---|---|---|
| TB-1 | Internet ↔ reverse proxy | TLS 1.2/1.3, HTTP→HTTPS, proxy rate limits, server fingerprint hiding; requires correct host firewall/DNS/cert config |
| TB-2 | Reverse proxy ↔ Flask/Waitress | Loopback bind, `NETMON_TRUSTED_PROXIES` peer validation, `NETMON_ALLOWED_HOSTS`, HTTPS enforcement; proxy must overwrite forwarded headers |
| TB-3 | HTTP request ↔ identity/authz | Session/CSRF, Basic/API token, OIDC, `admin`/`viewer`; future permission + tenant checks |
| TB-4 | Upload/API content ↔ parsers/subprocesses | Size/concurrency limits, redaction/validation, Scapy/Rust/tshark; future sandboxing/resource limits |
| TB-5 | Network NIC / tap ↔ capture process | Raw sockets/capabilities, BPF filter, bounded buffers, privilege separation; capture sees plaintext on monitored segment |
| TB-6 | App ↔ local storage/backups | Local DB/files, file permissions, volume mounts, optional encryption; future KMS/object storage/DB auth |
| TB-7 | App ↔ external integrations | Configured URLs/keys for IdP, LLM, feeds, webhooks, storage, audit anchor; egress controls/SSRF defense needed |
| TB-8 | Edge sensors ↔ central hub | Sensor key over HTTP(S) to public heartbeat path; future mTLS/enrollment/replay protection/config signing |
| TB-9 | Response engine ↔ host firewall/network | Admin action, dry-run default, IP validation/private/gateway protections, `NETMON_ALLOW_FIREWALL=1`; future approval/rollback |
| TB-10 | Container/systemd ↔ host kernel/OS | Capabilities `NET_RAW`/`NET_ADMIN`, read-only rootfs, read-only runtime hardening; host OS still trusted root |
| TB-11 | Tenant ↔ tenant (future) | Not yet isolated at data layer; must be enforced by schema, repository, cache/metrics, SSE, storage prefixes and tests |

### 3.2 Entry Points

| ID | Entry Point | Exposure | Notes |
|---|---|---|---|
| EP-1 | `POST /login`, `GET /login` | Public | Password/OIDC login, per-IP throttle; no MFA/SSO SAML yet |
| EP-2 | `GET /auth/oidc/login`, `/auth/oidc/callback` | Public | OIDC discovery/state/nonce/PKCE; public path bypasses auth middleware by design |
| EP-3 | `POST /api/fleet/heartbeat` | Public | Authenticated by sensor ID/key header; needs replay/mTLS hardening |
| EP-4 | `/healthz`, `/metrics` (optional public) | Public/optional | Health no secrets; metrics restricted unless explicitly public |
| EP-5 | All `/api/*` | Authenticated | Sessions/CSRF, Basic, tokens; viewer restrictions/raw path admin gates |
| EP-6 | `/api/events` SSE | Authenticated | Long-lived stream; proxy buffering off; per-user event filtering needed for tenant future |
| EP-7 | Uploads: `/api/pcap/analyze`, `/api/workbench/open`, `/api/tls/keylog` | Authenticated admin | 2 MB non-upload cap, `PCAP_MAX_UPLOAD_MB` upload cap; parser/subprocess risk |
| EP-8 | Packet/decode/tree/stream/export/search/report/recorder endpoints | Authenticated admin/raw | Viewer/demo redaction; raw data sensitivity |
| EP-9 | Rule/YAML/JSON import and config edits | Admin | YAML parser/validation; secrets in settings; audit |
| EP-10 | Response block/unblock and firewall execution | Admin | IP validation, permission/firewall env guard, dry-run default |
| EP-11 | Webhooks/notifications and AI chat/analyze | Admin-initiated/background | Outbound HTTP; potential SSRF/data egress |
| EP-12 | Config files/env/Docker args/systemd | Host admin | Secrets/limits; `.dockerignore`; file permissions |
| EP-13 | SQLite DB/reports/PCAP/evidence/audit DB/anchor files | Local filesystem/volume | Backup/restore sensitivity; tamper risk if host compromised |
| EP-14 | Rust sensor live capture/BPF/subprocess | Host/root/cap | AF_PACKET/BPF/tcpdump; privilege and malformed-input handling |
| EP-15 | Threat intel updates/remote download | Outbound | TLS trust, integrity/poisoning risk; `--update-intel` operator action |

---

## 4. Assumptions, Dependencies, and Out of Scope

### 4.1 Security Assumptions

- The host OS, kernel, container runtime, reverse proxy and TLS certificate chain are patched and administered by competent operators.
- Production deployments terminate TLS at a trusted proxy or use native TLS, bind the app to loopback, and set an explicit host allowlist/trusted proxy list.
- Secrets are injected from a protected environment/secret manager, not committed to git or baked into images; backups are treated as sensitive data.
- Clocks are synchronized (TLS, OIDC, session expiry, audit timestamps, sensor freshness depend on sane time).
- Operators have legal authorization to monitor the networks in scope.
- Firewall response is only enabled where the operator explicitly grants network admin privileges and accepts the operational risk; dry-run is default.
- Outbound endpoints are configured by trusted admins; if an admin is compromised, outbound SSRF/exfil must still be constrained by network egress policy.
- No untrusted third-party plugins execute in-process yet; future plugin design must preserve this trust boundary (ADR-0010).

### 4.2 Out of Scope

- Physical access, hardware/firmware implants, hypervisor escapes, or a fully compromised root account/host kernel (residual risk from host compromise is documented, and defense-in-depth is still recommended).
- Compromise of the external IdP's root signing keys or the operator's DNS/CA infrastructure.
- Transit ISP-level volumetric DDoS; mitigated at provider/edge infrastructure, not by the Python app alone.
- Security of the external AI provider's internal systems; handled by contract/provider review.
- Network monitoring authorization/legal compliance itself; see `SECURITY.md`.
- Future multi-tenant implementation is not present yet; this document captures requirements/risks for when it is built (Section 6.9).

---

## 5. Current Security Controls (v4 Baseline)

| Domain | Implemented Controls | Gaps / Owner Notes |
|---|---|---|
| Authentication | PBKDF2/scrypt passwords, HMAC-signed `HttpOnly; Secure; SameSite=Lax` session cookies, CSRF token on cookie mutations, login lockout `429`/`Retry-After`, API tokens stored SHA-256 hashed, OIDC PKCE/state/nonce/JWKS/iss/aud/exp validation | No MFA/WebAuthn, SAML, SCIM, session revocation list; throttle is in-memory/per-IP; OIDC group mapping limited |
| Authorization | Central default-deny permission catalog and endpoint/method map (`netmon/roles.py`); system roles owner/admin/security_admin/analyst/responder/viewer/auditor/integration; scoped + expiring API tokens with create/revoke audit; viewer/analyst raw separation; demo blocks writes/raw | No admin-defined custom roles, token rotation/IP history, MFA step-up, tenant scoping, or response approval workflow yet |
| Edge/transport | `NETMON_ENV=production` fail-closed validator, HTTPS enforcement (308/403), allowed hosts, trusted proxy resolution (ignores untrusted XFF/XFP), Secure cookies/HSTS, CSP/frame/nosniff/referrer/COOP/CORP/Permissions-Policy, proxy hides Server/Via | CSP still needs `unsafe-inline` for script attributes/styles; app-level global rate limit absent (proxy only); native TLS uses Werkzeug server |
| Input/upload/parser | Request body caps (`MAX_CONTENT_LENGTH`, 2 MB non-upload), JSON object checks, integer bounds, archive/PCAP limits in pipeline, tshark concurrency semaphore + per-call timeouts in current call sites, argv-only subprocesses | No per-process CPU/memory/filesystem/seccomp sandbox for tshark/parsers; archive bomb tests/limits need proof; Rust/Python parser fuzzing is partial |
| Data/redaction | Viewer/demo strips payload/hex dump; admin-only raw endpoints; credential/secret redaction in secrets audit and Rust sensor previews/query paths; viewer raw path gates; `.dockerignore` excludes env/keys/certs/databases/session logs | Local DB/files/backups not encrypted by default; retention/legal hold/WORM not complete; redaction tests need expansion |
| Audit | SHA-256 hash chain over append-only audit DB; optional local anchor file and signed remote anchor POST; verify endpoint | Anchor write failures are swallowed/best-effort; anchor file on same host; no WORM storage or independent checkpoint/monitoring |
| Response | Dry-run default, explicit `NETMON_ALLOW_FIREWALL=1`, IP validation, loopback/unspecified/multicast/link-local/RFC1918/gateway/own-IP protections, argv-only `iptables`/`nft`, idempotent rules, verified unblock, audit | No two-person approval, cloud/EDR adapters, drift reconciliation, or blast-radius policy beyond single IP; admin can block accidentally |
| AI/notifications | API/LLM keys kept in memory where UI-entered; metadata/redacted findings only; notification queue bounded/cooldown; no raw PCAP sent to AI | SSRF URL controls, prompt injection handling, per-tenant policy, cost/token quotas, egress allowlist, provider audit trails incomplete |
| Fleet | Per-sensor keys stored hashed at hub; HMAC-style key comparison; heartbeat freshness/status; alert merge bounded; 2 MB body cap | Bearer key replay, no mTLS/enrollment/rotation/signed config/update, sensor-supplied alert validation/rate limits limited |
| Deployment/supply chain | Hardened prod compose (loopback bind, read-only rootfs, cap drop/add, no-new-privileges, tmpfs, named volume), systemd dedicated user/caps, prod validator, CI lint/tests/CodeQL/security/SBOM/Docker, `.dockerignore` secret exclusions | No signed images/SLSA/SBOM enforcement in release gate, base image not digest-pinned, no seccomp/AppArmor profile; optional tshark/rust/system deps need pinned updates |
| Operations | Health endpoint, Prometheus metrics, rotating logs, backup/troubleshooting docs; CI coverage gate | No OTel/traces, SLO burn alerts, runbooks for DR/failover, on-call, or chaos tests; no HA/DR |

---

## 6. STRIDE Threat Analysis

**Rating key:** Critical = compromise/leak/regulatory event; High = significant unauthorized access/disruption/data exposure; Medium = limited impact requiring preconditions; Low = minimal impact. Ratings are **residual** after current controls.

### 6.1 Identity, Authentication, Sessions, Authorization (TB-3, TB-11)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-IA-01 | Spoofing | Password brute force / credential stuffing against `/login` or Basic auth from distributed bots | PBKDF2 hashes, per-IP lockout, proxy rate limits | **High** | MFA/WebAuthn, IdP federation, breached-password checks where possible, distributed rate limits/WAF, per-account alerts (E1.4, E1.6/7) |
| TM-IA-02 | Elevation | Admin account compromise or insider misuse: admin/owner can change rules, tokens, raw data, AI config and firewall actions; security_admin cannot issue tokens but still broad | Strong auth baseline, audit chain, system RBAC separation of duties (token issuing vs security ops), scoped tokens | **High** | Approval workflow for response/config, MFA step-up, custom role tuning, alerting on sensitive actions (E1.3/4, E5.2) |
| TM-IA-03 | Spoofing / Elevation | Stolen session cookie or XSS lets attacker act as admin; inline handlers/`innerHTML` widen XSS risk | HttpOnly/SameSite/Secure cookies, CSRF token, CSP (partial), Origin checks | **High** | Strict CSP without `unsafe-inline`, Trusted Types/safe DOM rendering, session revocation/device list, re-auth for high-risk actions (E1.5, E6.7, E10.1/2) |
| TM-IA-04 | Spoofing | Phishing/IdP session without MFA; OIDC admin group misconfiguration grants admin | OIDC strict signature/iss/aud/nonce/exp; unset admin group defaults viewer | **Medium** | MFA/step-up, SAML/OIDC role mapping review UI, SCIM deprovisioning, explicit admin group allowlist + startup validation (E1.4/6/7/8) |
| TM-IA-05 | Tampering / Elevation | Over-privileged or leaked API token; viewer token abused via missed route | Hashed storage, role + scope permission map, expiry/rejection, central route/method matrix tests, token create/revoke audit | **Medium** | Token rotation flow, last-used IP/device display, automated expiry notifications, custom scope review (E1.3, E8.4) |
| TM-IA-06 | Info disclosure | Viewer/demo bypasses via export/search/stream/tree endpoints leaks raw payloads or credentials | Central `raw:read`/case/audit permission gates; `_public_packet` strips payload/hex unless `raw:read`; explicit route/method coverage tests | **Medium** | Tenant scoping, automated redaction matrix tests across all roles, ongoing route classification review (E1.12, E11.4) |
| TM-IA-07 | Spoofing | Host header poisoning/DNS rebinding tricks app into accepting cross-origin/forged Host requests | `NETMON_ALLOWED_HOSTS` enforced; prod fails if empty; loopback health only for loopback peer; Origin check | **Medium** | Keep allowlist mandatory; add security regression tests for every host/proxy mode; WAF/Host checks at edge (E11.4) |
| TM-IA-08 | Spoofing | Forged `X-Forwarded-For`/`X-Forwarded-Proto` poisons audit IPs, bypasses HTTPS or evades IP throttle | Headers trusted only from configured proxy peers, right-to-left chain parsing, broad ranges rejected, Waitress preserves headers for app policy | **Medium** | Proxy templates/tests, deployment lint, monitor for proxy config drift; avoid exposing app port; periodic audit IP validation (E8, E11) |
| TM-IA-09 | Denial | Attacker triggers per-IP lockout on a known victim IP (login DoS) | Throttle scoped to real client IP behind trusted proxy | **Medium** | Adaptive/delayed rate limits, account-based escalation, CAPTCHA/IdP lockout, monitoring/alerts (E1.4, E8.4) |
| TM-IA-10 | Repudiation | Shared admin credentials/action performed via shared Basic/token cannot be attributed to a person | Audit actor/IP/role; per-token labels; session user; audit chain | **Medium** | Per-user accounts via SSO, disallow shared accounts in guidance, immutable audit export, admin action approval (E1, E5.2, E6.9) |
| TM-IA-11 | Tampering | Session token remains valid after logout/password change/role revocation (stateless HMAC cookie) | Expiry claim, HMAC signature, `NETMON_SECRET_KEY` rotation invalidates all | **Medium** | Server-side session registry/revocation, revoke on role/password/IdP change, idle timeout (E1.5) |
| TM-IA-12 | Elevation | OIDC/SAML callback/open redirect or token confusion | Strict `_safe_next` relative paths, PKCE/state/nonce/JWKS/claims | **Low** | Re-review with SAML/SCIM, add contract tests and IdP-initiated/unsolicited response tests (E1.6/7/8, E11.4) |

### 6.2 Web, API, Browser, and Frontend (TB-1/TB-2/TB-3)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-API-01 | Elevation | New/missed API route lacks auth or role/path check, exposing raw packets/settings | Global `before_request` auth plus path-prefix raw/admin checks, OpenAPI route coverage check | **Medium** | Central permission decorator/middleware for every route; route-to-permission matrix test fails on new routes (E1.2, E11.4) |
| TM-API-02 | Tampering | Stored XSS via alert/case/rule/notes/packet metadata rendered through `innerHTML`/HTML report templates | HTML escaping in server templates; CSP restricted except inline attributes/style; some renderers escape | **High** | Remove inline handlers/unsafe JS, sanitize/avoid `innerHTML`, Trusted Types, XSS regression tests (E6.7, E10.1/2) |
| TM-API-03 | Tampering | CSRF on session-authenticated mutation (e.g., token creation, rules, firewall block) | CSRF token required for cookie sessions, Origin block for non-GET, SameSite=Lax | **Low–Medium** | Keep route CSRF tests; review Basic authentication CSRF/browser behavior; session revocation (E1.5, E11.4) |
| TM-API-04 | Tampering | Open redirect/response splitting/header injection through `next`, Host, or unvalidated fields | `_safe_next` rejects protocol-relative/backslash; Flask header encoding; host allowlist | **Low** | Keep fuzz/property tests; validate proxy-generated redirects/headers (E11.3) |
| TM-API-05 | Info disclosure | Error/stack traces, metrics or admin responses leak secrets/internal topology | Mostly generic JSON errors; metrics auth; sensitive values stripped from public packets; no debug in prod | **Medium** | Structured error handling/redaction, log review, proxy hiding Server/Via, diagnostic bundle redaction (E8.1/8, E6.6) |
| TM-API-06 | Elevation | Mass assignment/JSON type confusion/injection in API payloads or rule import | Dict checks, rule validation, parameterized SQL, YAML safe loading policy | **Medium** | Schema validation from OpenAPI, strict allowlists per endpoint, fuzz/property tests for parsers/API (E9.1, E11.3) |
| TM-API-07 | Denial | Unbounded query/export/search/SSE connections or huge JSON cause CPU/memory exhaustion | Pagination/result caps in endpoints, upload/body limits, proxy rate limits, thread count 8 | **Medium** | App-level quotas/rate limits, async exports, per-tenant connection/query budgets, load tests (E2, E8, E11.6) |
| TM-API-08 | Info disclosure | Static/file download path traversal or unauthorized evidence/report access | Flask static only, generated IDs/filename guards? Viewer raw path blocks | **Medium** | Permission checks on every export/download, object-store signed URLs with tenant/expiry, path traversal tests (E1.2/12, E2.5, E11.4) |
| TM-API-09 | Denial | Public `/api/fleet/heartbeat` and `/login` endpoints flooded | Proxy rate limits, login throttle, 2 MB body cap | **Medium** | Edge WAF/rate limits, per-endpoint quotas, sensor auth/mTLS, load shedding/queueing (E3, E6.6, E8) |

### 6.3 Packet Ingestion, Upload, Parsers, and Subprocesses (TB-4, TB-5)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-PARSE-01 | Tampering / Elevation | Malformed PCAP/PCAPNG/HTTP/TLS/HTTP2/archive triggers memory corruption/RCE in Python/Rust/Scapy/tshark | Rust/Python limits, upload caps, tests/no known RCE | **High** | Continuous fuzzing/property tests, sanitizer builds, parser hardening, tshark sandbox (timeout/mem/CPU/seccomp/read-only tmp), dependency CVE patches (E3.8, E6.1/6, E11.3) |
| TM-PARSE-02 | Denial | Upload/decompression bomb expands huge archive/PCAP in memory/disk | Body size cap (`PCAP_MAX_UPLOAD_MB`), tshark concurrency semaphore, workbench limits | **High** | Streaming/decompression limits, quotas, disk/memory/process rlimits, expiry cleanup, test archive bombs (E2.5, E6.6, E11.3) |
| TM-PARSE-03 | Denial / Elevation | `tshark` subprocess spawned unbounded or with attacker-influenced args/config/plugins | argv-only execution, global `TSHARK_SEM` cap 4, per-call timeouts at current call sites, fixed command construction | **Medium–High** | Per-process timeout/address-space/CPU limits, isolated user/namespace/read-only temp, disable user prefs/plugins, queue/degrade (E6.6, E8, E11) |
| TM-PARSE-04 | Info disclosure | Raw payloads/credentials leak through decode/tree/stream/export/search/report endpoints or logs | Viewer/demo scrub, admin raw gate, secret redaction helpers, `REDACTED` previews | **Medium** | Expand redaction tests/patterns, permission/tenant checks, avoid logging payloads, encrypted evidence storage (E6.9/10, E11.3) |
| TM-PARSE-05 | Info disclosure | TLS keylog accidentally exposed/downloaded; keylog file readable by host users | Admin/raw endpoint gating, file path config, endpoint ACL | **High** | Encrypt keylogs at rest, dedicated secret store, strict file perms, access audit, automatic expiry (E2.5/8, E1.2, ADR-0003) |
| TM-PARSE-06 | Tampering | Malicious custom rule/YAML/JSON import causes code execution or logic bypass | YAML safe loader/validation, rule schema validation, admin-only import | **Medium** | Strict schema, regex/ReDoS limits, no unsafe YAML tags, import sandbox/timeouts, fuzz rules (E4.3, E6.6) |
| TM-PARSE-07 | Elevation | Capture process/raw socket compromise via crafted packet parser bug gives network/admin capabilities | Rust parser MVP, capabilities limited, container caps drop all/add NET_RAW/NET_ADMIN | **High** | Separate sensor process/user, seccomp/AppArmor, privilege drop after socket setup, minimize NET_ADMIN, host hardening (E3.8, E6.6/7, E7.8) |
| TM-PARSE-08 | Denial | Capture/traffic burst overwhelms memory/API/AI/notification queues | Bounded deques, packet ring caps, notification queue 1000, AI worker cadence, tshark semaphore | **Medium** | Explicit backpressure/loss counters, persistent queue/DLQ, resource quotas, load/soak/chaos tests (E3.6/7, E8.7, E11.6) |

### 6.4 Local Storage, Audit, Privacy, and Backups (TB-6)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-DATA-01 | Info disclosure | Host/volume/backup theft reveals raw PCAPs, DB alerts/cases, TLS keylogs, secrets | File permissions/volume perms, production compose, `.dockerignore`, docs to restrict config/backups | **High** | Encryption at rest/KMS, separate evidence/object store, encrypted backups, secret manager (E2.4/5/8, E6.4) |
| TM-DATA-02 | Tampering / Repudiation | Attacker/insider edits or deletes SQLite audit DB and recomputes hash chain | Append-only chain + local anchor file + optional signed remote anchor POST | **High** | External WORM/object-lock append-only sink, signed periodic checkpoints, independent verifier, alert on anchor failure (E2.11, ADR-0012) |
| TM-DATA-03 | Tampering | Audit anchor write failures are swallowed `except Exception: pass`; stale/absent anchor may go unnoticed | Anchor optional; verify endpoint checks local anchor if present | **High** | Fail/inhibit on anchor outage, spool/retry with alerting, health/SLO metric for anchor lag, WORM external anchor (E2.11, E8.4) |
| TM-DATA-04 | Tampering / Denial | Single SQLite DB corruption/disk loss causes loss of alerts/cases/audit/config; no HA/DR | SQLite WAL, backup docs, TTL retention; no replication | **High** | PostgreSQL HA + PITR, object storage versioning, tested restore/DR drill, RPO/RTO (E2.2/5/9, E7.6) |
| TM-DATA-05 | Info disclosure | Sensitive exports/reports/evidence/backups shared insecurely (unencrypted, excessive retention, wrong recipients) | TTL reports, admin-only exports, viewer blocks, docs recommend restricting backups | **Medium** | Signed expiring download URLs, encryption, legal hold/retention, data classification and DLP guidance (E2.5/10, E6.9/10) |
| TM-DATA-06 | Repudiation / Compliance | Data retention/purge cannot prove deletion or legal hold compliance | Retention days/TTL cleanup; no legal hold/export/deletion proof | **Medium** | Retention policies per tenant, legal hold, purge audit jobs/receipts (E2.10, E6.9/10) |
| TM-DATA-07 | Info disclosure | Secrets leak into logs/diagnostic bundles/config files/images | `.dockerignore`, server strips X-Powered-By, UI AI keys in RAM, env files mode docs | **Medium** | Secret manager, redaction in structured logs/error handlers, diagnostic bundle sanitizer, CI secret scanning (E6.1/4, E8.8) |
| TM-DATA-08 | Tampering | Partial/inconsistent writes or concurrent jobs corrupt state under load/multi-worker | SQLite WAL/transactions, locks; single-process assumption | **Medium** | DB transactions/constraints, idempotent workers, shared locks/queue, migration tests (E2.1/2/7, E3.1) |

### 6.5 Outbound Integrations, AI, and Notifications (TB-7)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-INT-01 | Info disclosure | Sensitive metadata/domains/IPs/paths or secrets sent to external LLM provider or logged by provider | Metadata/redacted findings only; API keys in memory where UI-entered; provider timeout configurable | **High** | Data classification/redaction proof, per-tenant provider policy, local-only mode, explicit consent/egress rules, audit/quota (E5.9, ADR-0011) |
| TM-INT-02 | Tampering | Prompt injection via packet metadata/alert fields causes AI to follow attacker instructions or exfiltrate context; future playbooks could execute AI output | AI output currently advisory UI; no autonomous execution; structured prompts | **Medium–High** | Treat packet fields as untrusted, delimit/escape, no tool execution from model, human approval for response, prompt-injection eval corpus (E5.9/10, E11.3) |
| TM-INT-03 | Info disclosure | SSRF via configured LLM base URL, OIDC issuer, webhook URL, notification endpoint, threat feed, storage backend, audit anchor URL (cloud metadata/localhost/internal admin) | URLs configured by trusted admins; OIDC enforces HTTPS; webhooks allow http/https | **High** | URL allowlist/scheme enforcement, deny private/link-local by default, egress proxy/DNS pinning, admin-only settings + audit, test SSRF (E5.8, E6.4/6, E6.9) |
| TM-INT-04 | Tampering / Info disclosure | Malicious/compromised threat feed or MITM injects false IOCs/blocklist entries | Feeds HTTPS/configurable, local blocklist directory; no signature/provenance validation | **Medium** | Pinned HTTPS, checksums/signatures, ETag/rollback, provenance/confidence/TTL, reviewable feed changes (E4.7, E6.5) |
| TM-INT-05 | Denial / Info disclosure | Notification flood or retry storm; webhook secret leakage; mail relay abuse | Bounded queue 1000, cooldown, per-channel config, min severity | **Medium** | Durable queue/DLQ/backoff, per-tenant rate limits, secret rotation, egress allowlist, delivery audit (E5.8, E2.7, E6.5) |
| TM-INT-06 | Info disclosure | OIDC client secret / LLM key / SMTP password / storage DSN leaked through config/env/logs/backups | Config file 600 guidance, `.dockerignore`, prod validator rejects missing secrets, memory-only UI keys claimed | **Medium** | Secret manager/Vault integration, rotation, restricted env, redaction tests, never expose via config API (E6.4, E1.11, E6.9) |
| TM-INT-07 | Tampering | Optional external telemetry/storage backend compromised allows interception or injection | Optional/off unless configured; env credentials | **Medium** | TLS/mTLS, least-privilege DB users, network segmentation, secret manager, audit retry/failure (E2.2–8, E6.5) |
| TM-INT-08 | Elevation | Optional eBPF/bpftrace runner executes privileged/unsafe commands from config | Opt-in capability probe/runner, admin-only, local scripts | **Medium** | Fixed audited scripts, no user-supplied code, capabilities separation, seccomp/allowlist (E3.8, E6.6) |

### 6.6 Fleet Sensors and Distributed Edge (TB-8)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-FLEET-01 | Spoofing | Stolen/replayed sensor ID/key posts heartbeats and forged alerts into SOC | Per-sensor random key hashed at hub, body cap, heartbeat status/age | **High** | Per-sensor mTLS/certs, rotation/revocation, timestamp/nonce anti-replay, rate limits, signed event batches (E3.4/5/7, ADR-0009) |
| TM-FLEET-02 | Tampering | Malicious/compromised sensor injects malformed/large alert payloads or pollutes dashboards/block decisions | Forwarded alert list capped (`[:50]`), dict check, body cap; merged into hub alerts | **High** | Strict sensor schema/validation, tenant/site scoping, sensor trust score, event signing, ingest queue/DLQ (E3.5/7, E4.3) |
| TM-FLEET-03 | Info disclosure | Sensor→hub traffic over HTTP or misconfigured hub URL leaks sensor key/alerts | Configured hub URL; docs should require HTTPS; key header | **Medium** | Enforce HTTPS/mTLS in sensor config, certificate validation/pinning, no key in URL/logs (E3.4/7, E6.5) |
| TM-FLEET-04 | Tampering | No remote config signed update path; compromised update pushes malicious config/binary | No update mechanism yet (gap) | **Medium–High** | Signed config bundles, staged rollout/health checks/rollback, package signing, reproducible sensor builds (E3.5, E6.2) |
| TM-FLEET-05 | Denial | Hub outage/network partition loses sensor telemetry silently or unbounded local disk growth | Hub status stale, simple retry loop; no durable spool/backpressure | **Medium** | Disk-backed bounded ring with loss accounting, backoff, replay/idempotency, alert on dropped events (E3.6/7) |

### 6.7 Response and Containment (TB-9)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-RESP-01 | Tampering | Admin mistake or compromised admin blocks critical infrastructure/gateway/private range, causing outage | Dry-run default (`record`), `NETMON_ALLOW_FIREWALL=1` required, loopback/own-IP/gateway/RFC1918 guards, IP validation, TTL | **High** | Two-person/role approval, blast-radius allow/deny policy, maintenance windows, rollback/drift reconcile, monitoring/alerts (E5.1/2/4) |
| TM-RESP-02 | Elevation | Command injection through IP/interface arguments to firewall/webhook adapter | `ipaddress` validation, argv list (no shell), fixed chain names | **Medium** | Keep argv-only in all cloud/firewall adapters, fuzz target parsing, code review (E5.3, E11.3) |
| TM-RESP-03 | Repudiation / Tampering | Firewall block exists but hub state is lost or unblock fails leaving persistent host rules | Block state persisted, verified unblock, fail-closed unblock error when firewall disabled | **Medium** | Desired-state reconciliation/periodic drift check, rollback on failure/TTL, audit approval/result (E5.1/4) |
| TM-RESP-04 | Info disclosure | Response webhook URL/secret misused for SSRF or leaks alert/case details | Admin-only config, HMAC-signed payload, timeout | **Medium** | URL allowlist/egress policy, secret manager, redact payload fields, retry/audit (E5.3/8, E6.5) |

### 6.8 Supply Chain, Deployment, and Operations (TB-10)

| ID | STRIDE | Threat / Scenario | Current Controls | Residual | Required Mitigation (Roadmap) |
|---|---|---|---|---|---|
| TM-OPS-01 | Tampering | Compromised dependency/container image or GitHub Action introduces backdoor; no release signature verification | CI lint/tests/pip-audit/CodeQL/GitGuardian/SBOM job, requirements.lock, `.dockerignore` | **High** | Pin base image digest, signed images/provenance (cosign/SLSA), SBOM attestation/verification policy, dependency allowlist, protected release pipeline (E6.1/2/3) |
| TM-OPS-02 | Elevation | Host/container compromise or malicious container escapes via raw/admin capabilities/kernel exploit | Prod compose read-only rootfs, cap_drop ALL, only NET_RAW/NET_ADMIN, no-new-privileges, tmpfs; systemd user/ambient caps; host patching assumption | **Medium–High** | seccomp/AppArmor, non-root/drop privileges after socket open, NetworkPolicy/K8s PodSecurity, minimal host services, runtime threat detection (E3.8, E6.6/7, E7.1/8) |
| TM-OPS-03 | Info disclosure / Tampering | Operator misconfiguration exposes port 9000, disables auth/TLS, uses weak/default password, or trusts broad proxy ranges | Production validator rejects unsafe settings, HTTPS enforcement/host allowlist, default loopback bind, `--check-production`, compose prod healthcheck | **Medium** | Config policy-as-code/deployment lint, secret manager, WAF/CDN, penetration test, automated post-deploy checks (E0.2, E6.9, E7.9) |
| TM-OPS-04 | Tampering | CI/CD pipeline or artifact registry compromise, secrets exfiltrated via Actions | GitHub-hosted CI, minimal repo secrets, CodeQL/security jobs | **Medium** | Least-privilege workflow tokens, OIDC federation, environment protection/approvals, signed commits/tags, artifact attestations (E6.1/2) |
| TM-OPS-05 | Denial | Resource exhaustion/disk full/queue growth/High CPU from capture, uploads, AI or queries takes service down | Bounded queues/deques, upload caps, proxy/API limits, Waitress threads, healthcheck | **Medium** | HA replicas, autoscaling/quotas, DB/queue capacity, synthetic probes/SLO alerts, chaos tests (E3, E8, E11.7) |
| TM-OPS-06 | Repudiation / Tampering | Host time skew/manipulation invalidates OIDC/session expiry, log ordering, audit timestamps | System time dependency; TLS/OIDC checks | **Low–Medium** | NTP/chrony monitoring, monotonic/UTC policy, time-skew alerts, external timestamping for audit (E8.4, E2.11) |
| TM-OPS-07 | Denial / Compliance | Backup/restore or migration failure causes data loss or long outage during upgrade | Backup docs; no automated restore test/point-in-time recovery | **High** | Automated backups/PITR, restore tests, migration/rollback compatibility matrix, DR game days (E2.9, E7.5/6, E11.8) |
| TM-OPS-08 | Tampering | Malicious admin or compromised deployment modifies `/app` code/config or injects a malicious sensor binary | Read-only rootfs in prod compose, image rebuild, signed release future | **Medium** | Image signing/admission control, read-only filesystem, integrity monitoring, config drift detection (E6.2, E7.9) |

### 6.9 Future Multi-Tenant Threats (TB-11 — Design Requirements, Not Yet Implemented)

| ID | STRIDE | Threat / Scenario | Requirement (Roadmap) |
|---|---|---|---|
| TM-TEN-01 | Info disclosure | Cross-tenant leak via any list/search/export/stream/audit/case route or SQL query missing tenant filter | Tenant ID in every table/row, repository-level mandatory filter, RLS as defense-in-depth, exhaustive isolation tests (E1.10/12, E2.2, E11.4) |
| TM-TEN-02 | Info disclosure | Cross-tenant leak through SSE subscriptions, WebSocket/events, metrics labels, caches, job queues, AI prompts, notifications or object storage keys | Tenant-scoped event bus, metrics labels/cardinality, cache keys, queue messages, AI context, object prefixes/signed URLs, notification routing (E1.11/12, E2.4/5/7, E3.2) |
| TM-TEN-03 | Elevation | Tenant admin creates roles/tokens/rules/config affecting another tenant or global scheduler/audit anchor | Tenant-scoped admin roles, platform-admin separation, authorization on parent objects, immutable platform audit (E1.1–13, E5.2) |
| TM-TEN-04 | Denial | Noisy tenant consumes all capture/worker/AI/storage resources, starving others | Per-tenant quotas, rate limits, queue fairness, storage/retention quotas, noisy-neighbor tests (E1.11, E2.7, E3.7, E8.7) |

---

## 7. Top Residual Risks and Required Priority

| Rank | Risk | Residual | Why It Matters | Must Complete |
|---|---|---|---|---|
| 1 | No granular RBAC/MFA/SAML/SCIM/session revocation | **High** | Enterprise access control and audit attribution fail review | E1.1–E1.9, E1.5 |
| 2 | Stored XSS/weak CSP due to inline JS/innerHTML | **High** | Admin session compromise exposes all raw captures and response actions | E6.7, E10.1–10.2 |
| 3 | Audit anchor best-effort/local; no WORM | **High** | Repudiation/tamper evidence can be destroyed with DB/host | E2.11, ADR-0012, E8.4 |
| 4 | Single-node SQLite/local storage/backups; no HA/DR | **High** | Data loss/outage and no enterprise RPO/RTO | E2.1–E2.11, E3.1–E3.7, E7.* |
| 5 | Untrusted parser/tshark/upload resource sandboxing | **High** | RCE/DoS from crafted captures or API floods | E6.6, E11.3, E3.8 |
| 6 | AI/outbound integration SSRF and egress governance | **High** | Internal metadata exposure and sensitive telemetry egress | E5.9, E6.4/6, ADR-0011 |
| 7 | Fleet sensor replay/mTLS/config/update gaps | **High** | Forged alerts, loss of trust in distributed telemetry | E3.4–E3.7, ADR-0009 |
| 8 | Supply chain unsigned/unpinned images and dependencies | **High** | Compromised release enters customer environments | E6.1–E6.3, E7.* |
| 9 | Response actions lack approval/rollback/drift reconciliation | **High** | Wrong firewall action can cause outage; persistent rules risk | E5.1–E5.4 |
| 10 | No multi-tenant isolation (future) | **Critical if added** | Cross-customer breach is unacceptable | E1.10–E1.13, ADR-0008, E11.4 |

---

## 8. Security Requirements and Verification Plan

### 8.1 Authentication/Authorization Requirements

- [ ] Every Flask route maps to an explicit permission and is tested against every role/token scope; unknown/new routes fail closed in CI (E1.2, E11.4).
- [ ] MFA/WebAuthn available for all admin roles and required for sensitive actions; recovery and admin reset audited (E1.4).
- [ ] SAML 2.0 + OIDC + SCIM 2.0 tested against mock and real staging IdPs; deprovisioning revokes sessions immediately; role mapping validated (E1.5–8).
- [ ] Session revocation works across all app replicas; logout/password/role change invalidates sessions; idle/absolute expiry configured (E1.5, E3.2).
- [ ] API tokens support scope/expiry/rotation and last-used visibility; no shared admin credentials recommended/required (E1.3, E6.9).

### 8.2 Data/Security Requirements

- [ ] Raw payloads/keylogs/evidence encrypted at rest and in backups; access permission/tenant tested; retention/legal hold/purge audited (E2.5/8/10, E6.10).
- [ ] Audit events stream to independent WORM storage with signed checkpoints; anchor failures alert and do not fail open silently; verification exposed (E2.11, E8.4).
- [ ] PostgreSQL/ClickHouse/object storage/Redis authenticated over TLS, least-privilege roles, no local default credentials; secrets from manager (E2.*, E6.4/5).
- [ ] Backup/restore/DR tested at target RPO/RTO with checksum/chain verification (E2.9, E7.6, E13.2).

### 8.3 Application/Parser Requirements

- [ ] CSP removes `unsafe-inline` for scripts; XSS corpus and Trusted Types/sanitizer policy; E2E covers stored payload in alerts/cases/packets (E6.7, E10.1/2, E11.5).
- [ ] `tshark`/parser workers run in bounded sandbox: timeout, memory/CPU/disk caps, isolated temp, no user preferences/plugins, queue/degrade; resource tests prove behavior under bombs/floods (E6.6, E11.3, E11.7).
- [ ] Fuzz/mutation tests for PCAP/PCAPNG/ZIP/HTTP/TLS/JSON/YAML/Rust sensors run continuously with corpus regression (E11.3).
- [ ] SSRF/egress policy for all outbound URLs with allowlist/private-range blocking and tests (E6.6, E6.9).

### 8.4 Fleet/Response Requirements

- [ ] Sensors authenticate with per-sensor mTLS or equivalent signed identity, anti-replay nonce/timestamp, rotation/revocation, signed config/update bundles (E3.4/5/7, ADR-0009).
- [ ] Response actions require permission and configurable approval, validate target/blast radius, support rollback and drift reconciliation, and produce complete audit records (E5.1–E5.4).

### 8.5 Verification Evidence Required for Enterprise Release

- Threat model/ADR review sign-off; threat-model test cases mapped to automated tests.
- CI: unit/integration/real-dependency/E2E/security/container/OpenAPI/fuzz/soak/chaos evidence.
- Third-party penetration test report and retest evidence; no unresolved critical/high.
- SBOM + signed image/chart/package + provenance/attestation verification evidence.
- DR/backup restore report, HA failover report, load/soak report, tenant isolation report.
- Compliance control mapping/evidence pack (SOC 2/ISO/etc. as chosen) and access review records.

---

## 9. Incident Response and Monitoring Focus for This Threat Model

Security telemetry to collect/alert on:

- Authentication failures/lockouts, MFA bypass attempts, OIDC claim/signature failures, role/token/permission changes, session revocations, new admin creation.
- Host/proxy anomalies: bad Host headers, rejected trusted-proxy config, plaintext HTTP writes, rate-limit spikes, CSP violation reports (once enabled).
- Parser/resource abuse: upload size/count spikes, decompression/processing time, tshark queue/timeout, packet-loss counters, queue/DLQ growth, disk pressure.
- Audit integrity: anchor failures/lag, chain verification failure, unexpected anchor reset/rollback, audit DB file modification.
- Fleet: sensor offline/re-enrollment attempts, auth failures, replay/anomaly, sensor key rotation, unexpected config/version.
- Response: block/unblock requests, approval outcomes, firewall command failure, drift/orphan rules, rollback events.
- AI/integrations: outbound URL failures/blocked SSRF targets, quota/latency anomalies, provider key rotation, unusual prompt/response sizes, notification failures.
- Supply chain/deploy: image signature verification failure, unexpected container config/privilege change, migration/backup failure.

Incident runbook requirement: security contact, severity levels, containment/isolation (revoke tokens/keys, disable sensor, disable firewall adapter), evidence preservation (snapshot logs/audit/anchor), forensic analysis, customer/regulator notification decision, post-incident review (E6.11, E8.6).

---

## 10. Open Decisions / Questions for Phase 0

1. Is the first enterprise release **single-tenant private cloud/on-prem** or **multi-tenant MSSP**? This changes data model priority (ADR-0008).
2. Which compliance frameworks are contractually required in the first 12 months (SOC 2 Type II, ISO 27001, GDPR/DPA, HIPAA, PCI-DSS scope, FedRAMP)? Affects WORM/retention/evidence scope.
3. Required identity protocols/IdPs: OIDC-only, SAML 2.0, SCIM, LDAP/AD? Which IdP vendors must be certified/tested?
4. Deployment target: Kubernetes-only, VMs/systemd, air-gapped, cloud marketplace, managed SaaS? Affects Helm/Terraform scope.
5. Data-store choices approved by platform team: managed PostgreSQL/ClickHouse/Redis/S3 vs self-hosted; cloud provider(s).
6. Network egress policy: can WirePulse reach external LLM/threat feeds/webhooks? Is an egress proxy/allowlist mandatory? Is local-only AI required by default?
7. AI providers allowed and data-processing constraints (DPA, retention, no-training guarantees, regional processing).
8. Sensor hardware/OS matrix and capture scale targets; is sensor mTLS via customer PKI required?
9. Backup/DR ownership and target RPO/RTO/SLO sign-off.
10. Licensing/packaging boundary between community/private repo and enterprise distribution.

---

## 11. Change Log and Review Record

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 (historical audit) | 2026-12-22 | Initial audit | Pre-hardening audit context in `docs/AUDIT.md`; findings remediated in subsequent batches |
| 2.0 | 2026-12-23 | Security/Platform roadmap | Enterprise threat model with current v4 controls, STRIDE analysis, residual risk ranking, verification plan, and open Phase 0 decisions |
| 2.1 | 2026-12-24 | Identity/RBAC slice | Updated authorization controls for centralized RBAC, role matrix, scoped/expiring tokens and token audit |

**Review checklist before marking Approved:**

- [ ] Security owner reviews Section 6 ratings and Section 7 priority.
- [ ] Architecture owner confirms ADR decisions and Phase 0 open questions.
- [ ] Compliance/legal confirms regulated-data scope and retention/audit requirements.
- [ ] Threat model linked from `SECURITY.md`, `TO_ENTERPRISE.md`, and release checklist.
- [ ] Test cases mapped to high/critical threats and tracked in Phase 11.

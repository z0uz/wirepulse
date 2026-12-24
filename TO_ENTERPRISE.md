# WirePulse — Roadmap to Full Enterprise

**Status:** Planning document  
**Created:** 2026-12-23  
**Current release:** v4.0.0  
**Repository visibility:** Private  
**Purpose:** Define every step required to evolve WirePulse from a hardened self-hosted NDR/SOC console into a full enterprise-grade network detection and response platform.

> **How to use this file:** Work top-to-bottom through phases, or parallelize by workstream. Each item has an ID, priority (`P0` = enterprise blocker, `P1` = required for full enterprise, `P2` = maturity/scale improvement), and an indicative T-shirt size. Mark checkboxes as work completes and update the status table.

---

## 1. Current Baseline (What Already Exists)

Do not rebuild these; harden, extend, and productionize them.

- Hardened single-node Python/Flask/Waitress application with SQLite WAL persistence.
- Live capture via Scapy (default), opt-in dumpcap PCAPNG backend, and optional tshark/PDML dissection.
- Wireshark-style 3-pane packet workbench, display filters, streams, TLS keylog decryption, expert info, HTTP object export, topology view, and PCAP workbench.
- 20 built-in MITRE ATT&CK-aligned detections, behavioral baselines, JA3/JA4/HASSH/DHCP/HTTP2/TCP fingerprints, Sigma/Suricata rule import.
- Threat intel feeds, enrichment, alerting (webhook/Slack/Discord/Telegram/ntfy/email/SMTP).
- Active containment adapters for iptables/nftables with dry-run and safety guards.
- Incident case locker, STIX 2.1 export, SHA-256 hash-chained audit log, optional external audit anchors.
- OIDC SSO with JWKS validation, signed sessions, CSRF, login throttling, PBKDF2/scrypt password hashes.
- Centralized default-deny RBAC with 8 system roles (`owner`, `admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`) and scoped/expiring API tokens with create/revoke audit.
- Internet-facing production hardening: trusted reverse proxy support, allowed hosts, HTTPS enforcement, fail-closed production validation, nginx/Caddy configs, hardened compose stack.
- Fleet heartbeat hub, optional ClickHouse/DuckDB/PostgreSQL telemetry export, Prometheus metrics, SSE live updates, eBPF readiness probe.
- Rust parser core and Linux `wirepulse-sensor` baseline (PCAP/PCAPNG, TCP stream reassembly, HTTP/TLS SNI, optional BPF live capture).
- Current verification baseline: **280 tests passing, 5 opt-in external integration tests skipped, 77.40% coverage, 10 Rust tests passing, CI/CodeQL green.**

### Known Gaps Blocking "Full Enterprise"

- System RBAC and scoped/expiring API tokens are implemented, but admin-defined custom roles, MFA/WebAuthn, SAML, SCIM, server-side session revocation, and tenant isolation remain.
- Single-node state: SQLite, local files, local session key, in-memory rate limits/caches; no HA or horizontal API scaling.
- No Kubernetes/Helm/Terraform deployment assets, zero-downtime migration process, or fleet management at scale.
- External storage backends are optional telemetry mirrors, not transactional primary stores.
- Rust capture/parser is a baseline, not full production protocol parity.
- External IdP/storage/firewall integrations are env-gated and lack live CI/staging coverage.
- Frontend still uses inline event handlers (`unsafe-inline` in CSP) and `innerHTML`.
- No formal compliance evidence pack, WORM retention guarantee, penetration test, signed releases/SBOM policy, or enterprise support/SLA process.

---

## 2. Target Definition of "Full Enterprise"

WirePulse should be able to pass an enterprise architecture/security review and operate as a multi-team or multi-tenant NDR platform under regulated conditions.

### Target Operating Modes

1. **Team / Department (L2):** Single organization, SSO + granular RBAC, HA API, external PostgreSQL/object storage, backups/DR, monitoring, signed releases, enterprise support docs.
2. **Enterprise / Regulated (L3):** Multi-tenant or multi-org, SAML/SCIM/MFA, Kubernetes reference architecture, horizontal ingest/analytics, WORM audit/evidence, formal DR/SLOs, compliance evidence, penetration-tested and signed supply chain.

### Proposed Measurable Acceptance Targets (Confirm With Stakeholders)

These are proposed targets to turn into signed-off SLOs in Phase 0. Do not treat them as current capabilities.

- **Availability:** 99.9% control-plane uptime; zero-downtime upgrades; maintenance windows documented.
- **DR:** RPO ≤ 15 minutes for configuration/alerts/cases/audit; RTO ≤ 1 hour for core console; tested restore.
- **Scale:** Sustain at least 50,000–100,000 packets/sec per sensor and 10,000 normalized events/sec cluster-wide (confirm exact target), with backpressure instead of packet loss invisibility.
- **Retention:** 90 days hot searchable telemetry, configurable 1-year+ cold/object-storage retention, legal hold support.
- **Identity:** SAML 2.0 + OIDC, SCIM 2.0, MFA/WebAuthn, group-to-role mapping, SCIM deprovisioning immediate.
- **Security:** No critical/high unresolved vulns in release gate; annual third-party penetration test; SBOM/provenance for every image; secrets never in images/env files.
- **Recovery:** Documented and tested backup/restore, tenant export/delete, key rotation, audit-anchor verification, and incident response.

---

## 3. Roadmap Summary

| Phase | Workstream | Why It Matters | Priority | Indicative Size | Exit Criteria |
|---|---|---|---|---|---|
| 0 | Enterprise product & security baseline | Prevents rework and defines contract with stakeholders | P0 | 1–2 weeks | Scope, threat model, SLO draft, supported matrix, ADRs |
| 1 | Identity, RBAC, multi-tenancy | Enterprise access control and auditability | P0 | 4–8 weeks | Granular roles, SAML/OIDC/SCIM, MFA, tenant isolation |
| 2 | Data layer & durability | HA, scale, compliance retention, no SQLite ceiling | P0 | 6–10 weeks | PostgreSQL + object storage + migrations + backup/restore |
| 3 | Scale, HA & distributed sensors | Multi-node operation and large deployments | P0 | 6–12 weeks | Stateless API replicas, queue/workers, fleet lifecycle, HA |
| 4 | Detection & protocol depth | Close analyst coverage gaps vs mature NDR | P1 | 8–16 weeks | Protocol/parser parity, correlation, asset/identity context |
| 5 | Response, workflow & AI governance | Safe enterprise automation and case handling | P1 | 4–8 weeks | Approval workflows, ticketing, playbooks, AI guardrails |
| 6 | Security, compliance & supply chain | Pass enterprise security review | P0 | 4–8 weeks (continuous) | Pentest, signed images/SBOM, WORM audit, compliance evidence |
| 7 | Kubernetes, IaC & lifecycle | Repeatable enterprise deployment and upgrades | P0 | 4–8 weeks | Helm chart, Terraform modules, migration/upgrade jobs |
| 8 | Observability & operations | SLOs, capacity, incident response, DR | P1 | 3–6 weeks | OTel/metrics/logs/traces, dashboards, alerts, runbooks |
| 9 | API, SDK, CLI & extensibility | Integration ecosystem and automation | P1 | 4–6 weeks | OpenAPI 3.1, typed SDKs, CLI, webhooks, plugin API |
| 10 | UX, accessibility & CSP hardening | Safe, usable enterprise UI | P1 | 4–8 weeks | No inline JS/`innerHTML` XSS sinks, WCAG 2.2 AA, i18n |
| 11 | Quality, performance & chaos engineering | Prove scale and reliability continuously | P0 | Continuous | Real-service CI, load/soak/chaos/fuzz benchmarks, gates |
| 12 | Documentation, enablement & commercialization | Deploy, operate, support, and sell/roll out | P1 | Continuous | Admin/security/DR docs, training, support/SLA policy |
| 13 | Enterprise release gates & certification | Formal go/no-go for enterprise GA | P0 | Final 2–4 weeks | Signed checklist, pilot, DR game day, security sign-off |

### Progress Snapshot

| Date | Completed work | Evidence / commit |
|---|---|---|
| 2026-12-23 | Internet-facing production hardening (trusted proxies, allowed hosts, HTTPS enforcement, fail-closed validation, nginx/Caddy/compose) | `10dec55` |
| 2026-12-23 | Enterprise roadmap created | `TO_ENTERPRISE.md` (`e238303`) |
| 2026-12-23 | **E0.3** Threat model v2 draft; **E0.4** initial ADR set (13 Proposed ADRs + template/index) | `docs/security/THREAT_MODEL.md`, `docs/adr/`, `986101c` |
| 2026-12-24 | **E1.1** permission model + 8 system roles; **E1.2** central default-deny authorization map; **E1.3 (partial)** scoped/expiring tokens, expired-token rejection, token UI/audit | `netmon/roles.py`, `netmon/auth.py`, `netmon/store.py`, `tests/test_rbac.py`, `e869ac9` |
| 2026-12-24 | README linked to roadmap, threat model and ADRs | `8623faf` |

**Completed checkboxes:** E0.3, E0.4, E1.1, E1.2, plus the scoped-token sub-item of E1.3 and the permission-route coverage sub-item of E11.4.
**Immediate next items:** review/accept threat model + ADRs; E1.4 MFA/WebAuthn; E1.5 session revocation; remaining E1.3 custom roles/token rotation; then E2 data-layer foundations.

---

## 4. Detailed Work Breakdown

### Phase 0 — Enterprise Product & Security Baseline

**Goal:** Define the enterprise contract, scope, constraints, and architecture decisions before large refactors.

- [ ] **E0.1 — Stakeholder requirements (P0, S):** Identify target buyers/users (SOC, network team, MSSP), deployment model (single-tenant vs multi-tenant), required compliance regimes (SOC 2, ISO 27001, GDPR, HIPAA, PCI-DSS), data residency, and procurement constraints.
- [ ] **E0.2 — Supported platform matrix (P0, S):** Decide supported Linux versions, architectures (amd64/arm64), container runtimes, Kubernetes versions, browsers, Python/Rust toolchains, and database versions.
- [x] **E0.3 — Threat model v2 (P0, M):** *(Draft created 2026-12-23: [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md); security/architecture review/sign-off remains a Phase 13 gate.)* STRIDE/attack-tree review covering capture, parser, tshark/subprocess, PCAP upload/decompression, auth/OIDC, proxies, API tokens, multi-tenancy, plugins, AI egress, response actions, supply chain, and admin operations. Store in `docs/security/THREAT_MODEL.md`.
- [x] **E0.4 — Architecture Decision Records (P0, S):** *(Initial 13 Proposed ADRs + template/index created 2026-12-23: [`docs/adr/`](docs/adr/README.md).)* Create `docs/adr/` and record decisions on: database strategy, object storage, queue/message bus, multi-tenancy model, RBAC model, worker topology, sensor management, plugin sandbox, and identity providers.
  - [x] Initial ADR set (`0001`–`0013`) written with context/options/decision/consequences/security/rollout/verification.
  - [ ] Named deciders review and move accepted ADRs from `Proposed` to `Accepted` (or supersede them).
- [ ] **E0.5 — Enterprise SLOs and capacity targets (P0, S):** Ratify measurable availability, RPO/RTO, packet/event throughput, retention, user concurrency, and upgrade downtimes.
- [ ] **E0.6 — Versioning, release, and support policy (P0, S):** Semantic versioning, LTS cadence, deprecation policy, compatibility guarantees, security patch SLA, supported upgrade paths.
- [ ] **E0.7 — Licensing and open-source/commercial boundary (P0, S):** Decide whether enterprise features are in the private repo, a separate enterprise overlay, or commercial license; define third-party dependency license policy.
- [ ] **E0.8 — Ownership model (P0, S):** Assign owners for security, platform, frontend, detection content, docs/release, and compliance evidence.
- [ ] **E0.9 — Baseline benchmark capture (P0, M):** Measure current ingest, UI, API, and test performance; store results in `docs/benchmarks/` as the "before" baseline.
- [ ] **E0.10 — Risk register (P0, S):** Track top enterprise risks (scale, data loss, multi-tenant leak, supply chain, AI leakage, compliance gaps) with owner/mitigation/review dates.

**Exit criteria:** Approved scope, threat model v2, ADRs for core architecture, signed-off SLO targets, baseline benchmarks, and ownership map.

---

### Phase 1 — Identity, Access Control & Multi-Tenancy

**Goal:** Replace the two-role single-tenant model with enterprise-grade identity, least-privilege authorization, and tenant isolation.

- [x] **E1.1 — Permission model design (P0, M):** *(Completed 2026-12-24: `netmon/roles.py` permission catalog + system roles `owner/admin/security_admin/analyst/responder/viewer/auditor/integration`; see `tests/test_rbac.py`.)* Define permissions (`packets:read`, `raw:read`, `alerts:write`, `cases:write`, `tokens:manage`, `audit:read`, `response:execute`, `settings:manage`, etc.) and system roles (`owner`, `admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`).
- [x] **E1.2 — Central authorization layer (P0, L):** *(Completed 2026-12-24: default-deny endpoint/method permission map in `netmon/roles.py`, enforced in `_check_access`, route/method coverage test + role enforcement tests.)* Implement a single policy/permission check used by every Flask route, API token, session, and WebSocket/SSE path; remove ad-hoc role string checks. Add exhaustive route-to-permission tests.
- [ ] **E1.3 — Custom roles and scoped API tokens (P1, M):** Allow admin-defined roles or scoped tokens with explicit permission sets and expiry/rotation; show token last-used/IP/scope; support one-time secret display.
  - [x] Scoped API tokens, expiry (`expires_in_days`), expired-token rejection/status, token UI and create/revoke audit (2026-12-24).
  - [ ] Admin-defined custom roles, token rotation flow and last-used IP display (next).
- [ ] **E1.4 — MFA / WebAuthn (P0, L):** TOTP and/or WebAuthn/passkey enrollment, recovery codes, step-up authentication for response actions, token management, audit export, and permission changes.
- [ ] **E1.5 — Session management hardening (P0, M):** Server-side session registry or revocation list; device/session list; revoke all sessions; idle/absolute timeout; rotation on privilege change; session binding/audit events.
- [ ] **E1.6 — SAML 2.0 SSO (P0, L):** SP/IdP metadata, signed assertions, audience/recipient/time validation, group/attribute mapping, logout handling, config validation, and test IdP fixtures.
- [ ] **E1.7 — OIDC enterprise hardening (P0, M):** Group-to-role mapping, admin group allowlist, issuer/audience/clock-skew checks already present—extend with provider metadata cache, PKCE, token revocation handling, multiple IdPs if required, and deprovisioning behavior.
- [ ] **E1.8 — SCIM 2.0 provisioning (P1, L):** SCIM endpoints for users/groups, bearer token auth for IdP, attribute mapping, role assignment, immediate deactivation, and audit of provisioning actions.
- [ ] **E1.9 — LDAP/Active Directory bridge (P1, M or defer):** If required by buyers, support LDAP/AD group lookup for roles rather than storing passwords; otherwise document IdP proxy pattern.
- [ ] **E1.10 — Tenant/organization model (P0, XL):** Add `tenant_id` to all persistent objects (alerts, packets metadata, cases, rules, tokens, audit events, sensors, settings, reports, blocks, suppressions) and enforce tenant scoping at the data-access layer.
- [ ] **E1.11 — Per-tenant configuration and secrets (P0, L):** Tenant-specific retention, notification channels, LLM settings, API keys, rule sets, user roles, and quotas. Secrets stored encrypted or referenced from external secret manager.
- [ ] **E1.12 — Tenant isolation tests (P0, L):** Automated cross-tenant access tests across REST, SSE, search, exports, workbench, raw packets, audit, metrics labels, background jobs, and websocket traps. Add fuzz/property tests for tenant filters.
- [ ] **E1.13 — Tenant lifecycle (P1, M):** Create/suspend/delete tenant, export tenant data, legal hold, delete confirmation and asynchronous purge, audit trail.

**Exit criteria:** Permission matrix enforced on every route; SAML + OIDC + MFA + SCIM tests pass against real mock IdPs; tenant isolation suite passes; security review signs off.

---

### Phase 2 — Data Layer, Storage & Durability

**Goal:** Remove single-node SQLite/local-files dependency as a scalability and durability blocker while keeping simple single-user installs easy.

- [ ] **E2.1 — Storage abstraction audit (P0, M):** Inventory every direct SQLite/file/local-state access; define repository interfaces for alerts, packets, cases, audit, tokens, rules, settings, blocks, fleet, reports, and sessions.
- [ ] **E2.2 — PostgreSQL primary transactional store (P0, XL):** Move config/alerts/cases/tokens/rules/audit metadata to PostgreSQL with connection pooling, retries, transaction boundaries, and tenant scoping. Keep SQLite as single-user/offline option behind same interface.
- [ ] **E2.3 — Schema migrations (P0, L):** Add migration tool (Alembic or equivalent), migration tests from previous releases, online/rolling upgrade strategy, and startup compatibility checks. Never rely on ad-hoc `CREATE TABLE` drift.
- [ ] **E2.4 — ClickHouse telemetry store (P0, XL):** Promote ClickHouse from optional mirror to first-class hot searchable store for packets/flows/alerts/DNS/HTTP events, with schema management, TTL/retention policy, and fallback/query abstraction.
- [ ] **E2.5 — Object storage for PCAP/reports/evidence (P0, L):** S3-compatible storage (MinIO in dev) for raw PCAP, workbench uploads, exported reports, case evidence, snapshots; server-side encryption, versioning, lifecycle policies, signed short-lived download URLs.
- [ ] **E2.6 — Redis / shared state service (P0, M):** Move rate limits, login throttling, OIDC pending state, session revocations, caches, and job locks out of process memory into Redis/Valkey or database-backed shared state.
- [ ] **E2.7 — Queue/worker foundation (P0, L):** Introduce durable job queue (e.g., Redis Streams, NATS, or SQS-compatible abstraction) for PCAP analysis, AI calls, notifications, exports, retention pruning, threat-feed sync, and response actions; add retries, dead-letter, idempotency keys, visibility timeouts.
- [ ] **E2.8 — Encryption strategy (P0, M):** TLS for all service connections; encryption at rest for DB/object storage; envelope encryption/KMS integration for secrets and tenant data; document key rotation.
- [ ] **E2.9 — Backup, restore, and DR tooling (P0, L):** Automated backup scripts/manifests, point-in-time recovery for PostgreSQL, object-store versioning, restore verification, documented RPO/RTO, scheduled DR drill.
- [ ] **E2.10 — Data retention and legal hold (P0, M):** Per-tenant configurable retention for packets/flows/alerts/DNS/HTTP/cases/audit; legal hold overrides deletion; deterministic purge jobs with audit proof.
- [ ] **E2.11 — Immutable audit/evidence storage (P0, L):** WORM/object-lock support or external append-only anchor service; signed checkpoints; verification API independent of mutable DB; periodic chain integrity job.
- [ ] **E2.12 — Performance/index review (P1, M):** Query plans, indexes for tenant/time/severity/rule/IP search, pagination limits, partitioning/ClickHouse ordering keys, large-case and large-export handling.

**Exit criteria:** PostgreSQL + object storage + shared cache run in staging with migrations/backup/restore tests; all tests pass against SQLite and PostgreSQL; restore drill meets RPO/RTO.

---

### Phase 3 — Scale, High Availability & Distributed Sensor Fleet

**Goal:** Run multi-node production deployments with safe upgrades, resilient capture, and managed distributed sensors.

- [ ] **E3.1 — Process topology split (P0, XL):** Separate deployable roles: `web/api` (stateless), `ingest/collector`, `worker` (jobs, AI, notifications), `scheduler` (retention, feeds, audit checkpoints), `sensor` (capture edge), optional `query` service. Document and test each role independently.
- [ ] **E3.2 — Stateless web/API tier (P0, L):** Remove process-local caches/state or back them with Redis/DB; make SSE fan-out work across replicas (Redis pub/sub, NATS, or DB change feed).
- [ ] **E3.3 — HA control plane (P0, L):** Multiple web replicas behind L7 load balancer; health/readiness/liveness endpoints separated; graceful shutdown/drain; leader election for singleton schedulers; no single-node scheduler.
- [ ] **E3.4 — Sensor enrollment and identity (P0, L):** Per-sensor certificates/keys, mTLS or signed HMAC enrollment, rotation, revocation, sensor metadata, tags/site/tenant assignment, audit of enroll/revoke.
- [ ] **E3.5 — Sensor management plane (P0, XL):** Remote config (interface/BPF/filters/rules/capture profile), config versioning, desired-state reconciliation, health/heartbeat telemetry, packet-loss/capture-rate metrics, remote restart, staged software update/rollback.
- [ ] **E3.6 — Capture HA and backpressure (P0, L):** Sensor buffering/disk queue with bounded policy, reconnect/replay after hub outage, duplicate suppression/idempotency, visible dropped-packet counters and alerts, dual-sensor/redundant tap guidance.
- [ ] **E3.7 — Ingest transport (P0, L):** Replace/augment flaky HTTP heartbeat-only flow with durable batched streaming (mTLS/gRPC/HTTPS/queue) with compression, auth, backpressure, ordering/idempotency, and schema versioning.
- [ ] **E3.8 — Rust sensor productionization (P0, XL):** Multi-interface capture, AF_PACKET/TPACKET v3 ring optimization, BPF lifecycle, privilege dropping/capabilities, static binaries/packages, config validation, structured logs/metrics, graceful shutdown, panic-free error handling, fuzzing.
- [ ] **E3.9 — Distributed rules/detection execution (P1, L):** Decide where detection runs (edge vs hub vs split); push rule bundles with signed versions; offline sensor behavior; deterministic replay/parity tests between edge and hub.
- [ ] **E3.10 — Multi-region / multi-site failover (P2, L):** Optional deployment topology, cross-site replication for config/audit, data locality/residency controls, disaster routing.
- [ ] **E3.11 — Capacity and load testing (P0, L):** Benchmark 10x expected packet/event ingest, sustained soak, failover during load, memory/disk growth, and capture loss at threshold; publish results.

**Exit criteria:** 3-node API test deployment passes load/failover; sensor disconnect/reconnect loses no committed events (or reports gap explicitly); rolling upgrade has no downtime; HA game day succeeds.

---

### Phase 4 — Detection, Protocol Depth & Analytics

**Goal:** Reach trusted NDR depth beyond basic fingerprints and 20 rules while remaining explainable and tunable.

- [ ] **E4.1 — Protocol decoder roadmap (P1, XL):** Prioritize protocols by customer demand: full TLS/JA3/JA4/SNI/cert metadata, HTTP/1.1+HTTP/2+HTTP/3/QUIC, DNS/DoH/DoT, SMB, SSH, SMTP/IMAP/POP3, FTP, LDAP/Kerberos, RDP, VNC, databases, ICS/Modbus, Kubernetes/gRPC, VoIP/SIP.
- [ ] **E4.2 — Rust/ScaPy parity test suite (P1, L):** Golden PCAPs per protocol; compare parsed fields/extracted streams between Rust and Scapy/tshark; CI blocks parity regressions.
- [ ] **E4.3 — Detection engine v2 (P1, XL):** Normalized event schema, rule metadata/versioning, severity/confidence, MITRE mapping, test fixtures, rule linter, dry-run/eval history, false-positive metrics, suppression/allowlist inheritance, tenant scoping.
- [ ] **E4.4 — Correlation and multi-stage detections (P1, L):** Stateful correlation across flows/hosts/users (thresholds, sequences, time windows), lateral movement/beaconing/exfil chains, alert deduplication/grouping, incident creation rules.
- [ ] **E4.5 — UEBA/baseline maturity (P1, L):** Persisted per-tenant baselines, seasonality, peer-group comparison, anomaly scoring/explainability, feedback loop from analyst dispositions, retraining/scheduling, drift handling.
- [ ] **E4.6 — Asset inventory and identity context (P1, L):** Device/asset model, DHCP/DNS/ARP/AD/CMDB/Kubernetes ingestion, tags/ownership/criticality, user-to-IP mapping over time, asset risk score, topology enrichment.
- [ ] **E4.7 — Threat intelligence platform (P1, M):** Feed catalog with enable/disable, refresh schedule, API-key storage, ETag/cache, deduplication, provenance/confidence/TTL, IOC search, false-positive handling, air-gapped import (STIX/CSV/TAXII).
- [ ] **E4.8 — Detection content packs (P1, L):** Curated rule/behavior packs mapped to MITRE ATT&CK, versioned and signed, per-tenant enablement, upgrade notes, coverage report and gap analysis per tactic/technique.
- [ ] **E4.9 — Packet/flow search at scale (P1, L):** Query abstraction over hot/cold stores, saved searches, export jobs, async queries, search limits/quotas, cross-store pagination.
- [ ] **E4.10 — Detection evaluation & replay lab (P1, M):** Replay PCAPs against rule sets, compare versions, benchmark detection time, synthetic traffic generation, regression corpus.

**Exit criteria:** Documented protocol coverage and parity suite; rule engine supports versioned tenant-scoped rules/correlation; asset/identity context and TI provenance available; replay lab passes regression packs.

---

### Phase 5 — Response, Workflow & AI Governance

**Goal:** Make automated response safe, auditable, and integrated with enterprise IT/SOC workflows.

- [ ] **E5.1 — Permissioned response actions (P0, M):** Explicit `response:execute` permission, target validation, private/loopback/gateway protections, TTL/expiry, blast-radius limits (CIDR allow/deny), dry-run preview, action result verification.
- [ ] **E5.2 — Approval workflows (P0, L):** Optional two-person approval or role-based approval queue for firewall/cloud/EDR containment; request/approve/execute/rollback lifecycle; timeout and notification; immutable audit.
- [ ] **E5.3 — Response adapters (P1, L):** First-class adapters for cloud security groups (AWS/Azure/GCP), enterprise firewalls/EDR APIs where feasible, plus generic webhook; secure credential storage, per-tenant scoping, contract tests with mocks.
- [ ] **E5.4 — Safe rollback and reconciliation (P1, M):** Persist desired vs actual enforcement state, periodic drift detection/reconcile, rollback on failure/expiry, manual override, audit reasons.
- [ ] **E5.5 — Case management v2 (P1, L):** Assignee/team/queue, status/priority/SLA, comments/timeline, tasks/checklists, evidence attachments with hash/chain, watchers, bulk actions, case templates, merge/split, export/reporting.
- [ ] **E5.6 — Ticketing/chat integrations (P1, M):** Jira/ServiceNow/GitHub Issues and Slack/Teams notifications with deep links, two-way status sync or idempotent updates, mapping for tenants.
- [ ] **E5.7 — Playbooks/automation (P2, XL):** Opt-in declarative playbooks (trigger, condition, approved actions, pause for human approval), versioned/testable, sandboxed, with execution history. Avoid arbitrary code execution.
- [ ] **E5.8 — Notification reliability (P1, M):** Outbound queue with retries/backoff/DLQ, per-tenant rate limits/dedup, template management, delivery audit, secret redaction, egress allowlist/proxy support.
- [ ] **E5.9 — AI governance and privacy (P0, L):** Provider policy per tenant, BYOK/secret-manager integration, strict egress redaction tests, configurable disabled-cloud mode, local-model support, per-tenant/disabling controls, prompt-injection defenses, token/cost quotas, response logging/redaction, model/prompt version audit, human-in-the-loop for actions.
- [ ] **E5.10 — AI evaluation harness (P1, M):** Deterministic offline evals for triage/explanation quality, hallucination/unsafe-action checks, redaction regression corpus, latency/cost tracking.

**Exit criteria:** Response actions require explicit permission/approval where configured and are reversible/drift-checked; tickets/cases integrated; AI egress/redaction/permission controls reviewed and tested.

---

### Phase 6 — Security, Compliance & Supply Chain

**Goal:** Provide evidence and controls expected by enterprise security/procurement and regulated customers.

- [ ] **E6.1 — Secure SDLC gates (P0, M):** Required code review, branch protection, signed commits (policy decision), dependency review, secret scanning, SAST/CodeQL, container scanning (Trivy/Grype), IaC scanning, license scanning in CI.
- [ ] **E6.2 — Supply chain artifacts (P0, L):** Pin base images by digest, minimal/distroless or hardened runtime, non-root where possible, reproducible builds, SBOM per image (CycloneDX/SPDX), SLSA-style provenance/attestations, image signing (cosign) and verification policy.
- [ ] **E6.3 — Release security gate (P0, M):** Block releases on critical/high vulnerabilities unless documented exception/expiry; dependency update SLA; emergency patch process; CVE response runbook.
- [ ] **E6.4 — Secrets management (P0, L):** Integrate Vault/AWS Secrets Manager/Azure Key Vault/Kubernetes External Secrets; eliminate long-lived plaintext config where possible; secret rotation runbooks; startup checks for default/weak credentials.
- [ ] **E6.5 — Service-to-service security (P0, L):** mTLS or signed service identities between web/worker/sensors/DB/cache; network segmentation; least-privilege DB roles; no shared root credentials.
- [ ] **E6.6 — API/app security hardening (P0, M):** OAuth2 scopes/API versioning, WAF guidance, strict upload limits/type validation, archive decompression bomb protections, tshark subprocess sandbox/resource caps, SSRF protections for webhook/LLM URLs, open-redirect/XSS review.
- [ ] **E6.7 — Frontend CSP hardening (P0, M):** Remove inline handlers, `innerHTML` sinks, and `unsafe-inline` from `script-src-attr`/`style-src` as far as practical; add Trusted Types where supported; sanitize all dynamic HTML; test with CSP report-only then enforce.
- [ ] **E6.8 — Third-party penetration test (P0, L):** Scope includes auth/SSO, tenant isolation, API, upload/parser, response actions, frontend, Docker/K8s, AI egress, supply chain. Track and retest findings.
- [ ] **E6.9 — Compliance evidence pack (P0, XL):** Map controls to chosen framework (SOC 2/ISO 27001/GDPR/etc.): access reviews, change management, logging/monitoring, backup/DR evidence, incident response, vendor management, vulnerability management, retention/privacy.
- [ ] **E6.10 — Privacy/data governance (P0, M):** Data classification, PII/credential redaction policy, tenant export/delete, DSAR support, subprocessor/LLM data-flow documentation, configurable retention/legal hold, audit of data access.
- [ ] **E6.11 — Incident response & breach process (P0, S):** Security contact, severity matrix, containment/notification runbooks, tabletop exercise, postmortem template.
- [ ] **E6.12 — Vulnerability disclosure & bug bounty (P1, S):** Public/private disclosure policy, security.txt, triage SLAs, hall of fame/recognition.

**Exit criteria:** No unresolved critical/high findings; signed SBOM/provenance in release pipeline; pentest retest passes; compliance evidence pack approved by owner.

---

### Phase 7 — Kubernetes, IaC & Enterprise Lifecycle

**Goal:** Make installation, upgrades, scaling, and disaster recovery repeatable across enterprise environments.

- [ ] **E7.1 — Helm chart (P0, L):** Chart for API/worker/scheduler/sensor components, configurable values, secrets references, PVC/object-store options, probes, resources, securityContext, PodDisruptionBudget, NetworkPolicy, ServiceMonitor, topology spread/anti-affinity, optional HPA.
- [ ] **E7.2 — Kubernetes manifests/operator optional (P1, XL):** CRDs for tenant/policy/sensor if needed; controller for reconciliation and upgrades; default to Helm first to reduce operational complexity.
- [ ] **E7.3 — Terraform/OpenTofu modules (P0, L):** Reference modules for managed Kubernetes/VM deployment, VPC/network rules, managed PostgreSQL/ClickHouse/object storage/KMS/Redis, load balancer/TLS/WAF, IAM least privilege.
- [ ] **E7.4 — Reference architectures (P0, M):** Single-node, HA small/medium, enterprise multi-site, air-gapped/offline, cloud-managed data services, and MSSP/multi-tenant topology diagrams.
- [ ] **E7.5 — Migration jobs and zero-downtime upgrades (P0, L):** Pre-upgrade checks, schema migration job, compatibility matrix, rollback/restore procedure, canary/blue-green guidance, maintenance-mode behavior.
- [ ] **E7.6 — Backup/restore/DR automation (P0, L):** CronJobs/runbooks for DB dumps/PITR, object storage replication, config/secrets backup, restore validation, documented RPO/RTO and scheduled test.
- [ ] **E7.7 — Offline/air-gapped installation (P1, M):** Bundled images/charts/SBOM/signatures, offline vulnerability DB/signature updates, local registry instructions, license/activation if applicable.
- [ ] **E7.8 — Hardened OS/packages (P1, M):** DEB/RPM/systemd packaging if required, hardened default unit/container, rootless or minimal capabilities, automatic update guidance.
- [ ] **E7.9 — Configuration management (P1, M):** Versioned config schema with validation, change history, export/import, environment-specific overlays, drift detection for sensors and app config.

**Exit criteria:** Helm install/upgrade/rollback and Terraform apply/destroy pass in CI/staging; DR drill restores into clean cluster within target; air-gapped install documented and tested.

---

### Phase 8 — Observability, Operations & Reliability

**Goal:** Operate WirePulse with clear SLOs, fast diagnosis, and tested incident response.

- [ ] **E8.1 — Structured logging (P0, M):** JSON logs with correlation/request IDs, tenant ID, component, severity, secret redaction; centralized log shipping guidance; log retention policy.
- [ ] **E8.2 — OpenTelemetry (P1, L):** Traces/metrics/logs across API, workers, storage, sensors; trace context propagation; sampling policy; exporter config.
- [ ] **E8.3 — Metrics and dashboards (P0, M):** Comprehensive Prometheus metrics (auth failures, API latency/errors, queue depth/DLQ, ingest lag/loss, DB/storage health, sensor status, worker jobs, AI cost/latency). Ship Grafana dashboard JSON.
- [ ] **E8.4 — Alerting rules and SLOs (P0, M):** Alert on availability/error budget burn, queue backlog, capture loss, cert expiry, disk/DB growth, failed backups, audit-chain/anchor failures, sensor offline.
- [ ] **E8.5 — Health/readiness/liveness endpoints (P0, S):** Separate liveness/readiness/startup semantics, dependency checks optional, no sensitive info leakage, load-balancer-safe.
- [ ] **E8.6 — Runbooks (P0, M):** Install, upgrade, rollback, restore, rotate secrets, revoke sessions/tokens, sensor offline, queue stuck, DB failover, audit-anchor failure, incident containment, capacity expansion.
- [ ] **E8.7 — Load/soak/chaos testing (P0, L):** CI performance smoke + scheduled long soak; dependency failure injection (DB/Redis/queue/IdP/object store); test graceful degradation and recovery; publish results.
- [ ] **E8.8 — On-call/support tooling (P1, S):** Diagnostic bundle generator with redaction, support bundle, version/config report, remote-assist policy.

**Exit criteria:** Dashboards/alerts deployed in staging with SLOs; runbooks validated by game day; chaos tests show no data corruption and clear degradation; diagnostic bundle contains no secrets.

---

### Phase 9 — API, SDK, CLI & Extensibility

**Goal:** Make WirePulse easy to automate and integrate without brittle screen-scraping or internal-private coupling.

- [ ] **E9.1 — OpenAPI 3.1 contract (P0, L):** Full request/response/error schemas, auth schemes, examples, pagination, versioning, deprecation markers; generate docs/UI; contract tests ensure implementation matches schema.
- [ ] **E9.2 — API design consistency (P0, M):** Consistent filters, sorting, pagination, error envelope, idempotency keys on mutations, async job pattern, rate-limit headers, tenant scoping. Version API (`/api/v1` or documented compatibility).
- [ ] **E9.3 — Typed SDKs (P1, L):** Python and at least one of TypeScript/Go generated/maintained from OpenAPI with auth, retries, pagination, streaming/webhooks; publish/version.
- [ ] **E9.4 — Admin CLI (P1, M):** Non-interactive commands for tenants/users/tokens/rules/sensors/backup/restore/health/config validation/audit verification; secure credential handling; exit codes and JSON output.
- [ ] **E9.5 — Webhook/event contract (P1, M):** Versioned event schema, HMAC signatures, replay IDs, retries/DLQ, per-tenant subscriptions, event catalog, test delivery.
- [ ] **E9.6 — Plugin/detector extension API (P2, XL):** Supported extension points for custom detectors/notifiers/responders/parsers with lifecycle/versioning, isolation/sandbox, permission manifest, examples, and safe failure handling. Avoid arbitrary in-process code from untrusted sources.
- [ ] **E9.7 — Terraform/Ansible/CI integrations (P2, M):** Example pipelines, GitHub Actions/GitLab CI templates, IaC provider if warranted.

**Exit criteria:** OpenAPI contract validated in CI; SDK creates token/queries alerts/streams events in tests; webhooks signed/retried; third-party integration guide verified.

---

### Phase 10 — Frontend, Accessibility & Internationalization

**Goal:** Harden the browser console for enterprise security, accessibility, and global teams.

- [ ] **E10.1 — Remove CSP unsafe-inline for scripts (P0, L):** Replace inline `onclick`/`on*` attributes with delegated event listeners or framework components; eliminate inline `<script>` blocks; keep strict CSP enforced with automated browser test.
- [ ] **E10.2 — Trusted Types/XSS audit (P0, M):** Inventory all `innerHTML`, template interpolation, URL construction, and dynamic rendering; use safe DOM/text APIs or sanitizer policy; add XSS regression corpus.
- [ ] **E10.3 — Style CSP cleanup (P1, M):** Move inline styles to classes where feasible; document residual `style-src` needs; avoid weakening CSP.
- [ ] **E10.4 — Accessibility WCAG 2.2 AA (P1, L):** Keyboard navigation, focus management, screen-reader labels/live regions, color contrast, reduced-motion, table/graph alternatives, audit with axe/Playwright, remediation backlog.
- [ ] **E10.5 — Internationalization/localization (P2, L):** Externalize UI strings, timezone/locale-aware timestamps/numbers, RTL support if required, language packs, translation workflow.
- [ ] **E10.6 — Large-fleet UI performance (P1, M):** Virtualization, incremental updates, topology rendering limits/LOD, worker offload, memory tests with 2k/10k+ nodes, accessibility of large data views.
- [ ] **E10.7 — Role-aware UI and tenant switcher (P0, M):** Hide/disable unauthorized actions without relying on UI; explicit permission errors; tenant context always visible; safe multi-tab behavior.
- [ ] **E10.8 — Browser support and E2E suite (P1, M):** Playwright tests across Chromium/Firefox/WebKit for login/SSO, packet workbench, alerts, cases, admin, permissions, topology, and offline/error states.

**Exit criteria:** CSP script-src-attr has no `unsafe-inline`; XSS scan clean; WCAG audit fixes critical/serious issues; E2E matrix green.

---

### Phase 11 — Quality Engineering, Testing & Performance

**Goal:** Prove correctness and scale continuously, not only with unit mocks.

- [ ] **E11.1 — Test pyramid and ownership (P0, M):** Unit/service/integration/E2E/performance layers; flaky-test policy; coverage targets focused on critical modules (auth, tenant isolation, parser, API, response) rather than vanity totals.
- [ ] **E11.2 — Real dependency CI (P0, L):** Ephemeral PostgreSQL, ClickHouse, Redis/Valkey, MinIO/S3, mock SAML/OIDC/SCIM IdP, fake firewall/cloud APIs in CI (Docker Compose/testcontainers); run integration suites on PRs.
- [ ] **E11.3 — Parser/fuzz/security testing (P0, M):** Continuous fuzzing for PCAP/PCAPNG/ZIP/HTTP/JSON/YAML parsers and Rust core; property tests; malformed input corpus; bounded resource use assertions.
- [ ] **E11.4 — Contract/API tests (P0, M):** OpenAPI validation, permission matrix route tests, tenant isolation tests, backward compatibility tests, webhook signature tests.
  - [x] Route/method permission-matrix coverage + role enforcement tests (`tests/test_rbac.py`) and Flask-route vs OpenAPI coverage script.
  - [ ] Full OpenAPI schema/contract validation, tenant isolation, backward-compatibility and webhook-signature suites.
- [ ] **E11.5 — End-to-end tests (P0, M):** Playwright flows for all critical user journeys including SSO, MFA, response approval, case export, audit verification, sensor enrollment.
- [ ] **E11.6 — Performance benchmarks in CI (P1, L):** Track parser throughput, ingest, query latency, API p50/p95/p99, UI render; fail on regressions beyond threshold; publish trend dashboard.
- [ ] **E11.7 — Chaos/resilience suite (P1, L):** Kill pods/workers, drop network, fill disk, expire certificates, corrupt queue messages, fail DB failover; assert recovery/no data loss.
- [ ] **E11.8 — Upgrade/migration compatibility matrix (P0, M):** Test N-2 → N upgrades, rollback/restore, schema migrations with representative data volumes.
- [ ] **E11.9 — Test data and fixtures (P1, S):** Synthetic PCAP corpus, labeled attack corpus, multi-tenant fixtures, no real customer/private data in repo.

**Exit criteria:** Required real-dependency integration/E2E/security checks gate merges; performance/soak baseline tracked; upgrade matrix passes; no flaky critical tests.

---

### Phase 12 — Documentation, Enablement & Commercial Readiness

**Goal:** Make WirePulse deployable, operable, and supportable by enterprise customers without hand-holding.

- [ ] **E12.1 — Documentation IA (P0, S):** Separate getting started, admin guide, security guide, architecture, API/SDK reference, deployment guides (Docker/Helm/Terraform/air-gap), upgrade/migration, DR, troubleshooting, FAQ.
- [ ] **E12.2 — Security whitepaper (P0, M):** Architecture, data flows, trust boundaries, encryption, redaction, auth/RBAC, audit, compliance mapping, shared responsibility model, AI data handling.
- [ ] **E12.3 — Admin operations guide (P0, M):** User/role provisioning, tenant management, backup/restore, retention/legal hold, key rotation, monitoring, capacity planning, sensor lifecycle.
- [ ] **E12.4 — Upgrade and migration guides (P0, M):** v4 single-node to enterprise HA, SQLite to PostgreSQL, local storage to object storage, configuration migration, rollback.
- [ ] **E12.5 — Training/lab material (P1, M):** Sample deployments, demo tenant, guided labs for packet investigation, detection tuning, response approval, audit verification.
- [ ] **E12.6 — Support/SLA policy (P0, S):** Severity definitions, response times, support channels, release cadence, EOL policy, escalation, professional services boundaries.
- [ ] **E12.7 — Commercial/licensing packaging (P1, M):** If sold: license entitlement model, offline activation if required, feature gates that do not weaken security, telemetry opt-in policy, DPA/subprocessor list.
- [ ] **E12.8 — Release notes/changelog discipline (P1, S):** Security advisories, breaking changes, migration notes, upgrade order, checksums/signatures.

**Exit criteria:** A new enterprise admin can deploy HA staging from docs alone; security questionnaire can be answered from evidence pack; support/upgrade/DR docs tested by someone outside the core team.

---

### Phase 13 — Enterprise Release Gates & Certification

**Goal:** Formal go/no-go before calling WirePulse enterprise-ready and starting customer pilots.

- [ ] **E13.1 — Security sign-off (P0):** Threat model updated, pentest critical/high fixed, supply chain/signing verified, tenant isolation tested, secrets and AI egress reviewed.
- [ ] **E13.2 — Reliability sign-off (P0):** HA failover, backup/restore, DR drill, upgrade/rollback, soak/chaos tests meet SLOs.
- [ ] **E13.3 — Performance sign-off (P0):** Benchmarks meet agreed target scale; capacity guide published; backpressure/data-loss visibility verified.
- [ ] **E13.4 — Compliance evidence review (P0):** Controls mapped and sampled; audit/WORM retention verified; privacy/retention/legal hold tested.
- [ ] **E13.5 — UX/accessibility sign-off (P1):** CSP strict, WCAG critical issues resolved, E2E matrix green.
- [ ] **E13.6 — Support readiness (P0):** Runbooks, on-call rota, escalation, diagnostic bundle, known-issues list, support SLA approved.
- [ ] **E13.7 — Pilot program (P0, L):** Deploy with 1–3 friendly design partners in staging/production, collect blockers, fix P0/P1 findings, produce case study/reference.
- [ ] **E13.8 — Enterprise GA checklist and signed release (P0):** Tag release, signed images/chart/packages, SBOM, release notes, upgrade guide, rollback plan, security advisory process active.

**Exit criteria:** All gates signed by named owners; pilot exits with no unresolved enterprise blocker; release artifacts signed and reproducible.

---

## 5. Recommended Execution Order (Fastest Credible Path)

Run these as parallel swimlanes once Phase 0 is done:

1. **Security/identity first:** E1.1–E1.5, E1.6–E1.8, E1.10–E1.12, E6.7, E6.1–E6.3.
2. **Data/HA second:** E2.1–E2.7, E2.9–E2.11, E3.1–E3.7, E7.1, E7.3–E7.5.
3. **Detection/product depth third:** E4.1–E4.10, E5.1–E5.6, E5.9.
4. **Operability/ecosystem fourth:** E8.*, E9.*, E10.*, E11.*, E12.*.
5. **Certification last:** E6.8–E6.12, E13.*.

### Suggested Milestones

- **M1 — Enterprise-ready single tenant (8–12 weeks):** RBAC/scoped tokens, MFA, SAML/OIDC mapping, PostgreSQL + migrations + object storage, Redis/shared state, backup/restore, Helm chart basic, strict CSP.
- **M2 — Scale and HA (12–20 weeks):** Stateless API replicas, queue/workers, SSE fan-out, sensor enrollment/config/update, ClickHouse hot store, zero-downtime upgrades, load/chaos tests.
- **M3 — Regulated enterprise (20–32 weeks):** Multi-tenancy, SCIM, approval workflows, ticketing/cloud response adapters, WORM audit, compliance evidence, pentest, signed supply chain, full observability/DR.
- **M4 — GA pilot complete (32–40 weeks):** Design-partner pilots, performance/SLA sign-off, security/compliance sign-off, enterprise release.

> Timelines are rough sequencing aids; parallel teams can compress them. Do not skip P0 gates to hit a date.

---

## 6. Immediate Next 10 Tasks (Start Here)

- [ ] Confirm target deployment model (single-tenant enterprise vs multi-tenant/MSSP) and compliance scope.
- [ ] Create `docs/security/THREAT_MODEL.md` v2 and `docs/adr/` decision records.
- [ ] Define permission matrix and replace ad-hoc role checks with centralized authorization.
- [ ] Add MFA/WebAuthn and session revocation/management.
- [ ] Add PostgreSQL repository abstraction + migration framework.
- [ ] Add Redis/shared state for rate limits/OIDC/session/caches.
- [ ] Add background job queue + worker process separation.
- [ ] Replace inline JS handlers and `innerHTML` sinks to enforce strict CSP.
- [ ] Build real-dependency integration CI (Postgres, ClickHouse, MinIO, mock IdP).
- [ ] Charter enterprise SLOs (availability, RPO/RTO, ingest/retention, upgrade downtime).

---

## 7. Definition of Done Template (Use Per Item)

Copy into tickets:

```markdown
- [ ] Implementation complete and reviewed
- [ ] Unit + integration tests added; real-dependency test where applicable
- [ ] Tenant/role/authorization impact covered
- [ ] Security review: input validation, secrets, logging/redaction, rate limits
- [ ] Migration/backward compatibility documented and tested
- [ ] Metrics/health/audit events added
- [ ] Documentation + runbook updated
- [ ] Performance impact measured
- [ ] CI green (lint, tests, Rust, security, OpenAPI, container build)
- [ ] Checkbox updated in TO_ENTERPRISE.md
```

---

## 8. Enterprise Release Blockers (Do Not Ship Enterprise Without)

1. Granular RBAC + MFA + SAML/SCIM + tenant isolation (if multi-tenant).
2. PostgreSQL/object storage/shared state + tested backup/restore/DR.
3. HA API/worker topology with zero-downtime upgrade and backpressure visibility.
4. Sensor lifecycle management (enrollment, revocation, config, health, update).
5. Strict CSP/no inline handlers + tenant/auth security tests.
6. Signed images/SBOM/provenance + penetration test with no unresolved critical/high.
7. WORM-capable audit/evidence + retention/legal hold.
8. Real-dependency integration/load/soak/chaos tests in CI.
9. Helm/Terraform reference deployment + operations/DR runbooks.
10. Approvals/rollback for response actions + AI governance for cloud providers.

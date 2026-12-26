# ADR-0012: Immutable Audit and Evidence Anchoring (WORM)

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Security, Compliance, Architecture, Ops (TBD) |
| Related | E2.11, E2.10, E6.8–E6.10, TM-DATA-02/03/05/06 |

## Context

`netmon/audit_log.py` maintains an append-only SQLite audit log where each row includes the previous
row's SHA-256 hash, with optional anchor file and best-effort remote anchor POST. This detects naive
DB tampering, but a host/root attacker can edit the DB, recompute the chain, and overwrite the
local anchor file. Remote anchor failures are currently swallowed. Enterprise/regulated customers
need tamper-evident, durable audit and evidence retention meeting compliance expectations (access
reviews, legal hold, incident forensics, SOC 2/ISO evidence), while keeping query/verify fast.

## Decision Drivers

- Tamper evidence must survive compromise/delete of the app host/DB.
- Retention/legal hold and non-repudiation; admin cannot silently delete audit.
- Tenant-scoped audit/evidence access and auditor role separation.
- Reliable anchor checkpoints with observable failures; restoration/verification tooling.
- Reasonable cost/latency with hot query + cold immutable storage.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Current SQLite chain + local anchor | Simple, already implemented | Local attacker can rewrite all; anchor failures silent; no retention/hold | Baseline only, not enterprise sufficient |
| SQLite/Postgres chain + local file anchor | Better query | Same-host tamper risk; not WORM | Insufficient alone |
| Remote webhook anchor | Off-host checkpoint | Depends on custom receiver/availability; best-effort currently; not storage/query | Keep as optional notification, not sole control |
| WORM object storage with periodic signed checkpoints | Immutable/versioned/object-lock, off-host, durable, retrievable | Storage/cost, checkpoint cadence, object-lock retention rules | **Recommended primary control** |
| Dedicated append-only audit service/SIEM | Central, streaming | Integration/ops overhead; still need source integrity | Optional forwarding/export target |

## Decision

Make audit/evidence integrity an **off-host WORM artifact** in enterprise deployments:

- Emit every audit event as a structured record to encrypted S3-compatible WORM storage with
  Object Lock (compliance/governance mode per policy) and/or dedicated append-only log service,
  tenant-partitioned, write-once until retention expiry.
- Periodically write signed checkpoints/manifests containing tenant + previous checkpoint hash +
  chain tip/event range + timestamp; optionally RFC 3161 timestamp if customer requires.
- Keep local PostgreSQL/SQLite audit table as a query/index/cache, but treat WORM objects as the
  authoritative evidence; include event IDs/checkpoint refs.
- Remote anchor POST and WORM checkpoint failures must **fail visibly** (retry spool, metrics,
  alert, health degraded); do not silently drop. If policy requires fail-closed for audited action,
  block action until recorded or queue in durable outbox.
- Provide verification job/API that checks local chain, WORM records/checkpoints, manifests and
  signatures independently; alert on mismatch; support auditor export (read-only role) with
  access audit.
- Retention/legal hold enforced by object lock/lifecycle; no admin delete permission; legal hold
  prevents purge; purge actions recorded with proof.

## Consequences

- **Positive:** Strong tamper evidence/non-repudiation; survives host compromise; compliance-ready
  retention/legal hold; auditor-friendly verification/export.
- **Negative / costs:** Object storage + lock costs; checkpoint/verification jobs; write latency/retry/outbox; object-lock misconfiguration can prevent deletion until expiry (intended).
- **Neutral / follow-ups:** Existing SQLite chain remains as local hot copy/backward-compatible verification; remote anchor becomes complementary.

## Security, Privacy, and Compliance

- Encrypt WORM bucket/object (SSE-KMS/CMK per tenant option); TLS; least-privilege append-only
  writer identity (no delete/update); separate reader/verifier role; object lock retention per
  policy; bucket policy prevents public access.
- Audit payloads may contain actor/IP/target/detail; minimize/redact secrets at write time; define
  redaction rules and tenant access controls; auditor role cannot access raw packets unless separately granted.
- Checkpoint signing keys in KMS/HSM/secret manager; rotation and verification documented.
- Legal hold/retention and DSAR/delete interplay documented; deletion requires policy expiry + authorized workflow + proof.
- Monitor checkpoint lag/failures and storage access anomalies; include audit pipeline in DR/backup.

## Migration and Rollout

1. Add checkpoint/event models and WORM storage interface (MinIO/S3 Object Lock in staging).
2. Implement durable outbox/retry from audit writer to WORM; fail/degrade visibly on failure.
3. Backfill existing local audit DB to WORM with signed checkpoint; verify chain parity.
4. Implement periodic verification job/API + metrics/alerts; integrate auditor export role.
5. Test host/DB tamper, deletion attempt, object-lock retention/legal hold, outage recovery, restore verification.

## Verification

- Tamper tests: modify local DB/anchor -> verification fails; WORM copy still proves integrity.
- Failure tests: WORM down/credentials revoked -> actions fail/queue per policy, alerts fire, no silent loss.
- Object-lock/retention/legal-hold/purge tests (including cannot delete before expiry).
- Auditor export/tenant isolation tests; checkpoint signature verification and independent restore test.
- Performance test of audit write/outbox and verification over representative volume.

## Open Questions

- WORM backend standard: S3 Object Lock (AWS/MinIO/Ceph) vs customer SIEM/immutable appliance vs both?
- Fail-closed scope: block all sensitive actions or queue with SLA when WORM unavailable?
- Checkpoint cadence/signing key ownership (customer KMS vs platform)?
- Retention/object-lock duration defaults and legal hold workflow ownership?

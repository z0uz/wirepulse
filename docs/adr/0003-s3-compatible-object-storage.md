# ADR-0003: S3-Compatible Object Storage for Captures and Evidence

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Platform, Security, Ops (TBD) |
| Related | E2.5, E2.10, E2.11, E6.10, TM-DATA-01/05, TM-PARSE-05 |

## Context

Raw PCAPs, workbench uploads, generated reports, case evidence, recorder snapshots, and TLS
keylogs are currently stored on the local filesystem under `DATA_DIR` (with TTL cleanup for
reports). These objects are large, sensitive, need retention/legal hold, signed access, and
durability across replicas. Local disk files do not scale horizontally or provide enterprise
backup/immutability controls.

## Decision Drivers

- Durable, scalable storage decoupled from app containers.
- Encryption at rest, versioning, lifecycle/TTL, and legal hold/object lock.
- Short-lived signed downloads, auditability, tenant isolation.
- Works on-prem (MinIO/Ceph) and in cloud (S3/GCS/Azure Blob via compatible abstraction).

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Local filesystem only | Simple | Single-node, no versioning/lifecycle, backup/shared volume complexity | Keep as single-node/dev fallback |
| S3-compatible object storage | Durable, versioned, SSE, lifecycle, signed URLs, MinIO on-prem/cloud | New dependency; bucket policy/IAM complexity | **Recommended** |
| Shared NFS | Familiar | Locking/performance, weak lifecycle/signing, ransomware exposure | Rejected |
| Database BLOBs | Transactional | Poor for large PCAPs, bloats backups | Rejected |

## Decision

Use an **S3-compatible object storage abstraction** (AWS S3 in cloud, MinIO/Ceph on-prem; local
filesystem fallback only for single-node/demo) for PCAPs, uploads, report artifacts, case evidence,
recorder snapshots, and keylogs. Buckets are private, encrypted (SSE-KMS or client-side envelope
encryption), versioned; use lifecycle rules for retention and S3 Object Lock/WORM for
audit/evidence where required (with ADR-0012). Namespace keys by `tenant/site/type/date/id` and use
short-lived signed URLs bound to authenticated authorization checks.

## Consequences

- **Positive:** Horizontal/stateless app replicas; durable/versioned evidence; lifecycle/legal hold; signed direct downloads.
- **Negative / costs:** Object store operations/IAM/bucket policy; potential egress/cost; must handle multipart uploads/consistency in tests.
- **Neutral / follow-ups:** Existing local report/workbench jobs switch to object-store adapter; local mode can use filesystem adapter.

## Security, Privacy, and Compliance

- No public buckets; TLS/in-transit encryption required; SSE-KMS/encryption at rest; per-tenant prefixes/IAM conditions where possible.
- Never serve objects by direct public URL; verify permission + tenant + expiry before issuing signed URL; log downloads.
- Malware/archive scanning and size/decompression limits before processing uploads (TM-PARSE-02).
- Keylogs/decrypted evidence get stricter bucket/prefix policy/retention and access audit; encryption keys in KMS/secret manager.
- Backups/versioning protected against admin deletion; retention/legal hold overrides deletion; purge jobs emit audit records.

## Migration and Rollout

1. Add storage interface with filesystem + S3 adapters and integration tests against MinIO.
2. Migrate uploads/workbench/reports/evidence paths in phases; dual-read or copy existing artifacts.
3. Enable bucket encryption/versioning/lifecycle; generate preview/signed URL paths.
4. Test restore, retention expiry, legal hold, failed upload cleanup, and large multipart files.
5. Document on-prem MinIO/Ceph requirements and IAM policies.

## Verification

- MinIO/S3 integration tests: upload/download/delete, signed URL expiry/auth, tenant isolation, encryption config, lifecycle/object lock behavior.
- Path traversal/key injection tests; unauthorized object access tests.
- Restore/backup and quota/disk-fill tests.

## Open Questions

- Which object-store providers must be certified (AWS S3, MinIO, Ceph, Azure/GCS gateway)?
- Is client-side envelope encryption required in addition to SSE-KMS for keylogs/evidence?
- Cold archive tier and retention/legal hold defaults?

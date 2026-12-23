# ADR-0001: PostgreSQL as Primary Transactional Store

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Platform, Security, Ops (TBD) |
| Related | E2.1–E2.3, E7.6, TM-DATA-04/08, ADR-0008 |

## Context

WirePulse currently stores alerts, alert lifecycle, suppressions, API tokens, history, and
configuration metadata in SQLite WAL on a local volume (`netmon/store.py`). This works well for a
single-node console, but enterprise deployments need HA, point-in-time recovery, concurrent
multi-worker writes, centralized backups, least-privilege DB access, and tenant isolation. SQLite
cannot provide multi-node failover or enterprise backup/restore expectations.

## Decision Drivers

- HA/control-plane replicas and multiple workers writing safely.
- Transactional consistency for alerts/cases/rules/tokens/audit metadata.
- Point-in-time recovery and backup tooling with measurable RPO/RTO.
- Tenant scoping (`tenant_id`) and optional row-level security as defense in depth.
- Keep simple single-user/offline installs working without a database server.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Keep SQLite only | Zero ops, simple, works offline | Single-node, no HA, migration drift, limited concurrent writers | Keep as single-user fallback only |
| PostgreSQL | Mature HA/PITR, transactions, constraints, RLS, managed options | New service to operate; migrations required | **Recommended primary store** |
| MySQL/MariaDB | Mature, managed | Less natural fit for JSON/RLS features and team familiarity | Rejected as primary |
| Distributed SQL (CockroachDB etc.) | Multi-region | Operational complexity and latency/cost overhead for this scale | Not needed initially |

## Decision

Adopt **PostgreSQL** as the primary transactional store for enterprise deployments. Introduce a
repository abstraction covering all persistent app state (alerts, history, suppressions, tokens,
rules, settings, audit index/metadata, cases, blocks, fleet, jobs, sessions/revocations) with
versioned schema migrations (Alembic or equivalent). Retain SQLite behind the same interface for
single-node/offline/dev mode. All enterprise tables include `tenant_id` where applicable from the
first migration (see ADR-0008).

## Consequences

- **Positive:** HA/failover and PITR possible; proper constraints/indexes/transactions; safe multi-worker write paths; path to RLS.
- **Negative / costs:** Additional managed service/config/secrets/backup ops; SQLite and PostgreSQL code paths must stay tested; migrations need upgrade/rollback discipline.
- **Neutral / follow-ups:** SQLite remains supported for local/demo; CI runs repository/integration tests against both engines.

## Security, Privacy, and Compliance

- TLS required for DB connections; separate least-privilege app and migration roles; no superuser in runtime containers.
- Credentials from secret manager/env, never baked into images; connection string redacted from logs/errors.
- Tenant scoping enforced in repository queries; RLS can be enabled as defense in depth.
- Database backups contain sensitive telemetry and audit metadata: encrypted, access-restricted, and covered by retention/legal-hold policy.
- Parameterized queries only; DB error messages must not leak SQL/connection secrets to API clients.

## Migration and Rollout

1. Audit all direct SQLite/file access and define repository interfaces (E2.1).
2. Add PostgreSQL driver/pool/connection config + schema migrations (E2.2–E2.3).
3. Run dual-engine repository tests in CI; add real PostgreSQL integration job.
4. Provide migration/export tool from SQLite to PostgreSQL with checksum verification and rollback plan.
5. Cutover in staging, run restore/failover drill, then roll out with documented downgrade/rollback.

## Verification

- CRUD, transaction, concurrency, migration, and tenant-isolation tests on PostgreSQL and SQLite.
- Restore from backup to a clean database at target RPO/RTO.
- No direct `sqlite3` usage outside repository/store backend adapters (lint/grep check).
- Load test sustained concurrent writes/reads and query plans for key endpoints.

## Open Questions

- Managed PostgreSQL vs operator-managed (e.g., CloudNativePG) per deployment target?
- Minimum supported PostgreSQL version and connection pool sizing?
- Is RLS mandatory for multi-tenant tier or query-layer scoping + RLS defense in depth?

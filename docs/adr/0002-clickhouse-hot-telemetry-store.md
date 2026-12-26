# ADR-0002: ClickHouse for Hot Telemetry and Search

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Detection, Platform, Ops (TBD) |
| Related | E2.4, E4.9, E4.3, TM-DATA-04 |

## Context

Packet metadata, flows, DNS, HTTP, alerts, and search/query history grow much faster than
configuration/case data. WirePulse currently keeps a bounded in-memory ring plus SQLite history and
has optional ClickHouse/DuckDB/PostgreSQL telemetry mirrors (`netmon/storage_backends.py`). Enterprise
deployments need queryable, retention-managed hot telemetry across restarts and replicas, with
high ingest throughput and time/tenant/IP/rule indexes.

## Decision Drivers

- High-volume append/ingest and time-range/filtered analytic queries.
- Predictable retention/TTL and tenant-scoped partitioning.
- Horizontal scale/HA options and managed cloud availability.
- Separation of transactional state (PostgreSQL) from analytics events.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| SQLite history only | Simple | No scale/HA, contention with transactions | Rejected for enterprise hot store |
| PostgreSQL partitioned tables | One fewer service | High-volume analytics/retention expensive; competes with OLTP | Keep for small/single-node fallback |
| ClickHouse | Columnar, fast time-series/filter queries, TTL, HA/clusters | New service/ops; eventual consistency semantics; schema design discipline | **Recommended hot telemetry store** |
| Elasticsearch/OpenSearch | Mature search | Heavy resource footprint, licensing/ops complexity, not time-series optimized | Not selected |
| Object storage only | Cheap/durable | Not interactive hot search | Cold archive tier only |

## Decision

Make **ClickHouse** the first-class hot telemetry store for normalized packet/flow/DNS/HTTP/alert
events in enterprise deployments. Keep a query abstraction so small/single-node installs can use
PostgreSQL or bounded local history. Define versioned table schemas with tenant, time, severity,
rule, IP/domain, sensor/site keys; use TTL for hot retention and object storage (ADR-0003) for cold
archive. Ingest via the durable queue/worker layer (ADR-0005) with idempotency and backpressure.

## Consequences

- **Positive:** Fast large-window search and dashboards; reduces OLTP load; TTL retention easy; scalable cluster option.
- **Negative / costs:** Eventual consistency and duplicate handling; ClickHouse operations/upgrades/monitoring; schema changes need migration process.
- **Neutral / follow-ups:** Existing optional mirror adapter becomes a supported deployment mode; DuckDB stays local/export convenience.

## Security, Privacy, and Compliance

- Dedicated ClickHouse roles per service with least privilege; TLS for native HTTP/native protocol; no public exposure.
- Tenant/site filters required in every query; test cross-tenant isolation; avoid raw payload storage unless policy requires/encrypts it.
- Query timeouts/memory/row limits enforced at app layer and ClickHouse settings; block arbitrary raw SQL from users.
- Retention/TTL and purge jobs auditable; backups/snapshots encrypted; credentials in secret manager.

## Migration and Rollout

1. Define normalized event schema and query interface; test against ClickHouse in CI/staging.
2. Route writes from queue/workers with idempotent event IDs; keep SQLite/Postgres small deployment path.
3. Backfill from existing history where needed; validate counts/checksums.
4. Add retention TTL + cold archive (ADR-0003) and monitor query latency/disk.
5. Load test sustained ingest and large time-range search before enabling by default in enterprise mode.

## Verification

- Integration tests cover insert, dedup/idempotency, filters, pagination, tenant scoping, TTL cleanup, failure/retry.
- Load tests at target EPS and search latency; disk growth/backpressure monitored.
- Cross-tenant query tests and query timeout tests.

## Open Questions

- Self-hosted ClickHouse vs managed cloud per deployment target?
- Exact event schema/retention tiers and raw-payload indexing policy?
- Single-node ClickHouse for mid-tier vs clustered only?

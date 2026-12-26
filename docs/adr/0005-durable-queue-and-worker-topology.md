# ADR-0005: Durable Queue and Split Worker Topology

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Platform, Ops, Security (TBD) |
| Related | E2.7, E3.1–E3.3, E5.8, E8, TM-API-07, TM-PARSE-08 |

## Context

Current asynchronous work often runs in-process: JobManager threads for PCAP jobs, AI worker
threads, notifier queue, capture/replay threads, and SSE event bus. This is efficient for a single
node but cannot survive restarts, cannot scale across replicas, and lacks retries/DLQ/observability.
Enterprise operation needs durable, idempotent background work and a clear process split between
stateless web, ingest/collectors, workers, and schedulers.

## Decision Drivers

- No lost jobs on deploy/crash; retries/backoff/dead-letter/visibility.
- Horizontal scaling of heavy PCAP/AI/export/notification work without blocking API/capture.
- Transactional consistency with PostgreSQL for job creation/outbox.
- Simple operations initially; path to high-throughput event bus if needed.
- Tenant-aware quotas/fairness and observability.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Process-local threads (current) | Simple, no extra dependency | Lost on restart; per-replica; no retry/DLQ | Development/single-node fallback only |
| PostgreSQL job table + worker claiming (`FOR UPDATE SKIP LOCKED`) + outbox | Uses existing transactional DB; durable; simple ops; retries/DLQ | Not meant for very high EPS streams; DB load at extreme scale | **Recommended initial enterprise queue for jobs** |
| Redis Streams | Fast, lightweight | Redis durability/eviction tuning; job semantics need care | Possible alternative; not primary durable store |
| NATS JetStream | Good streaming/HA, lightweight | New cluster/service to operate | Adopt later if event-ingest volume requires it |
| Kafka | Proven high-throughput event log | Heavy ops/cost/complexity for current scale | Future high-volume tier candidate |

## Decision

Split deployable roles: **web/api** (stateless), **ingest/collector**, **worker** (PCAP analysis, AI,
exports, notifications, response jobs, retention), and **scheduler** (singleton leader election for
periodic jobs). For durable job execution, start with a **PostgreSQL-backed transactional queue /
outbox** (jobs + attempts + visibility + DLQ tables; workers use `FOR UPDATE SKIP LOCKED` and
idempotency keys), abstracted behind a queue interface. Keep process-local execution for
single-node/dev mode. If load tests show event-stream throughput exceeds PostgreSQL job-queue
capacity, introduce NATS JetStream/Kafka for telemetry ingest behind the same abstraction, not a
rewrite. Job types carry `tenant_id`, priority, quota, idempotency key, retry policy, dead-letter
and metrics; side-effects (SSE/notifications) use the outbox pattern.

## Consequences

- **Positive:** Survives restarts; web/worker scale independently; retries/DLQ/observability; uses PostgreSQL transaction boundaries; scheduler leader election.
- **Negative / costs:** Worker deployment/config; job schema/migrations; at-least-once delivery requires idempotency; DB queue load at very high job rates.
- **Neutral / follow-ups:** Event bus may be added later; document worker concurrency/timeouts/backpressure.

## Security, Privacy, and Compliance

- Workers consume only authenticated internal queue rows; job payloads carry IDs/metadata, not raw secrets where possible; encrypt sensitive refs; tenant scoping enforced on every job.
- No arbitrary code/plugin job execution; response jobs require permission/approval and re-check authorization at execution time (confused-deputy defense).
- DLQ/admin retry endpoints are permission-controlled and audited; redact payloads in logs/errors.
- Per-tenant quotas/concurrency limits prevent noisy neighbor; worker secrets least privilege; egress allowed only via approved connectors.

## Migration and Rollout

1. Implement job/outbox schema + queue interface + worker loop; port PCAP jobs and notifications first.
2. Port AI/exports/retention/response jobs; add idempotency keys/test duplicate delivery.
3. Split deployment roles in compose/Helm; add leader election for scheduler.
4. Add queue depth/age/DLQ metrics/alerts; load/chaos test restart, DB failover, poison message.
5. Reassess NATS/Kafka only with measured ingest needs.

## Verification

- Crash/restart during job: job completes once or idempotent side effect; no duplicate risky action.
- Retry/backoff/DLQ/requeue tests; poison message does not block queue.
- Multi-worker concurrent processing test; tenant quota/isolation; failover/chaos tests.
- Metrics/alerts for queue age/depth/DLQ and worker health.

## Open Questions

- Job concurrency defaults and max runtime per job type?
- Is NATS JetStream needed for sensor event ingest at launch scale or defer?
- DLQ retention/redrive UI/API permissions?

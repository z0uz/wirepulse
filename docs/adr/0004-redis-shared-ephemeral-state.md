# ADR-0004: Redis/Valkey for Shared Ephemeral State

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Platform, Security, Ops (TBD) |
| Related | E2.6, E3.2, E1.5, E8.4, ADR-0005 |

## Context

Current process-local state includes login throttling (`auth.LoginThrottle`), OIDC pending state
(file-backed default), caches, session signing state, and SSE/event distribution with in-process
pub/sub. In a multi-replica deployment, each replica would have separate throttles/caches and
clients on one replica would miss events from another. Enterprise deployments need shared,
low-latency, expiring state with consistent behavior across replicas.

## Decision Drivers

- Per-client login throttling/rate limits consistent across workers/replicas.
- Session revocation list/idle tracking and cache sharing.
- Pub/sub for SSE fan-out/cross-replica notifications.
- Simple operation with managed Redis/Valkey and TLS/ACL options.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Process memory | Zero dependency | Inconsistent across replicas, lost on restart | Local fallback/dev only |
| Redis/Valkey | Mature, fast, TTL/pubsub/Lua, managed/self-hosted | Another stateful service; persistence/HA needed for some keys | **Recommended shared ephemeral store** |
| PostgreSQL tables | Existing DB, durable | Polling/locking overhead, poor fit for pubsub/high-frequency counters | Use for durable state only |
| Memcached | Simple cache | No pubsub/data structures/TTL patterns needed | Rejected |

## Decision

Adopt **Redis or Valkey** (TLS + ACL auth) for shared ephemeral state: login/API throttles,
rate-limit counters, OIDC pending state/state mapping, session revocation/idle registry, short-lived
caches, worker locks, and SSE fan-out/pub-sub. Durable sources of truth stay in PostgreSQL/object
storage. Namespace keys by component/tenant and set TTLs on all entries. Provide a local in-memory
adapter for single-node/dev mode with a startup warning; enterprise mode requires Redis.

## Consequences

- **Positive:** Consistent throttling and SSE across replicas; simple scaling; TTL-based cleanup.
- **Negative / costs:** Extra HA service; failure modes must be defined (fail closed for auth/rate limits, degrade caches); data loss of ephemeral keys on restart/eviction.
- **Neutral / follow-ups:** Monitor latency/memory/evictions; persistence/AOF only where safely needed (not sole source of audit/queue durability).

## Security, Privacy, and Compliance

- Private network only, TLS, strong auth/ACLs, no default/no-password Redis; separate logical DB/key prefix per tenant where needed.
- Do not store raw PCAP/payloads or long-term secrets; store hashes/identifiers/revocation tokens with TTL.
- On Redis outage: authentication/session revocation/rate limiting decisions fail closed where security depends on them; app health degraded clearly.
- Key names/values must not leak secrets in logs; restrict `KEYS`/dangerous commands via ACL.
- Backups/snapshots of Redis treated sensitive if they include session blobs; prefer short TTL/ephemeral.

## Migration and Rollout

1. Introduce state interface with memory and Redis adapters; migrate LoginThrottle/OIDC state first.
2. Add session revocation registry and SSE pub/sub cross-replica support.
3. Add Redis service to Helm/Terraform/compose with TLS/auth; document HA/Sentinel/cluster option.
4. Test replica failover, Redis outage, key expiry, tenant prefix isolation, and memory cleanup.

## Verification

- Integration tests with Redis/Valkey: TTL expiry, atomic increments/locks, pubsub delivery, session revocation across app instances.
- Failure-mode tests: Redis down for auth/rate limit/cache/SSE; no auth bypass.
- Load tests for rate-limit throughput and SSE fan-out; memory/eviction monitoring.

## Open Questions

- Redis vs Valkey standard per deployment? Managed service vs operator?
- Which rate limits/sessions must fail closed vs degrade gracefully?
- Tenant key isolation via ACL per tenant vs shared instance prefixing?

# ADR-0008: Tenant-Ready Data Model, Single-Tenant First

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Product, Security (TBD) |
| Related | E1.10–E1.13, E2.*, E3.*, TM-TEN-01–04, ADR-0001/0002/0003/0006 |

## Context

WirePulse is currently single-tenant: all data belongs to one deployment/operator. Enterprise
roadmap may require multi-tenant MSSP/multi-org isolation, but the first enterprise release may be
single-tenant on-prem/private cloud. Adding tenancy after storage, caches, SSE, metrics, queues,
object storage and audit are built would require invasive, high-risk changes. Conversely, forcing
full multi-tenant UI/quotas into the first release could slow initial enterprise delivery.

## Decision Drivers

- Avoid cross-tenant leaks (critical) and costly schema rewrite later.
- Support single-tenant deployments without unnecessary operational/UI complexity.
- Possible dedicated/physical isolation tier for regulated customers.
- Clear ownership of data in every repository, cache, queue, object key, metric, SSE and audit event.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Permanently single-tenant per deployment | Simplest security boundary (one deployment = one trust domain) | Cannot serve MSSP/shared-tenant efficiency; later migration expensive | Support as deployment mode, not only architecture |
| Tenant-ready schema, single-tenant UI first | Low immediate complexity; tenant_id enforced from day one; enables later opt-in multi-tenant | Slight schema/code overhead now; need discipline/tests | **Recommended** |
| Full multi-tenant immediate | One deployment serves many orgs | Large scope/UX/quotas/isolation risk before first enterprise release | Phase after identity/storage foundations |
| Schema/database per tenant | Strong physical/logical isolation | Heavy provisioning/migrations; per-tenant ops; cost | Offer as dedicated tier option later |

## Decision

Adopt a **tenant-ready architecture with single-tenant first launch**. Introduce an
`organization/tenant` entity now and include `tenant_id` in all tenant-owned tables, object keys,
queue messages, cache keys, SSE events, audit entries and metrics where cardinality allows. A
single-tenant deployment creates one default tenant and hides tenant UI, but the mandatory
tenant-scoping context is enforced in repositories and contracts from day one. Multi-tenant mode
becomes an opt-in enterprise/MSSP feature after cross-tenant security tests pass, with logical
shared-DB isolation enforced at repository layer plus PostgreSQL RLS as defense in depth, and
per-tenant object prefixes/quotas. Offer a dedicated/physical-isolated tier for customers that
require separate deployment/DB buckets. Never trust client-supplied tenant IDs without membership
and permission validation; background jobs/caches/SSE/metrics must preserve tenant context.

## Consequences

- **Positive:** Future multi-tenant without schema rewrite; clear data ownership; enables per-tenant retention/policy/quotas; dedicated-tier option preserved.
- **Negative / costs:** Schema/migration overhead early; developers must always carry tenant context; metrics label cardinality/SSE filtering complexity; tests must cover tenant scoping before multi-tenant enablement.
- **Neutral / follow-ups:** Single-tenant deployment remains simple with hidden tenant UI/default context.

## Security, Privacy, and Compliance

- Tenant isolation tests mandatory before multi-tenant enablement: every API/SSE/search/export/audit/case/AI/notification/queue/object/metric path must deny cross-tenant reads/writes.
- Database rows include tenant key/constraints; repositories require tenant context (no global “list all” accidentally exposed); optional RLS + separate DB roles.
- Cache/queue keys and SSE channels are tenant-prefixed; metrics avoid raw tenant IDs as high-cardinality labels or gate access; object keys tenant/site prefixed with signed URL permission check.
- Per-tenant encryption keys (BYOK/KMS) optional for regulated tiers; data export/delete/legal hold per tenant; audit of platform-admin cross-tenant access (break-glass, logged).
- Default deployment is single tenant; enable multi-tenant only after E1.12 isolation suite and penetration test pass.

## Migration and Rollout

1. Define tenant model + context propagation pattern (request, worker, scheduler).
2. Add `tenant_id` columns/default tenant in migrations before PostgreSQL cutover; enforce repository scoping.
3. Add single-tenant default/hidden UI; verify no behavior change for existing deployments.
4. Build multi-tenant admin/roles/quotas/UI after identity/RBAC; enable behind feature flag only after isolation tests and pentest.
5. Test per-tenant deletion/export/retention + platform-admin support access audit.

## Verification

- Cross-tenant denial tests across REST/SSE/search/export/raw/audit/cases/AI/notifications/fleet/queues/metrics/object storage.
- SQL query audit/static checks for missing tenant filter on tenant-owned tables.
- Tenant deletion/export/legal hold/retention tests; dedicated tier deployment test.
- Load/noisy-neighbor tests for quotas and isolation.

## Open Questions

- Is multi-tenant required in first enterprise release or a follow-on? (Recommend single-tenant first, tenant-ready data model now.)
- Is physical/dedicated DB per tenant required for regulated tier?
- Tenant quotas/retention defaults and platform-admin support-access policy?
- BYOK per tenant required at launch?

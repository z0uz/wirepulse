# Architecture Decision Records (ADRs)

This directory records the architecture and security decisions for WirePulse's enterprise
roadmap. See [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md) and
[`TO_ENTERPRISE.md`](../../TO_ENTERPRISE.md).

## Status lifecycle

- **Proposed** — recommended decision, open for architecture/security review. Do not treat as binding yet.
- **Accepted** — reviewed, approved, and binding; changes require a superseding ADR.
- **Superseded** — replaced by a newer ADR (link it).
- **Rejected** — considered and not adopted (kept for historical context).

The initial ADRs below are **Proposed** recommendations created as part of Phase 0 (`E0.4`).
After review, update each status, sign-off owners, and any changes in the Decision/Consequences
sections.

## Creating or changing an ADR

1. Copy [`0000-template.md`](0000-template.md) to `NNNN-short-title.md` (next sequential number).
2. Fill Context, Decision Drivers, Options, Decision, Consequences, Security/Compliance, Rollout, Verification.
3. Open a pull request; security/architecture/ops reviewers approve.
4. Update the index below and link the ADR from the relevant roadmap items and threat-model entries.
5. Supersede rather than delete accepted ADRs when decisions change.

## Decision index

| ADR | Title | Status | Primary roadmap refs |
|---|---|---|---|
| [0001](0001-postgresql-primary-transactional-store.md) | PostgreSQL as primary transactional store | Proposed | E2.1–E2.3, TM-DATA-04 |
| [0002](0002-clickhouse-hot-telemetry-store.md) | ClickHouse for hot telemetry and search | Proposed | E2.4, E4.9, TM-DATA-04 |
| [0003](0003-s3-compatible-object-storage.md) | S3-compatible object storage for captures and evidence | Proposed | E2.5, TM-DATA-01/05 |
| [0004](0004-redis-shared-ephemeral-state.md) | Redis/Valkey for shared ephemeral state | Proposed | E2.6, E3.2, E1.5 |
| [0005](0005-durable-queue-and-worker-topology.md) | Durable queue and split worker topology | Proposed | E2.7, E3.1–E3.3, E5.8 |
| [0006](0006-granular-rbac-and-authorization.md) | Granular RBAC and centralized authorization | Proposed | E1.1–E1.3, TM-IA-02/05/06 |
| [0007](0007-identity-oidc-saml-scim-mfa.md) | Enterprise identity: OIDC/SAML, SCIM and MFA/WebAuthn | Proposed | E1.4–E1.8, TM-IA-01/04/12 |
| [0008](0008-tenant-ready-tenancy-model.md) | Tenant-ready data model, single-tenant first | Proposed | E1.10–E1.13, TM-TEN-01–04 |
| [0009](0009-fleet-sensor-identity-and-management.md) | Fleet sensor identity, enrollment and signed management | Proposed | E3.4–E3.7, TM-FLEET-01–05 |
| [0010](0010-plugin-extension-sandbox.md) | Plugin boundaries and out-of-process sandboxing | Proposed | E9.6, E6.6, TM-INT-07 |
| [0011](0011-ai-provider-egress-governance.md) | AI provider abstraction, egress and human-in-the-loop governance | Proposed | E5.9–E5.10, TM-INT-01–02 |
| [0012](0012-immutable-audit-and-evidence-anchoring.md) | Immutable audit and evidence anchoring (WORM) | Proposed | E2.11, TM-DATA-02/03 |
| [0013](0013-strict-csp-and-safe-dom-rendering.md) | Strict CSP and safe DOM rendering | Proposed | E6.7, E10.1–E10.2, TM-API-02 |

## Related documents

- [Threat Model v2](../security/THREAT_MODEL.md)
- [Enterprise Roadmap](../../TO_ENTERPRISE.md)
- [Deployment Guide](../DEPLOYMENT.md)
- [Security Policy](../../SECURITY.md)

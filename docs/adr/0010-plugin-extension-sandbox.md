# ADR-0010: Plugin Boundaries and Out-of-Process Sandboxing

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Security, Product (TBD) |
| Related | E9.6, E6.6, TM-API-06, TM-PARSE-06, TM-INT-07 |

## Context

WirePulse currently ships built-in detectors, rules, notifiers, response adapters and parsers. As
an enterprise platform, customers/integrators may want custom detectors, enrichers, notifiers or
response connectors. Loading arbitrary Python into the Flask/worker process would grant full access
to raw captures, secrets, database and network — unacceptable for untrusted customer code.
Extensibility must not weaken tenancy or operational stability.

## Decision Drivers

- Extend without giving plugins access to app memory/secrets/DB/raw sockets by default.
- Crash/timeout isolation and resource limits; safe upgrades/versioning.
- Permission manifest/tenant scoping/audit; signed/allowlisted distribution.
- Simple integration path via HTTP/webhook for most custom logic.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| In-process Python plugin import | Max flexibility/performance | Full app compromise, no isolation, memory leaks/GIL/DoS, dependency conflicts | Rejected for untrusted/external plugins |
| Out-of-process plugin over gRPC/JSON-RPC/stdio | Language-flexible, isolation/resource limits, permissioned inputs | IPC/schema/versioning, deployment overhead | **Recommended for custom detectors/parsers/connectors** |
| WASM sandbox (Wasmtime) | Strong sandbox, fast startup, capability-based | Ecosystem/tooling limits, complex host APIs, debugging | Candidate for lightweight pure detectors later |
| Webhooks/HTTP connectors | Simple, language-agnostic, already supported | Sync latency/SSRF/egress; not for inline packet parsing | Supported connector path for notifications/response |
| Sidecar/Kubernetes plugin pods | Isolation/scaling | Heavy for on-prem/VMs; orchestration dependency | Implementation option for K8s deployments |

## Decision

Do **not** load untrusted plugins in-process. For initial enterprise release, support only
built-in extensions plus outbound HTTP webhook connectors for notification/response; do not expose
arbitrary code execution. When custom extension execution is added (E9.6), use an **out-of-process
plugin protocol** (local subprocess/container/service over versioned JSON-RPC/gRPC/stdio) with:
declarative manifest, requested capabilities/permissions, resource/time/memory/CPU limits,
read-only filesystem/tmpfs, no network unless granted/allowlisted, tenant-scoped input/output
contracts, signed plugin packages and allowlist, version compatibility check, structured
logs/metrics, crash isolation and disable-on-failure. Detector enrichment may receive only
normalized metadata unless explicitly granted `raw:read`-equivalent capability. Plugins are never
invoked with ambient admin credentials or global DB access; they call versioned APIs/callbacks or
receive payloads from the host. WASM can be adopted later for lightweight detectors behind the
same manifest/protocol.

## Consequences

- **Positive:** Prevent supply-chain/customer plugin from owning the SOC; safe isolation/limits; clear permission model; HTTP connectors cover many integrations.
- **Negative / costs:** Less flexible than importing Python; IPC/schema/manifest/signing/test infrastructure; subprocess management.
- **Neutral / follow-ups:** Built-in extension APIs remain compile-time; plugin marketplace/versioning deferred.

## Security, Privacy, and Compliance

- Default deny capabilities; no filesystem/network/env/secret access unless manifest grants and admin approves per tenant; raw payload capability separately permissioned/audited.
- Sandbox with seccomp/AppArmor, read-only rootfs, non-root user, rlimits/timeouts, no host mounts/sockets; separate process from capture root privileges.
- Signed plugin artifacts + checksums/provenance; allowlist/version pinning; review/disable/remove controls audited.
- Validate plugin output/schema strictly; treat output as untrusted (no template/code execution, no HTML injection); cap output size/rate.
- Tenant scoping/quotas; logs redact secrets; plugin crash cannot corrupt DB/audit; outbound egress allowlist applies.

## Migration and Rollout

1. Document HTTP/webhook connector pattern as supported extension for current release.
2. Define plugin protocol/manifest/permission model with security review and threat model update.
3. Implement sandboxed runner + signed package loading + admin approval/audit; start with one plugin type (notifier/enricher) in staging.
4. Add resource limits/health/crash-loop disable and tenant quotas.
5. Consider WASM only if performance/sandbox needs justify; run pen test/abuse cases.

## Verification

- Plugins cannot read env/secrets/files/network beyond grants (sandbox escape tests).
- Timeout/crash/OOM/CPU/fork/disk abuse isolation; host remains healthy.
- Manifest capability enforcement, signature verification, tenant isolation, output validation/schema tests.
- Audit enable/disable/config/version changes.

## Open Questions

- Is custom plugin execution required for enterprise launch, or can HTTP connectors/built-ins suffice initially? (Recommend connectors first.)
- Which runtime/protocol (local subprocess container vs sidecar vs WASM) per deployment tier?
- Plugin distribution/signing/marketplace process and support policy?

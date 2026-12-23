# ADR-0011: AI Provider Abstraction, Egress and Human-in-the-Loop Governance

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Security, Product, AI/Platform, Privacy/Legal (TBD) |
| Related | E5.9–E5.10, E6.4/6, TM-INT-01–06, TM-API-02 |

## Context

WirePulse's AI analyst supports Ollama/local and external OpenAI-compatible, Anthropic and Gemini
APIs. The app states only metadata summaries and redacted findings are sent, never raw payloads or
credential values; UI-entered API keys stay in server RAM. Enterprise customers need stronger
guarantees: data classification/policy per tenant, approved providers/regions, DPA/no-training
terms, secret management, egress controls, prompt-injection resilience, cost/token quotas, audit
trails, and human approval for any automated action. Wave 5 roadmap also adds response approvals
and possible playbooks; model output must never directly execute containment.

## Decision Drivers

- No raw packet payloads/credentials to external providers by default; local-only mode must be easy.
- Configurable per-tenant provider/endpoint/key via secret manager, never in logs/backups.
- Defend against prompt injection via packet/alert metadata and malicious case content.
- Cost/latency/availability control and auditable prompts/responses with redaction.
- Human-in-the-loop for response; model output is untrusted advisory content.
- Support air-gapped/offline deployments without external egress.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Free-form provider config as today | Flexible | Weak governance/egress policy/secret handling/audit | Upgrade baseline |
| Governed provider abstraction + policy + local/cloud providers | Controls/tenant policy/quotas/audit, supports local Ollama | More config/UI/secret plumbing, eval/audit storage | **Recommended** |
| External AI gateway/proxy only | Central egress/redaction/audit | Extra service/vendor; still need app-side redaction/policy | Compatible deployment pattern, not required |
| Disable AI in enterprise | Maximum privacy | Loses triage capability | Supported option via policy, not only mode |

## Decision

Keep a provider-agnostic client but add a **governed AI policy layer**:

- Per-tenant policy: disabled | local-only | approved external providers/endpoints/region; admin/security-admin cannot silently enable unapproved egress.
- Credentials via secret manager/KMS reference or memory-only UI entry; never written to logs, exports or backups; key rotation/revocation; per-tenant API key isolation.
- Mandatory redaction pipeline before every prompt with unit/property tests; send metadata/structured summaries only by default; raw payload inclusion requires explicit documented capability/permission; preview/audit of what metadata categories are sent.
- Endpoint allowlist and HTTPS validation; block private/link-local/cloud-metadata destinations unless explicitly configured local Ollama (with SSRF-safe validation); optional egress proxy support.
- Prompt injection boundary: delimit/escape untrusted packet/alert/case fields, instruct model that data is untrusted, never expose app secrets/tools, treat model output as untrusted text (escape/sanitize in UI), no autonomous action; any response action requires human approval + permission (ADR-0006, E5.2).
- Quotas: per-tenant token/cost/request rate limits, timeouts, retries/backoff, circuit breaker, local model fallback policy.
- Audit metadata for AI invocations (tenant, user, provider/model, prompt template version, redaction policy version, token counts, latency, outcome) without storing sensitive prompt bodies unless explicitly enabled/redacted; retention policy.
- Evaluation harness: redaction leak tests, prompt-injection corpus, hallucination/unsafe-action checks, latency/cost benchmarks; local Ollama default for privacy-sensitive deployments; air-gapped mode has no external calls.

## Consequences

- **Positive:** Enterprise privacy/egress governance, auditable AI use, cost control, prompt-injection resilience, BYOK/local support.
- **Negative / costs:** More configuration/UI/secret management; redaction/eval maintenance; audit storage; external provider policy/legal paperwork.
- **Neutral / follow-ups:** Gateway/proxy still usable; provider model list evolves behind adapter.

## Security, Privacy, and Compliance

- Privacy: classify data sent to AI; DPA/subprocessor list; customer controls consent/local-only; data residency; no training guarantees from provider; retention/deletion.
- Secrets: secret manager/KMS, no plaintext logs; TLS cert validation/pinning as needed; redact auth headers in errors.
- Prompt/output handling: no HTML injection from model output; no code/tool execution; strict length caps; output provenance recorded.
- AI audit log immutable/tenant-scoped; alerts on policy changes; incident response for provider breach.
- Network: egress allowlist/firewall, DNS rebinding protection, disable redirects to private ranges, proxy support.

## Migration and Rollout

1. Move existing AI config keys to secret manager abstraction; add tenant-local/disabled policy and status transparency.
2. Add mandatory redaction tests and endpoint validation/SSRF protections; add quotas/timeouts/circuit breaker.
3. Add AI invocation audit metadata and UI warning/confirmation for external providers; add local-only enforcement.
4. Build eval corpus and run before enabling each provider; document DPA/subprocessors.
5. Keep UI/model output untrusted in frontend refactor; couple response execution to approval workflow.

## Verification

- Redaction regression corpus: no payloads/credentials/API keys leave in prompts; endpoint allowlist/private-IP SSRF tests.
- Prompt-injection eval corpus cannot cause secret leak/action execution; output sanitized in UI.
- Quota/timeout/circuit-breaker tests; local-only/air-gap network-call assertion (no egress).
- Audit metadata completeness/redaction tests; secret never in logs/backtraces.

## Open Questions

- Which external AI providers/regions are approved for first enterprise customers? Is local-only required by default?
- Should prompt/response bodies be stored at all (encrypted/tenant opt-in) for audit/quality, or metadata only?
- BYOK with customer key management (envelope encryption) required at launch?
- Are AI-generated playbook suggestions in scope initially, or strictly advisory analysis until a later ADR?

# ADR-0006: Granular RBAC and Centralized Authorization

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Security, Product, Architecture (TBD) |
| Related | E1.1–E1.3, E1.12, TM-IA-02/05/06, ADR-0007/0008 |

## Context

Current authorization distinguishes `admin` and `viewer`, with path-prefix checks such as
`_is_privileged_raw_path()` and role gates in `netmon/web.py`. This was sufficient for a
single-operator console, but enterprise teams need least-presence roles: analysts can triage and
write cases without managing tokens/rules/response; responders can execute approved containment;
auditors can read audit evidence without seeing raw payloads; integration tokens can have narrow
scopes. Ad-hoc path checks risk a new raw/export route bypassing viewer restrictions.

## Decision Drivers

- Explicit permission matrix per route/action; fail closed on missing permission.
- Separation of duties (configuration/tokens vs investigation vs response vs audit).
- Scoped API tokens with expiry/rotation; future tenant scoping.
- Easy audit/explainability of “who can do what” and testability.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Keep admin/viewer + path lists | Minimal change | Coarse, fragile, no separation of duties | Rejected |
| Central permission catalog + decorators + role bindings | Explicit, testable, works with tokens/SSO/tenant | Requires route audit/refactor | **Recommended** |
| Full external policy engine (OPA/Cedar) | Powerful policy-as-code | Operational/network dependency; overkill initially | Future option if policy complexity grows |
| Framework ACL libs | Speed | Still need route mapping; vendor lock-in | Internal lightweight policy service preferred |

## Decision

Implement a **central authorization module** with a permission catalog and default-deny route
guards. Every Flask route declares a required permission and object/tenant scope; a single
middleware evaluates session user roles, API token scopes, and tenant membership. Built-in roles:
`owner`, `admin`, `security_admin`, `analyst`, `responder`, `viewer`, `auditor`, `integration`
(tenant-scoped where applicable). Permissions cover: telemetry read, raw packet/payload read,
workbench, alerts read/write, cases read/write/export, rules read/write, settings read/write,
tokens read/write, audit read/verify/export, response read/request/approve/execute, sensors
read/manage/enroll, tenants/users manage, integrations/secrets manage, metrics read. Raw/decrypted
data requires explicit `raw:read`/`keylog:read`; viewer lacks these by default. Tokens carry
explicit scopes, optional expiry, revocation and last-used tracking. UI hides unauthorized actions
but server enforcement is authoritative.

## Consequences

- **Positive:** Least privilege, safer integrations, clear audit of role changes, testable permission matrix, foundation for tenancy.
- **Negative / costs:** Route-by-route permission mapping/refactor; role UX complexity; migration mapping for existing admin/viewer tokens/sessions.
- **Neutral / follow-ups:** Policy can be exported/evaluated in tests; consider OPA/Cedar only if dynamic ABAC becomes required.

## Security, Privacy, and Compliance

- Default deny: unknown new route or missing permission must fail closed and fail CI route-permission test.
- Existing `admin` maps to owner/admin (transition), `viewer` to viewer; create tokens with explicit scopes; raw access not granted to generic viewer.
- Sensitive actions (token create/revoke, rules, response, secrets/config, audit export) require permission + audit + optional step-up MFA/approval.
- Enforce tenant/object ownership on every read/write/export/SSE event; no client-supplied tenant privilege.
- Role/permission changes audited; separate `auditor` from admin where possible.

## Migration and Rollout

1. Inventory every route/action and define permission + object/scope mapping; write matrix tests.
2. Add authorization middleware and migrate existing admin/viewer checks while preserving behavior.
3. Add role management/token scope APIs and UI; update API tokens migration (hash/role -> scopes + expiry).
4. Add tenant/object scoping once ADR-0008 lands; run exhaustive cross-role/cross-tenant tests.
5. Remove legacy path-prefix checks after parity verified.

## Verification

- Route coverage test asserts every rule/endpoint has declared permission and tests all roles/tokens for 200/403 behavior.
- Viewer/demo/raw/export/search/stream/packet/tls keylog matrix tests; privilege escalation tests.
- Audit test ensures sensitive permission changes and actions are recorded.
- OpenAPI/route discovery check fails on new unclassified routes.

## Open Questions

- Exact role matrix per customer persona/MSSP tenant admin?
- Custom roles allowed at launch or system roles first? (Recommend system roles first.)
- Step-up MFA requirement list for response/token/secrets actions?
- OPA/Cedar threshold if ABAC/conditional policy demand emerges?

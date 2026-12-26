# ADR-0007: Enterprise Identity — OIDC/SAML, SCIM and MFA/WebAuthn

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Security, Platform, Product (TBD) |
| Related | E1.4–E1.9, TM-IA-01/04/12, ADR-0006/0008 |

## Context

WirePulse has OIDC SSO with PKCE/state/nonce, JWKS signature verification, strict issuer/audience/
expiry checks, and an optional admin group. Local password login and PBKDF2/scrypt hashes remain.
Enterprise buyers commonly require SAML 2.0 with major IdPs, SCIM 2.0 provisioning/deprovisioning,
and MFA/WebAuthn/step-up. Sessions are stateless HMAC cookies without server-side revocation.
Account lifecycle (joiner/mover/leaver), group-to-role mapping, and multiple IdPs may be required.

## Decision Drivers

- Broad IdP compatibility: OIDC plus SAML 2.0 (Okta, Entra ID, Ping, ADFS, Keycloak, Google).
- Automated provisioning/deprovisioning via SCIM 2.0.
- Phishing-resistant MFA and step-up for high-risk actions.
- Immediate session/token revocation on deactivation or role change.
- Keep local break-glass admin access secure and auditable.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| OIDC only (current) | Already implemented | Missing SAML-heavy enterprises, SCIM/MFA | Insufficient alone |
| Native OIDC + SAML + SCIM + MFA | Full protocol coverage, no extra mandatory proxy | More code/tests/security review | **Recommended enterprise path** |
| External identity proxy (Dex/Keycloak) | Offload protocols | Extra stateful dependency; still need group/role mapping/SCIM semantics; not all customers want it | Supported integration pattern, not required |
| Local passwords only | Offline/simple | Not enterprise | Break-glass/admin bootstrap only |

## Decision

Support **OIDC and SAML 2.0** as first-class SSO, **SCIM 2.0** for user/group provisioning and
deprovisioning, and **MFA/WebAuthn + TOTP** for local/break-glass admins and step-up
authentication. Per-tenant IdP configuration, group/attribute-to-role mapping with explicit admin
mapping (unset = viewer, never implicit admin), JIT user creation with default role, and SAML
metadata/signature validation. Sessions move to server-side registry/revocation shared via Redis
(ADR-0004) and become invalid immediately on SCIM deactivation, role change, password reset or
logout-all. Local password login can be disabled per tenant once SSO is verified; keep one
audited break-glass admin path. SCIM endpoints use separate bearer tokens with hashed storage,
least privilege, rate limits and audit.

## Consequences

- **Positive:** Meets enterprise IdP/provisioning/MFA requirements; supports Entra/Okta/Ping/Keycloak; immediate deprovisioning.
- **Negative / costs:** Protocol complexity/testing matrix; SAML XML security pitfalls; SCIM schema mapping; MFA support/recovery UX; session storage dependency.
- **Neutral / follow-ups:** External IdP proxy still works; local auth stays for offline/break-glass.

## Security, Privacy, and Compliance

- OIDC: existing strict checks + PKCE; enforce HTTPS discovery/JWKS; cache JWKS safely; validate `nonce`, `state`, `iss`, `aud`, `azp`, `exp`/`nbf` with skew; reject `alg=none`/confusion.
- SAML: use mature XML/schema validation libraries with XML signature wrapping defenses, validate signature on assertion/response as configured, audience/recipient/NotOnOrAfter/InResponseTo, reject unsigned assertions unless explicitly configured; replay cache for assertion IDs.
- SCIM: TLS only, bearer token scopes, no cross-tenant user IDs; deprovisioning emails/sessions/tokens revoke; audit all provisioning events.
- MFA/WebAuthn: origin/RP ID validation, signature counter replay protection, secure recovery codes hashed, rate limits, admin reset audited; step-up TTL short.
- Password policy/breach checks for local break-glass; never log tokens/assertions.
- IdP metadata/secret rotation and outage fallback documented; verify group mapping prevents privilege escalation.

## Migration and Rollout

1. Add session registry/revocation + MFA/WebAuthn for local admins; test recovery.
2. Harden OIDC group mapping/multi-IdP config; add SAML SP implementation and mock IdP integration tests.
3. Add SCIM 2.0 endpoints + token management + deprovisioning revocation; test with mock IdP.
4. Add per-tenant identity settings (with ADR-0008), role mapping UI, audit export.
5. Run staging/live tests with target IdPs before enabling enterprise SSO-only mode.

## Verification

- Real/mock OIDC + SAML + SCIM E2E tests: login, wrong signature/audience/issuer/nonce, expired token, replay/assertion wrapping, group mapping, JIT/deprovision, session revoke across replicas.
- MFA enrollment/verify/recovery/replay/lockout tests.
- Role mapping default-deny viewer tests; SCIM token scope/rate-limit tests.
- Pentest scope includes SAML/OIDC/SCIM implementation.

## Open Questions

- Priority order: SAML vs SCIM vs MFA first? (Recommend MFA/session revocation first, then SAML/SCIM.)
- Which IdPs must be officially certified in first release?
- Is LDAP/AD direct binding required or can customers use IdP federation?
- Break-glass policy: local password always allowed or explicit emergency mode?

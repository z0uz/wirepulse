# ADR-0013: Strict CSP and Safe DOM Rendering

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Frontend, Security, Product (TBD) |
| Related | E6.7, E10.1–E10.2, E11.5, TM-API-02/03 |

## Context

The dashboard is a single-page experience with external static JS (`netmon/static/app.js`,
`packet_detail.js`) plus templates. Current CSP still allows `script-src-attr 'unsafe-inline'` and
`style-src 'unsafe-inline'`; frontend code uses inline event handlers and `innerHTML` in places.
Packet payloads, alert/case text, hostnames, HTTP paths, and imported data are attacker-influenced.
For an internet-facing console that can display raw captures and trigger containment, stored XSS
leading to admin session compromise is a high-impact risk.

## Decision Drivers

- Eliminate stored/reflected DOM XSS sinks, especially from packet/alert/case data.
- Enable strict CSP: `default-src 'self'`, `script-src 'self'`, no inline event handlers, no third-party CDNs/Runtime injection.
- Keep UI maintainable/testable without necessarily rewriting everything in a SPA framework.
- Maintain accessibility and performance (large packet tables/topology).

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Keep inline handlers/unsafe-inline and manual escaping | No refactor | High XSS/session risk; fails enterprise security review | Rejected |
| Incremental modular vanilla JS/ES modules, external event delegation, safe DOM APIs, strict CSP | Lower risk, no framework migration, fits existing static assets | Requires systematic sink cleanup and discipline | **Recommended** |
| Full SPA framework migration (React/Vue) | Component model auto-escaping | Large rewrite/regression/perf effort, still needs `dangerouslySetInnerHTML` discipline | Not required initially |
| Nonce/hash based CSP with inline handlers | Less refactor | Allows inline scripts; complex hashes; event handlers still hard | Interim only, not target |

## Decision

Adopt **strict CSP with external modular JavaScript and safe DOM rendering**:

- Remove all inline `on*` event attributes and inline `<script>`; use `addEventListener`/delegated
  listeners in external scripts loaded from same origin. Externalize inline CSS/styles or reduce
  to a strict style policy where feasible (at minimum eliminate `script-src-attr 'unsafe-inline'`;
  target `style-src 'self'`).
- Ban dynamic HTML sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `eval`, `new Function`) unless using an audited sanitizer with a narrowly scoped policy; prefer
  `textContent`/safe DOM builders. Escape/validate all server data in Jinja/JS.
- Use structured data attributes/JSON `<script type="application/json">` with safe parsing and no
  HTML injection; for rendered reports/print views use sanitized HTML or downloadable file.
- Target CSP `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; frame-src 'none'; object-src
  'none'; base-uri 'self'; form-action 'self'`; consider Trusted Types `require-trusted-types-for
  'script'` where supported, CSP reporting endpoint, and SRI only if any external assets (prefer none).
- Keep frontend vanilla/modular initially; evaluate framework only with a separate ADR if component complexity requires it.

## Consequences

- **Positive:** Removes major stored XSS path and admin session compromise vector, passes CSP
  security review, improves maintainability/testability of JS.
- **Negative / costs:** Systematic refactor of app.js/templates; risk of UI regressions; style
  cleanup; browser/Trusted Types compatibility considerations; test maintenance.
- **Neutral / follow-ups:** CSP report-only rollout before enforcement; allow incremental migration
  with automated sink checks and Playwright CSP violation assertions.

## Security, Privacy, and Compliance

- Server-side response headers enforce strict CSP; browser tests fail on inline handler/violation.
- Treat all capture/alert/case/rule/threat-intel strings as untrusted; sanitize base64/hex rendering
  only after strict validation; prevent DOM clobbering by avoiding `id`/`name` collisions from data.
- Use `rel="noopener noreferrer"` for external links; no `target=_blank` without it; validate URLs
  before assigning `href`/`src` (block `javascript:`/`data:` where not allowed).
- Session cookies remain `HttpOnly; Secure; SameSite=Lax`; CSRF tokens unaffected.
- CSP violations/logs must not leak sensitive packet data; report endpoint rate-limited/auth as chosen.

## Migration and Rollout

1. Add CSP report-only + violation telemetry; inventory all inline handlers, scripts, styles, HTML sinks.
2. Refactor JS to ES modules/delegated listeners; remove `on*` attributes and inline `<script>` blocks.
3. Replace `innerHTML` with DOM builders/textContent/sanitizer; add XSS regression corpus/Playwright tests.
4. Move inline styles to stylesheet where feasible; tighten `style-src`; enable Trusted Types/reporting.
5. Enforce strict CSP; delete legacy paths; run accessibility/E2E browser matrix.

## Verification

- Playwright/Chromium tests assert no CSP console violations and XSS payloads in packet/alert/case
  fields render as text; unit/static checks ban `innerHTML`/`on*` patterns outside allowlist.
- CSP header test across all HTML/SSE/error routes; header linter in CI.
- Accessibility and E2E regression tests for dashboard/workbench/topology; performance checks for large data views.

## Open Questions

- Can all inline styles be externalized, or is a nonce/hash style policy required for charts/topology?
- Trusted Types browser support requirements/customer browser matrix?
- CSP report collection endpoint/storage/retention and privacy policy?
- Is a framework rewrite ever justified, or is modular vanilla JS sufficient long term?

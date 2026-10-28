# Coding Agent Rules for KavachScan

This file applies to all coding agents and contributors working in this repository.

## Source of truth

Read the relevant parts of `PRD.md`, `DESIGN.md`, `ARCHITECTURE.md`, `DATABASE.md`, and `API.md` before making a change. Follow existing product scope and the consent-first passive scanning boundaries. `docs/SOURCE_PLAN.md` and the founder PDF are planning references; their future targets are not current product requirements unless reflected in the source-of-truth documents.

If documents conflict with implemented behavior, identify the mismatch and update the intended source document and implementation together. Do not silently turn a roadmap hypothesis into a feature or claim.

## Inspect before changing

- Inspect repository status, relevant files, tests, and dependencies before editing.
- Reuse the current FastAPI, SQLite, static HTML/CSS/JavaScript, pytest, and Ruff patterns.
- Make focused changes. Avoid unrelated formatting, rewrites, package additions, or generated-file churn.
- Do not assume a route, configuration value, or schema works based only on documentation; verify the relevant code.

## Code quality and naming

- Use clear, descriptive names consistent with surrounding code.
- Keep functions small and purpose-specific; avoid speculative abstractions.
- Preserve Python typing and Pydantic validation at API boundaries.
- Keep user-facing strings plain, calm, and free of unsupported security promises.
- Keep browser DOM rendering safe: escape untrusted text or use `textContent`; do not introduce unsafe HTML interpolation.

## Structure and reuse

- Keep route/lifecycle code in `kavachscan/main.py`, scanner logic in `checks.py`, deterministic scoring in `scoring.py`, SQLite operations in `storage.py`, and static UI in `kavachscan/static/` unless the codebase has grown enough to justify a documented split.
- Do not add a frontend framework, ORM, queue, cloud SDK, analytics package, AI dependency, or new service without an approved requirement.
- Prefer semantic native HTML and existing CSS conventions; shared visual rules belong in `DESIGN.md`.

## Security, privacy, and scanner safety

- Never hardcode credentials, tokens, private keys, or production secrets. Do not commit local environment files or customer data.
- Never add login attempts, exploit payloads, brute force, broad crawling, authenticated scanning, or private-page access.
- Treat target validation and redirect revalidation as critical security boundaries. Reject non-global destinations and avoid DNS/time-of-check/time-of-use gaps; changes to network behavior require targeted security tests.
- Keep each outbound check bounded by timeout, size, and count. Do not weaken TLS validation for normal checks.
- Do not persist target page bodies, credentials, cookies, query strings, request IPs, or raw response headers unless an approved requirement and privacy review justify it.
- Treat report UUIDs as bearer secrets. Do not log them, expose them to third-party resources, or claim authenticated authorization.
- Use parameterized SQL and preserve transaction integrity and foreign-key enforcement.
- Return safe error messages; never expose tracebacks, secrets, raw DNS answers, or internal network data to users.

## Database and API changes

- Follow `DATABASE.md`; update schema documentation and migration strategy for any schema change.
- Do not rely on `CREATE TABLE IF NOT EXISTS` to migrate existing production data.
- Validate every external request at the server. Do not treat disabled UI controls or client consent alone as authorization.
- Preserve stable API response fields or document any contract change in `API.md` and update callers/tests.
- Do not add permissive CORS or unauthenticated listing endpoints without explicit product/security review.

## Error handling

- Handle expected network, DNS, and storage failures explicitly.
- Keep user errors actionable and generic enough not to reveal infrastructure details.
- Never silently swallow failures if doing so can produce a misleading report; represent uncertainty/partial results clearly.
- Avoid logging raw URLs with query strings or report UUIDs.

## Testing and verification

- Add or update focused tests for behavior changes, especially consent, SSRF/redirect safety, scoring, persistence, API errors, and report access.
- Use deterministic mocks or local fixtures; automated tests must not scan arbitrary public sites.
- Run relevant pytest tests and Ruff for code changes; report commands and results.
- Do not change production behavior merely to make a test pass. Investigate the failure.
- For UI changes, verify loading/error/empty states, keyboard operation, and responsive behavior when applicable.

## Documentation

- Update the source-of-truth docs whenever product scope, API shape, schema, configuration, security behavior, or deployment requirements change.
- Keep README concise and link to detailed documentation instead of duplicating it.
- Label assumptions and unvalidated business targets clearly.
- Do not claim compliance, certification, real traction, uptime, security, or production readiness without evidence and appropriate review.

## Git and change discipline

- Keep changes scoped to the requested task; do not revert or overwrite unrelated user changes.
- Review `git diff` and status before completion; do not include local databases, secrets, caches, or build artifacts.
- Do not commit, push, publish, deploy, or change repository visibility unless the user explicitly requested that action in the active context.
- Report material decisions, files changed, verification performed, and known limitations.

## Stop and ask

Pause only when a decision blocks safe implementation, such as an unresolved report access policy, retention duration, data-sharing destination, legal/compliance assertion, or a requested feature that conflicts with passive scan boundaries. Explain the concrete decision needed and continue any independent work.

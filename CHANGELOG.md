# Changelog

Entries describe repository work, not published releases or production deployments.

## 2026-12-27 — Phases 2–3 vibe-coder engine: guided fixes, dependency upgrades, GitHub fix PRs, monitors, branding

- Deep audit extended to 18 rules: N+1 query loops, mass assignment, auth routes without rate limiting, and blocking sync calls in route handlers — each with file:line evidence (87 localized finding texts total).
- Fix packs upgraded: `.env.example` generation (variable names only), safe dependency upgrades to OSV-listed fixed versions (requirements.txt / package.json), and a guided-fix list — remaining issues rendered as per-framework step-by-step instructions (`evidara/fix_guides.py`).
- GitHub App fix PRs (`evidara/github_app.py`, `POST /api/scans/{id}/fix-pack/pr`): when `EVIDARA_GITHUB_APP_ID` + `EVIDARA_GITHUB_APP_PRIVATE_KEY` are configured, the verified fix pack lands on an `evidara/fixes-*` branch with per-file commits and a review-ready PR. The button appears only when the server is configured; nothing is ever pushed to the default branch.
- Recurring monitors (`/api/monitors`): consent-based weekly re-scans of websites/repos with a one-time manage token, score-drop webhooks (validated public https only), and background scheduling alongside report cleanup.
- Agency white-label: `EVIDARA_BRAND_NAME` rebrands PDF reports (title/author/header/footer). New `cryptography` dependency for GitHub App JWT signing.

## 2026-12-27 — Phase 1 vibe-coder engine: deep audit + verified fix packs

- Framework/stack detection (`evidara/frameworks.py`) from manifests, reported as an info finding on code scans.
- Deep audit (`evidara/deep_audit.py`): 14 production-focused rules (browser-exposed secrets, SQL template interpolation, DOM XSS sinks, tokens in browser storage, weak password hashing, predictable Math.random tokens, sensitive logging, mutating routes without visible auth, open redirects, SSRF hints, cookies without httpOnly, error leakage, unbounded collections, wildcard CORS with credentials), each with file:line evidence, confidence, and fix type (auto/guided/manual). Test/fixture trees are excluded from deep rules; pattern secrets still scan everywhere.
- Fix packs (`evidara/fixpack.py`, `POST /api/scans/{id}/fix-pack`): templated auto-fixes (.gitignore env entries, environment-driven Django/Flask debug, TLS verification re-enabled, Math.random token → crypto.randomUUID) applied to a disposable copy, compile-checked, and verified by re-scan; returns a unified-diff patch with before→after scores. Original repo never modified; secret values never echoed.
- Report UI: fix-pack card for GitHub reports (EN/HI/MR), score delta, applied-fix list, .patch download. All new finding texts localized (83 translation entries).

## 2026-12-27 — real-mode preview; cloned-repo fetch actually fixed

- Live testing exposed that real code scans never cloned successfully: git rejects `--config protocol.allow=https`, so every clone failed instantly (masked as a bad-link error). Fixed to `protocol.https.allow=always`, with a regression test on the exact git arguments. Clone/fetch failures (private, deleted, renamed, too large) now surface their own accurate "public repositories only" message instead of the link-format error.
- `python demo.py --real` runs the production app (real scans, temporary database, no paywall) with only the preview-embedding header relaxation; used for the hosted preview so visitors get genuine results — private repositories are rejected with an explanation instead of a fabricated score.

## 2026-12-27 — full report localization, async code scans, occurrence-aware scoring

- Finding titles, explanations and fixes are now available in Hindi and Marathi (`evidara/i18n.py`), not just the UI chrome and analyst summary. Scan requests accept `lang`, and `GET /api/scans/{id}` plus both exports accept `?lang=hi|mr`; reports stay stored in English and translate on read. Switching the language picker with a report open re-renders it immediately. Evidence specifics (file locations, counts, package/cipher names) are preserved in the translated text.
- Code scans can run asynchronously (`POST /api/code-scans/async`, same job polling as website scans), so the page no longer blocks for up to two minutes; the UI shows live elapsed seconds.
- Code-scan scores now account for how often a risky pattern occurs (`occurrences`, capped bonus per finding) and count vulnerable packages beyond the 15 listed, so different repositories no longer collapse onto identical scores. Website scoring is unchanged.
- Demo mode samples now vary deterministically per target instead of returning one identical sample report for every address.
- Report view strings (severity/confidence chips, meta line with localized dates, toasts, errors, unlock text) are localized; the score ring animates (respecting reduced-motion).

## 2026-12-27 — audit follow-up: async jobs, privacy, i18n, accuracy depth

- Async website scans (`POST /api/scans/async` + `GET /api/scan-jobs/{id}` polling) with elapsed-time progress in the UI; the synchronous endpoint is unchanged for compatibility. Code scans remain synchronous.
- Early report deletion (`DELETE /api/scans/{id}` + Delete button, unlock-gated when the paid tier is on), `python -m evidara backup` snapshots, `/metrics` counters and `X-Request-ID` correlation in logs.
- Accuracy depth: COOP/COEP header checks, weak TLS cipher detection, CAA/MTA-STS/TLS-RPT presence, RFC 9116 `security.txt` Contact/Expires validation, generic hardcoded-credential detection in web bodies and config files, and OSV ecosystems for RubyGems, crates.io, Go and Maven.
- Summaries and UI chrome now in English, Hindi and Marathi (finding texts followed in the next entry).
- CI/CD: coverage gate (75% of `evidara/`), clean mypy run, pip-audit (Pillow CVE-2026-137940 ignored until a fix ships), CodeQL, Trivy secret/image scans, Python 3.14 matrix, nightly badssl live-accuracy smoke, tag-driven releases, pre-commit hooks, and `vercel.json` disabling the legacy Vercel Git integration that failed every PR check.
- Tests: 132 passed + 4 live-network smoke tests skipped outside nightly; browser collection covered with a fake Playwright (browser_scan coverage 38% -> 84%); `httpx2` adopted for the test client (Starlette deprecation resolved).

## 2026-12-27 — hardening, accuracy and deployment pass

- Browser observation: target-host Chromium pinning, per-request host revalidation, capped response-body capture, same-registrable-domain (api.*) endpoint analysis, 2xx sensitive-field detection including `access_token`-style keys.
- Execution: website and code scans both run in environment-scrubbed disposable subprocesses with process-group kills and internal budgets so optional stages return partial findings instead of losing the report.
- Accuracy: www/apex canonical redirects allowed and re-pinned (redirect queries stripped), expired certificates classified correctly, SameSite value validation, multi-CSP frame-ancestors handling, DMARC whitespace tolerance, deduplicated DNS-incomplete findings, bounded-GET security.txt probe.
- Code scans: live clone disk quota, config/text-file secret scanning, minified-line windowing, expanded secret formats, batched/validated OSV checks with explicit incomplete results (incl. Pipfile.lock).
- Platform: fail-fast config validation with trusted-proxy-aware rate limiting, WAL SQLite with logical read-side expiry and `user_version` migrations, cookie-based report unlock (`POST /api/scans/{id}/unlock`, legacy `?unlock=` links auto-exchanged), docs gating, HSTS/Permissions-Policy on the app itself.
- Deployment/CI: Docker image installs `git` (optional Playwright via `INSTALL_BROWSER=1`), healthcheck and hardened Compose; CI matrix Python 3.11-3.13 with `pip check` and a Docker build/health smoke; Dependabot for pip/actions/docker.

## Unreleased — brand and documentation

- Added original perimeter-K vector lockups, symbol, favicon and social artwork.
- Reworked README around verified capabilities, explicit feature status, architecture, setup, privacy and launch gates.
- Added brand guidelines, scanner methodology, project status and a credential-free environment reference.
- Preserved the application, earlier assets and proprietary licensing.
- Verified 67 tests, Ruff, dependency consistency and wheel build; checked SVG XML/vector bounds, local document/image links, PNG dimensions and rendered Mermaid diagrams. No dedicated type checker is configured; no new public deployment or full accessibility audit was performed.

## 2026-10-31 — engineering audit

- Added database readiness, safe storage failures and deterministic connection cleanup.
- Added process scan admission limits, response/retry budgets and core-transport failure handling.
- Fixed narrow-screen overflow and fragment report navigation; patched build/test tool advisories.
- Added operations and production-audit documentation. See commit f70cd4f for the detailed changes and evidence.

## 2026-10-30 — scanner and report improvements

- Improved DNS, TLS, header, cookie and mixed-content precision; added consent-first CLI.
- Added local PDF exports, print/filter behavior and approved 90-day report expiry.
- Fixed installable-package static assets. See commit b1c9d68.

## Reliability pass
- Parent-enforced whole-scan subprocess deadline for API/CLI; no report is saved on timeout.
- Enforce 8 KiB actual mutation bodies before JSON parsing and finite scan timing configuration.

## Unreleased

- Exposed secret check for public page code; booking email button; disclosure version updated.
- Ownership verification and deep checks; disclosure version v3.
- Public GitHub code scan and browser-observed checks for verified sites.
- Rule-based priority analyst with English and Hindi summary.
- Free and paid report views with operator-issued unlock codes.
- Redesigned interface (tabs, bundled Inter font, redesigned report), demo mode, bare-address input fix, browser-scan slow-request fix.

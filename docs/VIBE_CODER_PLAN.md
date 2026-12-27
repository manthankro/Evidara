# Evidara for Vibe Coders — Product & Engine Plan

**One-line pitch:** *Built your app with AI? Evidara audits it like a security engineer — then fixes it, verifies the fix, and gives you a simple summary.*

**Status:** Phase 1 built (2026-12-27) — framework detection, deep rules v1 (14), verified fix-pack endpoint + report UI. Phases 2–4 remain planned below. Builds on the existing scanner, scoring, paywall, and
EN/HI/MR reporting. Nothing in this plan weakens the current safety rules
(consent-first, read-only, never stores secret values, deterministic output).

---

## 1. The problem (why now)

Millions of people now ship websites/apps built with AI tools (Cursor, Lovable,
Bolt, Replit, v0, ChatGPT-generated code). These apps work — but the security
steps are usually forgotten because the AI (and the builder) focused on features:

| Typical vibe-coded mistake | Real-world effect |
|---|---|
| API keys / DB passwords hardcoded, or shipped to the browser (`NEXT_PUBLIC_*`, client JS) | Anyone can steal the key and empty the account/database |
| `.env` committed to GitHub | Same, plus it stays in git history forever |
| SQL built by joining text (`"SELECT ... " + input`) | SQL injection — full database dump |
| `innerHTML` with user data, no escaping | XSS — steal sessions of every visitor |
| Login check missing on some backend routes ("the UI hides the button, so it's safe") | Anyone can call the API directly and read/delete others' data |
| Tokens stored in `localStorage`, JWT never verified properly | Session hijacking |
| Debug mode on, stack traces shown to users | Free information for attackers |
| CORS `*`, no rate limiting, weak/no password rules | Abuse, spam, credential stuffing |
| Outdated packages with known CVEs | Known exploits applied automatically by bots |
| "Glitches": N+1 queries, unbounded lists, missing pagination | Slow app, crashes under load, surprise hosting bills |

Security scanners today either overwhelm these builders with jargon or only
check response headers. The gap: **precise audit + actual fixes + simple summary**.

## 2. The product: Scan → Drill → Fix → Verify → Summary

One flow for a GitHub repo (website scans keep working as today):

1. **Scan** — today's fast pattern scan (secrets, risky patterns, vulnerable deps).
2. **Drill** — deep, precise audit (Section 3). Every finding carries exact
   `file:line`, the offending snippet (never secret values), *why* it is
   exploitable, and a confidence level.
3. **Fix** — the fix engine generates real patches (Section 4):
   - **Auto-fix** (high-confidence, templated): downloadable git patch.
   - **Guided fix**: exact step-by-step instructions with code snippets per framework.
   - **Manual**: flagged clearly as "needs a developer / security review".
4. **Verify** — the patched copy is re-scanned in a sandbox: finding must be
   gone, no new findings, patched files must still parse. Score shows
   *before → after* (e.g. 62 → 94).
5. **Summary** — plain-language report in EN/HI/MR: what was wrong, what we
   fixed, what still needs a human, and who to contact. PDF + JSON export.

## 3. The deep engine ("precise and consistent")

Design rules inherited from the current codebase and extended:

- **Deterministic**: same repo ⇒ same findings, same patches, every time.
  Versioned rule registry (`RULESET_VERSION`); a labeled accuracy corpus with a
  ≥99% gate before any rule ships (same discipline as `tests/test_accuracy.py`).
- **Evidence-first**: no finding without file:line + snippet; confidence
  (high/medium/low) from reachability/plausibility checks, not vibes.
- **Static only**: scanned code is never executed. Clones are temporary and
  deleted; patches are produced and verified in a disposable copy.

### Layers

1. **Inventory** — detect languages & frameworks (Next.js, React/Vite, Express,
   Django, Flask, FastAPI, Laravel, plain PHP…), entry points, routes,
   data-access code, env usage. Fixes/suggestions are framework-specific.
2. **Deep rules** (v1 target list, ~25):
   - Secrets in client bundles & `NEXT_PUBLIC_*` keys; committed `.env`.
   - Injection: SQL string-building, shell command building, template injection.
   - XSS: `innerHTML`/`dangerouslySetInnerHTML`/`v-html` with user data.
   - Auth gaps: mutating routes with no auth middleware/decorator nearby;
     IDOR hints (object fetched by id without owner check).
   - Session/token misuse: JWT in `localStorage`, unverified JWT decode,
     non-expiring tokens.
   - Config: CORS `*` with credentials, debug on, error leakage, missing
     security headers (per-framework snippet), missing rate limit on auth routes.
   - Uploads: unrestricted file upload hints; path traversal in file serving.
   - SSRF/open-redirect patterns; `eval`/code execution from input.
   - Crypto misuse: MD5/SHA1 for passwords, `Math.random` for tokens, ECB mode.
   - Dependencies: OSV advisories + outdated majors with fixed versions available.
3. **Attack-path notes** — chain simple findings into one sentence a human
   understands: *"A stranger can read any customer's orders: the route has no
   login check and fetches by id."* (Generated from structured rule facts —
   no AI model, fully deterministic.)
4. **Glitch rules (Phase 3)** — N+1 query loops, unbounded `find()`/lists
   without pagination/limit, sync blocking calls in request handlers,
   missing indexes hints on hot query fields.

### Precision safeguards

- Per-rule false-positive suppressions (e.g. test fixtures flagged separately
  and de-weighted; comments/strings excluded via proper parsing where feasible).
- Dedupe by (rule, file, line); occurrences counted (already in scoring).
- Every fix template ships with before/after unit fixtures; a fix that
  re-scan can't verify is demoted to "guided".

## 4. The fix engine

| Tier | Example | Delivery |
|---|---|---|
| **Auto-fix** | Move secret to env + rotate warning; add `.gitignore` rules; remove committed `.env` from index (patch); parameterize a known-shape SQL concat; add `helmet`/security-headers middleware; set `Secure/HttpOnly/SameSite` cookie flags; replace `Math.random` token with `crypto.randomBytes`; CORS `*` → env allow-list | Downloadable `.patch` + apply command (`git apply`) + rollback note |
| **Guided fix** | Add login check to a route (framework-specific snippet); paginate an unbounded query; upgrade a package (version bump + changelog note) | Step-by-step in report (EN/HI/MR) with copy-paste code |
| **Manual** | Auth/business-logic redesign, payments flow | Clear flag + "hire a security review" path |

**Verification loop (the trust core):** apply patch to the disposable clone →
re-run relevant rules → parse-check patched files → score delta. The user only
ever receives patches that *provably* removed the finding in verification.
Phase 2 adds one-click **GitHub App**: Evidara opens a pull request with the
fix branch — user reviews and merges. Nothing is ever pushed without approval.

## 5. Summary report (the thing people actually read)

- Headline score before → after, in plain words ("8 dangerous problems found.
  We fixed 6 automatically. 2 need your developer.").
- Attack-path sentences (Section 3) in EN/HI/MR.
- Fixed / guided / manual lists with owner + effort ("Quick fix", "Needs a developer").
- "What we could not check" honesty box (as today).
- PDF export for sharing with clients/employers.

## 6. How it earns (monetization)

| Tier | Price idea (India-first) | Includes |
|---|---|---|
| Free | ₹0 | Website scan + basic repo scan, top findings |
| **Fix Pack** (one-time, per repo) | ₹499–1,499 | Deep drill audit + downloadable verified fix patch + before/after summary PDF |
| Pro (subscription) | ₹999/mo | Unlimited repos, weekly re-audit, alerts when new issues appear, guided fixes |
| Agency | ₹4,999/mo | Many client repos, white-label PDF reports, priority support |

Why people pay: the Fix Pack replaces 2–5 hours of developer time (or a ₹15k+
security consultant) for less than a team lunch. The before→after score is the
proof that makes the purchase feel safe. Existing paywall/unlock machinery is
reused; tiers slot into the current lock model.

**Go-to-market (honest, scrappy):** free scanner as lead magnet; "vibe-coded?"
landing content for Cursor/Lovable communities; YouTube/Instagram demos
("I scanned a Lovable app — it leaked its database key"); agency partnerships.

## 7. Roadmap

- **Phase 1 — Fix Pack MVP:** inventory/framework detection; deep rules v1
  (~25); auto-fix templates for top 10; sandbox verify + score delta;
  summary report; Fix Pack paywall. *Success gate: ≥99% corpus accuracy;
  ≥90% of auto-patches verify clean.*
- **Phase 2 — One-click PRs:** GitHub App OAuth; dependency-upgrade patches;
  `.env.example` generation; guided-fix library per framework.
- **Phase 3 — Glitches & monitoring:** performance rules; recurring scans +
  alerts; team/agency tier; white-label PDFs.
- **Phase 4 — Assisted drafting:** model-drafted fixes for non-templated
  findings, always verified by re-scan before delivery; multi-file refactors.

## 8. Safety, trust, legal guardrails

- Permission/consent flow stays mandatory; public repos only until GitHub App
  OAuth (Phase 2) — private repos then work *with the owner's explicit grant*.
- Static analysis only; repo code never executed; clones deleted after scan.
- Secret values never stored, echoed, or put in patches (fixes reference env vars).
- Patches are suggestions the user applies/reviews — Evidara never merges to
  `main` itself. Rollback instructions included with every patch.
- Honest limits stated in every report: static checks cannot prove
  exploitability or replace a manual penetration test. HI/MR texts need
  native-speaker review before customer use.

## 9. Immediate build plan (Phase 1, in order)

1. `evidara/frameworks.py` — detect stack from manifest files; fixture tests.
2. `evidara/deep_audit.py` — rule registry v1 with evidence + confidence;
   corpus cases in `tests/test_accuracy.py` style (≥99% gate).
3. `evidara/fixpack.py` — templated patches for top-10 rules; apply-in-tempdir;
   re-scan verification; unified-diff generation.
4. Wire into code-scan flow: findings gain `fix_type` + `patch` fields;
   report shows before→after; PDF/JSON include fix pack section.
5. Pricing gate: deep audit + fix pack behind existing unlock flow ("Fix Pack").
6. Docs: README/API/CHANGELOG updates; demo samples extended (clearly labeled).

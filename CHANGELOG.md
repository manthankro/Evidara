# Changelog

Entries describe repository work, not published releases or production deployments.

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

# Security policy

## Safe use

Evidara is designed for owner-authorized passive checks of public website and DNS configuration. Use it only for domains you own or have explicit written permission to assess. Do not use it to test third-party systems without permission.

The scanner does not attempt authentication, exploit vulnerabilities, brute force credentials, bypass access controls, or inspect private content. Do not add active probing without a separate safety review and explicit product scope.

## Report a vulnerability

Use GitHub's private vulnerability reporting for this repository:
<https://github.com/manthankro/Evidara/security/advisories/new>.
Do not include secrets or customer data in a public issue. Include reproduction steps, impact, and a safe proof of concept.
(Repository maintainers: enable it under Settings -> Security -> "Private vulnerability reporting" if the form is unavailable.)

Maintainer settings checklist (Settings -> Security / Branches): enable private vulnerability reporting, Dependabot alerts, and automated security fixes; protect `main` requiring the CI checks; disable CodeQL default setup (the advanced workflow in ci.yml covers it; running both duplicates scans) — until then, dismiss the one remaining default-setup alert in `evidara/execution.py` (clear-text logging at the child-process `print`) as a false positive: stdout there is the parent pipe, findings pass through the `_redact_findings` field allowlist, and matched secret values are never emitted, and disconnect any legacy Vercel Git integration for this repository (`vercel.json` sets `git.deploymentEnabled: false`, but removing the project link is cleaner — this app is not deployed on Vercel).

## Operational guidance

- Keep secrets out of Git and rotate any credential that was committed.
- Restrict access to scan reports and consent records.
- Use TLS, strong authentication, backups, and least privilege in production.
- Live reports expire after the approved 90 days and can be deleted early by the link holder (unlock cookie required when the paid tier is enabled) via `DELETE /api/scans/{id}` or the report page's Delete button. Define protected backup retention before onboarding customers.

See [scanner methodology](docs/SCANNER_METHODOLOGY.md) for implemented safeguards and limits, and the [production audit](docs/PRODUCTION_AUDIT.md) for open launch gates.

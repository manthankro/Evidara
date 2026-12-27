# Security policy

## Safe use

Evidara is designed for owner-authorized passive checks of public website and DNS configuration. Use it only for domains you own or have explicit written permission to assess. Do not use it to test third-party systems without permission.

The scanner does not attempt authentication, exploit vulnerabilities, brute force credentials, bypass access controls, or inspect private content. Do not add active probing without a separate safety review and explicit product scope.

## Report a vulnerability

Use GitHub's private vulnerability reporting for this repository:
<https://github.com/manthankro/Evidara/security/advisories/new>.
Do not include secrets or customer data in a public issue. Include reproduction steps, impact, and a safe proof of concept.
(Repository maintainers: enable it under Settings -> Security -> "Private vulnerability reporting" if the form is unavailable.)

## Operational guidance

- Keep secrets out of Git and rotate any credential that was committed.
- Restrict access to scan reports and consent records.
- Use TLS, strong authentication, backups, and least privilege in production.
- Live reports expire after the approved 90 days. Define an operator process for early deletion/revocation and protected backup retention before onboarding customers; no user-facing deletion interface exists.

See [scanner methodology](docs/SCANNER_METHODOLOGY.md) for implemented safeguards and limits, and the [production audit](docs/PRODUCTION_AUDIT.md) for open launch gates.

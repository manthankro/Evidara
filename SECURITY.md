# Security policy

## Safe use

KavachScan is designed for owner-authorized passive checks of public website and DNS configuration. Use it only for domains you own or have explicit written permission to assess. Do not use it to test third-party systems without permission.

The scanner does not attempt authentication, exploit vulnerabilities, brute force credentials, bypass access controls, or inspect private content. Do not add active probing without a separate safety review and explicit product scope.

## Report a vulnerability

For a suspected vulnerability in KavachScan, contact the repository owner privately through GitHub. Do not include secrets or customer data in a public issue. Include reproduction steps, impact, and a safe proof of concept.

## Operational guidance

- Keep secrets out of Git and rotate any credential that was committed.
- Restrict access to scan reports and consent records.
- Use TLS, strong authentication, backups, and least privilege in production.
- Delete customer scan data on request and define retention before onboarding real customers.

# Privacy and security notes

## Current MVP behavior

- Requests a URL and affirmative permission statement.
- Stores the URL, domain, consent timestamp, findings, score, and timing in SQLite.
- Does not store passwords, page bodies, forms, query strings, or customer data from the target.
- Uses a small in-memory rate limit that resets when the process restarts.
- Generates unguessable report identifiers; anyone with the link can view a report.
- Has no login, payment, email notification, analytics, or third-party AI integration.

## Before a real pilot

- Publish reviewed privacy terms and a deletion process.
- Set and communicate retention periods.
- Restrict report links and database access.
- Use TLS in transit and encrypted backups at rest.
- Add durable abuse controls, production egress restrictions, monitoring, backups, and incident response.
- Review provider data regions and subprocessors.
- Have Indian counsel review DPDP positioning and obligations. This project is not legal advice, and no scan result establishes compliance.

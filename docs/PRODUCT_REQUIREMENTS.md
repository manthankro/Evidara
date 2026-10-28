# Product requirements and plan traceability

## Product promise

For a business owner who has authorized a scan, KavachScan produces an understandable snapshot of selected public website and email security signals and gives practical remediation guidance.

## MVP requirements

| ID | Requirement | Status |
| --- | --- | --- |
| PR-01 | Landing page explains value, limits, and consent | Implemented |
| PR-02 | Scan requires explicit affirmative consent | Implemented |
| PR-03 | Accept only public HTTP/HTTPS targets | Implemented with DNS/IP checks |
| PR-04 | Restrict scanning to passive, read-only checks | Implemented |
| PR-05 | Set bounded timeouts and request limits | Implemented |
| PR-06 | Check common security headers and cookie flags | Implemented |
| PR-07 | Check TLS validity, certificate expiry, and TLS 1.0/1.1 negotiation | Implemented |
| PR-08 | Check SPF, DMARC, MX, and common DKIM selectors | Implemented |
| PR-09 | Check mixed content, security.txt, technology exposure | Implemented |
| PR-10 | Score by plan severity weights and explain findings | Implemented |
| PR-11 | Record timestamped consent and scan metadata | Implemented |
| PR-12 | Do not persist page bodies or credentials | Implemented |
| PR-13 | Allow report retrieval and JSON export | Implemented |
| PR-14 | Local run, Docker run, and CI configuration | Implemented |
| PR-15 | PDF export, recurring monitoring, and alerting | Planned |
| PR-16 | English, Hindi, and Marathi reports | Planned |
| PR-17 | Accounts, plans, billing, and multi-tenant roles | Planned |
| PR-18 | Reseller and white-label dashboard | Planned |
| PR-19 | DPDP readiness materials and templates | Planned; legal review required |

## Acceptance journey

1. Visitor reads that only authorized public sites may be scanned.
2. Visitor enters an HTTP(S) URL and confirms consent.
3. Service validates the URL and public DNS resolution.
4. Scanner makes bounded passive requests and DNS lookups.
5. Report shows score, grade, severity, explanation, fix, and likely owner.
6. Visitor can retrieve, share, or export the report.

## Discovery questions

- Which initial segment has urgent pain and a clear budget?
- Is the buyer the business owner, website agency, or IT provider?
- Does a static scan lead to paid help, or is monitoring itself valuable?
- How often are alerts useful without creating noise?
- Which local language improves trust and completion?

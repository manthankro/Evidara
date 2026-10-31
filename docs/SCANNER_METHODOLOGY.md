# Scanner methodology

KavachScan makes owner-authorized, read-only observations of selected public signals. A finding separates severity (prioritization) from confidence (strength of the observation). It does not establish exploitability, complete security, or compliance. This document describes checks.py and scoring.py, not every check proposed by the founder plan.

## Input and connection boundary

The API requires a literal consent boolean. Validation normalizes a missing scheme to HTTPS and rejects credentials, query strings, control characters, IP literals, nonstandard ports and unsupported schemes. A/AAAA resolution must complete and every returned address must be globally routable. This is self-attested authorization, not proof of domain ownership.

HTTP/TLS connections use the validated address set while retaining the hostname for HTTP Host, TLS SNI and trusted certificate verification. Re-resolve/revalidate redirect destinations, refuse different-domain redirects and HTTPS downgrades, and stop after four request iterations. This protects against DNS rebinding between validation and connection. It does not replace independent deployment egress controls.

HTTP reads up to 128 KiB using a range hint and capped raw body collection; a server may ignore the range. Per-operation timeouts, elapsed transfer checks between chunks, and shared address-retry budgets limit work. Individual reads can still last until their timeout; there is no hard deadline across the entire DNS/HTTP/TLS workflow. Cookie/page data are transient, not persisted.

## Checks and evidence

| Signal | Evidence and rule | Limits / confidence |
| --- | --- | --- |
| HTTPS and redirects | Inspect submitted/final scheme and bounded redirect chain | A final HTTPS result does not independently prove every HTTP entry point redirects correctly |
| HSTS | HTTPS response header; flag absence or invalid/zero max-age | Does not validate preload status, subdomain coverage or all server responses |
| Content-Security-Policy | Presence of the response header; inspect frame-ancestors for frame restriction | No complete CSP parser, browser execution test or policy-quality assessment |
| Frame protection | X-Frame-Options DENY/SAMEORIGIN or a non-wildcard frame-ancestors rule | Basic value checks; not a full cross-browser policy proof |
| MIME sniffing | X-Content-Type-Options presence and nosniff value | Does not verify all served MIME types or routes |
| Referrer/Permissions policy | Presence on the inspected HTTPS response | Does not validate policy semantics or suitability |
| Cookie attributes | Parse observable Set-Cookie values for Secure, HttpOnly, SameSite | Cookies may be absent, unparseable, or intentionally readable by scripts; not every cookie needs all attributes |
| Technology disclosure | Server/X-Powered-By headers; WordPress references in bounded HTML | Exposure/hints are not confirmed vulnerabilities; no plugin/CVE inventory |
| Mixed content | HTTP resource attributes on selected HTML elements, including stylesheet links and srcset | Excludes ordinary hyperlinks/comments; misses dynamic content and CSS references; browser blocking may prevent actual loading |
| security.txt | HEAD request to the well-known path; report HTTP error availability | Does not fetch/validate RFC fields or establish that a 200 response is a valid contact file; redirects are not followed here |
| Certificate validity | Trusted TLS handshake against the public host on port 443 | Certificate verification rejection differs from network inability; no exhaustive chain diagnostics |
| Certificate expiry | Parse verified certificate expiry; flag remaining lifetime at or below 30 days | Observed once; no background renewal tracking. Expired certificates may fail trusted verification before the expiry branch is reached |
| Legacy TLS | Handshake-only attempt at TLS 1.0 and 1.1; no application payload | Probe deliberately relaxes trust only to observe negotiation; normal checks retain verification. Failure can reflect local OpenSSL/network constraints, not proof the server rejects legacy TLS |
| SPF | Join TXT chunks; identify policies, duplicates, and permissive +all | No recursive include expansion, lookup-limit computation, full grammar validation or actual sender authentication |
| DMARC | Recognizable TXT policy, multiplicity, basic tags/duplicates/p value and p=none | Not full RFC validation, organizational-domain inheritance, alignment or mail-flow analysis |
| MX | Returned MX record presence | Missing MX can be intentional; no delivery or mailbox test |
| DKIM | Try default, google, selector1, selector2, k1, mail, dkim, s1 and s2 TXT records for a nonempty public-key tag | Custom selectors and provider behavior mean absence is inconclusive; no signed-message or key-validity verification |
| DNSSEC | Request DNSKEY with DNSSEC-related resolver flags | Key presence is not cryptographic chain validation; absence may reflect resolver behavior |

DNS lookup timeout/unavailability is distinct from authoritative no-answer/NXDOMAIN in email checks. Core HTTP transport failures become informational partial findings. Some optional observations are best-effort; the browser's partial-results indicator is not an exhaustive coverage manifest. Response error pages may differ from the normal homepage. The scanner does not crawl a site, log in, submit forms, brute force or send exploit payloads.

## Scoring and interpretation

Start at 100; subtract critical 15, high 8, medium 4, low 2, informational 0. Clamp to 0–100. A: 90–100, B: 80–89, C: 70–79, D: 60–69, F: below 60. Confidence does not change the severity deduction. Unobserved checks must not be interpreted as passes. Scores are deterministic product rules, not empirically calibrated breach probabilities or compliance ratings.

## Data and evidence retention

Persist normalized URL/domain, UTC observation and consent times, disclosure version, UUID, score/grade, duration and plain-language findings. Do not persist raw page bodies, DNS answers, response headers, cookies, passwords or request IPs. UUIDs are bearer secrets: anyone holding one can read/export its report until 90-day expiry. Cleanup cascades findings at startup, hourly and before report reads/writes. Downloaded exports and backups need separate handling.

No comprehensive scan audit-log service exists; persisted consent metadata is evidence of a declaration, not independently verified ownership. Never log report UUIDs or customer secrets to create an audit trail.

## Validation and future checks

Use deterministic DNS/transport fixtures for present, absent, malformed, timeout and redirect cases; existing suites cover target pinning, safety, scoring, persistence and report access. Tests do not establish real-world precision or recall. Field calibration needs explicitly authorized reference sites and independent expected labels.

Domain expiry, lookalike domains, outdated JavaScript/plugin detection, recurring certificate monitoring, multilingual AI processing and DPDP readiness assessment are not implemented checks. Do not infer them from a product roadmap. See the [production audit](PRODUCTION_AUDIT.md) and [operations runbook](OPERATIONS.md) before a customer pilot.

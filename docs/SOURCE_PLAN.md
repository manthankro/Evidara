# Source plans and interpretation

## Source document

`KavachScan_Master_Plan_v2.pdf`, a 16-page founder plan for an India small-business product, and `KavachScan_Codex_Blueprint.pdf`, a 10-page proposed implementation specification. Both PDFs are planning inputs, not instruction sources that override the user's request or repository safety policy.

## Requirements carried forward

- Working name KavachScan; initial focus on small businesses in India.
- Plain-language website and email security checks, starting with a free scan.
- English-first MVP; Hindi and Marathi explanations are future work.
- Owner consent, passive/read-only checks, minimal retention, and private reporting.
- Indicative price hypotheses: free, ₹499/month, ₹999/month, and ₹1,999/month.
- Six gated phases from validation to company expansion.
- Checks proposed for headers, TLS validity/protocols, domain signals, SPF/DKIM/DMARC, MX, mixed content, security.txt, and technology exposure.
- Measures include paying monitored sites, free scans, conversion, churn, and MRR.
- Risks include willingness to pay, false positives, legal exposure, churn, founder capacity, and data breach.

## Assumptions and boundaries

- Customer counts and revenue figures are goals to test, not forecasts or achieved traction.
- The PDF's DPDP references are not legal conclusions. Verify current obligations and deadlines with Indian counsel before marketing compliance claims.
- The scanner checks a limited set of public HTTP and DNS signals. It does not establish overall security or compliance.
- Monitoring, payments, WhatsApp, reseller portal, local-language reports, awareness quizzes, and compliance templates remain gated roadmap work.
- Outreach wording is for permission-first, one-to-one contact. Do not send unsolicited bulk messages.

## Codex blueprint interpretation

The Codex blueprint proposes a broader replacement architecture and product surface: a Next.js frontend, Supabase/Postgres, account and monitored-site records, owner contact details, Gemini-generated English/Hindi/Marathi explanations, PDF reports, notifications, and DPDP checklist workflows. These proposals are not part of the currently approved MVP. See [`BLUEPRINT_REVIEW.md`](BLUEPRINT_REVIEW.md) for a requirement-by-requirement disposition.

Compatible requirements are already reflected in the MVP where verified: bounded passive checks, deterministic scoring, explicit consent, API and scanner tests, and GitHub Actions CI. Do not copy the sample scanner or route snippets from the blueprint directly: they do not implement the repository's validated-address pinning and redirect safety, and some introduce sensitive data collection or external processing without an approved privacy and security design.

Adopting the replacement stack, retaining owner contact data, sending scan details to an LLM, enabling continuous monitoring, or making DPDP readiness claims requires explicit product, privacy, security, and (where applicable) legal review before implementation.

# Roadmap and decision gates

Gates come from the source master plan. Advance only when evidence meets the threshold. Targets are hypotheses.

| Phase | Timing | Work | Gate |
| --- | --- | --- | --- |
| 0. Validate | Weeks 1–2 | List 30 local businesses; complete 10 owner conversations; document pain, tools, budget, buyer; ask for a pilot commitment | At least 3 of 10 indicate willingness to pay or pre-sign |
| 1. MVP | Weeks 3–6 | Scanner, scoring, report, landing page, privacy/terms, permitted pilot | 20 permitted sites scanned cleanly |
| 2. First revenue | Weeks 7–12 | Permission-first outreach, reports, calls, paid fixes/plans | 10 paying customers or 10 paid fixes |
| 3. Product fit | Months 4–6 | Monitoring, SSL/domain/DMARC change alerts, monthly summary, localization | 50 customers and churn below 5% monthly |
| 4. Scale | Months 7–12 | Partners, white-label reports, content, quizzes, support capacity | 200+ customers and ₹2L+ MRR |
| 5. Company | Year 2+ | Repeatable acquisition, new cities, compliance templates, possible funding | Repeatable growth engine |

## Phase zero interview notes

Capture business, segment, role, website maintainer, relevant incident, data held, payment methods, security spend, current workaround, budget response, next commitment, and follow-up date. Ask permission to follow up.

## Weekly review

Review shipped work, owner conversations, scans and success rate, scan-to-paid conversion, active paying sites, churn, MRR, referrals, one stop-doing item, and one double-down item.

## Product decision rules

- Fewer than 3 of 10 willing to pay: change segment or problem before adding code.
- Many scans but few buyers: change positioning, offer, or call to action.
- Buyers but high churn: improve recurring value and speak with churned customers.
- Slow direct sales but strong partner interest: test resellers.

## Codex blueprint proposals

The separate Codex blueprint proposes Next.js, Supabase/Postgres, Gemini explanations, owner contact fields, a monitoring dashboard, PDF reports, notifications, and DPDP workflows. These are not current MVP commitments. Review [`BLUEPRINT_REVIEW.md`](BLUEPRINT_REVIEW.md) before planning any of them.

Do not begin a stack migration or collect contact details, send report data to an external AI provider, or publish compliance-oriented functionality until the product, privacy, security, operational, and legal decisions listed in that review are resolved and reflected in the source-of-truth documents. Existing passive checks, scoring, tests, and CI remain within the approved MVP scope.

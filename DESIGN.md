# Evidara Design System and UX Specification

**Status:** MVP visual and interaction source of truth  
**Last reviewed:** 2026-10-28

## Visual direction

Evidara should feel calm, capable, and approachable to a small-business owner. Keep the existing warm paper background, deep green actions, restrained lime accents, white content surfaces, and plain language. Avoid generic gradients, decorative dashboards, fake trust badges, unverified customer logos, and alarmist security visuals.

### Design principles

1. Explain permission, scan limits, and report-link privacy before the relevant action.
2. Pair every finding with a practical next step and likely owner.
3. Use calm hierarchy; severity is visible without sensationalism.
4. Never imply that a score certifies security or compliance.
5. Make the scan and report work equally well on mobile and desktop.

## Color tokens

Use semantic tokens consistently; do not add one-off colors without updating this source of truth.

| Token | Value | Use |
| --- | --- | --- |
| `ink` | `#14251F` | Main text and headings |
| `muted` | `#67766F` | Supporting text |
| `green` | `#174D3B` | Primary action, brand mark, links |
| `green-hover` | `#216348` | Primary action hover |
| `lime` | `#C8EF7A` | Small brand accent only |
| `paper` | `#F7F8F3` | Page background |
| `white` | `#FFFFFF` | Cards and navigation surfaces |
| `line` | `#E1E7DF` | Borders and separators |
| `danger` | `#B84B42` | Critical/high findings and errors |
| `warning` | `#9B6A16` | Medium findings and warnings |
| `success` | `#41604E` | Neutral positive guidance; never a security guarantee |

Do not convey a finding or state through color alone. Pair color with visible text and semantic markup.

## Typography

- Use a system sans-serif stack; avoid a hosted-font dependency in the MVP.
- Use strong, compact headings and comfortable body line-height.
- Body text is generally 14–17 px; essential consent/privacy information must not be relegated to tiny fine print.
- Use sentence case, short paragraphs, and familiar language. Expand acronyms in user-facing explanations.
- Use tabular numerals for scores and durations where available.

## Spacing, shape, and layout

- Use a 4 px base scale: 4, 8, 12, 16, 24, 32, 48, 64.
- Main content maximum width is approximately 1,180 px, centered with 24–28 px desktop gutters.
- Standard card padding is 20–30 px, reducing to 18–22 px on narrow screens.
- Controls are at least 44 px high. Use 8–12 px radii for controls and 12–18 px for cards.
- Keep borders light and functional; use shadows sparingly.
- On wide screens the score may sit beside findings; on mobile stack the score first and findings next.

## Reusable components

### Header and brand

Text wordmark and simple mark; the home link has an accessible name. The MVP has no account navigation.

### Eyebrow label

Small uppercase context label. Never use it for essential instructions that are otherwise hard to read.

### Scan form

- Explicitly labeled URL input with an example placeholder.
- Consent checkbox with the complete authorization and scope statement adjacent to it.
- Consent is never checked by default.
- One primary action, disabled during submission.
- Inline status area with an appropriate live-region role.

### Score summary

Show score out of 100 and grade as text. Describe it as a snapshot of selected public signals. Never call a high score “secure.”

### Finding card

Display severity, confidence, title, explanation, “What to do” remediation, and likely owner in the same order for every finding. Severity remains a text label, not only a colored pill.

### Empty state and secondary actions

When no findings are returned, say so neutrally and explain that this does not establish security. JSON download and copy-link actions are secondary. Announce copy success/failure; on failure keep the report visible and usable.

## Navigation and forms

- MVP uses a single landing route and an in-page report state; do not add complex navigation.
- The brand returns to the home route.
- Use native form semantics and browser validation where useful, with server validation as the source of truth.
- All controls are keyboard reachable and show visible focus.
- Place errors beside the relevant field/action and do not rely on color alone.
- Preserve the entered URL after recoverable request failures where safe.

## Loading, empty, success, and error states

- **Idle:** normal action label and concise disclosure.
- **Loading:** disable duplicate submission, show a spinner and “Checking…” text, and announce that public checks are running. Do not show a fabricated percentage.
- **Success:** display the report and announce that it is ready. Use gentle scrolling only when reduced motion is not requested.
- **Empty findings:** neutral copy; never imply a clean bill of health.
- **Validation error:** actionable copy and an announced message.
- **Rate limited or unavailable:** explain retry behavior without revealing infrastructure details.
- **Missing report:** stable not-found state with a route back to the home page.
- **Clipboard error:** announce that automatic copying is unavailable; do not hide the report.

## Interactions and animation

- Use quick transitions only where they clarify hover or focus.
- No animation delays task completion or represents unmeasured scan progress.
- Respect `prefers-reduced-motion` for spinners and scroll behavior.
- Buttons expose hover, focus-visible, active, and disabled states.

## Responsive behavior

- Desktop: two-column hero and score/findings layout.
- Tablet: stack the hero; constrain form width; show findings at full width.
- Mobile: one-column cards, wrapping report actions, readable consent, and no horizontal scrolling.
- Touch targets should be at least 44 by 44 CSS pixels where practical.
- Verify at 320 CSS px and 200% zoom without loss of content or function.

## Accessibility

Target WCAG 2.2 AA for the user-facing experience.

- Use semantic landmarks and heading hierarchy, with one primary `h1` per page.
- Programmatically associate labels with fields; consent is a real checkbox.
- Support keyboard operation and visible `:focus-visible` treatment.
- Meet WCAG AA contrast for text; keep controls and focus indicators distinguishable.
- Announce asynchronous status and errors through suitable live regions without unexpected focus changes.
- Use meaningful link/button names, alt text for informative imagery, and hidden semantics for decoration.
- Before a public pilot, test keyboard-only use and at least one screen-reader/browser combination.

## Page-level layout guidance

### Home / scan

1. Header with brand and short contextual note.
2. Hero explaining value and limitations.
3. Prominent scan form near the explanation.
4. Trust statements: authorization required, read-only checks, plain-language report.
5. Brief overview of check categories.
6. Privacy strip explaining minimal storage and UUID report-link access.
7. Footer links to API documentation.

### Report

1. Domain, scan time, and duration.
2. Score/grade with point-in-time framing.
3. Findings ordered by severity, with confidence, explanation, fix, and owner.
4. JSON download and copy-link actions.
5. Disclaimer that the report is neither a penetration test nor security/compliance certification.

### Missing report

Use the same typography, palette, and header. Provide a concise explanation and clear route home. Never expose raw exceptions, database values, or UUID enumeration hints.

## Content and information hierarchy

### Voice

- Calm, direct, and specific. Prefer “The response did not include this header” to “Your site is vulnerable.”
- Explain what the check observed, why it may matter, and what a user can do next.
- Separate an observed fact from interpretation. Use “may,” “appears,” or “could not confirm” when the check is incomplete.
- Do not imply that a finding is exploitable, that a report is comprehensive, or that a score guarantees safety.
- Keep technical names where they help the site maintainer, but explain them in the accompanying sentence.

### Reading order

1. What the product does and who may use it.
2. What the visitor must confirm before a scan.
3. Scan progress or error state.
4. Report identity, time, and summary score.
5. Findings, ordered by severity and then stable check order.
6. Remediation and who may be able to do it.
7. Privacy and limitations, plus export/share controls.

Avoid hiding essential limitations in a footer or behind a tooltip. Details that affect whether a visitor should scan, share a report, or interpret a score must be visible at the decision point.

## Component behavior details

### URL field and consent

- Show a complete example, such as `https://yourbusiness.in`, but do not use placeholder text as the only label.
- Allow the browser's native URL input behavior while explaining that the server performs the authoritative safety checks.
- Display consent as a separate, unchecked control. The label must remain understandable when read by itself and include the authorization requirement and passive/public scope.
- Do not submit until the consent control is checked. On server rejection, preserve the address when safe and keep consent unchecked if the user reloads or begins a new scan.

### Primary and secondary buttons

- The scan action is the only primary action in the initial viewport.
- Make the entire primary action a button, not a text-only click target.
- Keep download and copy controls visually secondary and visually distinct from the scan action.
- Disabled state must remain readable and must not be the only indication that work is in progress.
- A control with a pending operation must not trigger a second scan on repeated clicks or keyboard activation.

### Report summary and score

- The score value, denominator, and grade are visible text, not encoded only in a circular graphic.
- Display scan time and duration in human-readable form; retain an unambiguous machine-readable timestamp for API consumers.
- Do not use a green ring, checkmark, badge, or “good” label to imply certification.
- If the score cannot be calculated, show that the summary is unavailable and continue to show any valid findings rather than inventing a score.

### Finding severity and confidence

- Use the labels Critical, High, Medium, Low, and Informational exactly and consistently.
- Severity expresses the product's prioritization guidance; confidence expresses how strongly the bounded check supports that observation. They are different attributes.
- A low-confidence result should state the relevant limitation and should not be styled as a confirmed vulnerability.
- Do not rely on red/amber/green alone. Include text and, if an icon is used, a name or adjacent label.

### Notifications and live updates

- Use one polite status region for progress and completion; use an appropriate alert for blocking failures.
- Keep announced messages concise. Do not announce every internal check or network request.
- Preserve focus and reading position unless a user action makes moving focus necessary.
- Avoid a success toast that disappears before a screen-reader user can read it. The report itself should remain visible.

## Layout and responsive rules

The current app uses breakpoints around 800 px and 480 px. Keep the layout content-driven and revise these values only when real content requires it.

| Viewport | Layout guidance |
| --- | --- |
| Wide desktop, 1,100 px and above | Two-column hero; form card around 340–440 px; report score column around 220–260 px beside a wider findings region; main content no wider than about 1,180 px. |
| Tablet, 800–1,099 px | Stack hero when either column becomes cramped; keep the form at a comfortable reading width; keep report actions grouped and findings full-width. |
| Mobile, 481–799 px | Single-column flow; stack score above findings; allow report actions to wrap without changing their order. |
| Narrow mobile, 320–480 px | 18–20 px page gutters; single-column cards; no clipped labels or sideways scrolling; consent text and buttons remain usable. |

Do not reorder content visually in a way that conflicts with DOM/keyboard reading order. At 200% zoom, users must still be able to complete the scan and read the report without horizontal scrolling.

## Visual and interaction QA checklist

Before a user-facing release, verify:

- Brand, text, links, cards, form controls, severity labels, and status copy use the defined tokens and typography roles.
- Text and non-text contrast meet their accessibility requirements in default, hover, focus, disabled, and error states.
- Every action is available by keyboard; focus is visible and not obscured by sticky content.
- The consent label, scan progress, server errors, report-ready message, and clipboard outcome are announced appropriately.
- The layout works at 320 px, 768 px, 1,280 px, and 200% zoom.
- Reduced-motion settings suppress nonessential smooth scroll/spinner motion.
- Empty findings, partial/low-confidence findings, invalid URLs, rate limits, unavailable targets, unknown report links, and clipboard failure remain understandable.
- No unapproved logos, testimonials, fabricated metrics, “secure” badge, or certification claim has been introduced.

These are design acceptance requirements; the existing UI has not yet been independently audited against this checklist.

## Report release additions

The report provides JSON/PDF download, print/save-PDF, and a keyboard-operable severity filter. Print styling includes all findings even when the screen filter hides some. Link expiry is displayed beside scan time. An explicit partial-results notice and provisional grade appear when required checks are unavailable; never imply missing observations are passes. Informational items remain visible by default.

## Verified browser behavior (2026-10-31)

Synthetic browser QA covers 320/768/1280px widths, required consent, loading/empty/partial/error report states, malicious text escaping, severity filtering, print showing all findings, keyboard focus on the filter, and same-page fragment navigation. Grid children must permit shrinking and long report text must wrap. Hash changes must load the newly selected report and ignore stale earlier loads. These checks do not replace a contrast audit, screen-reader review, or 200% zoom walkthrough.

## Visual identity update

The Evidara identity in `docs/BRAND_GUIDELINES.md` (navy `#0B2A4A`, teal `#2DD4BF`, shield-E mark) replaces earlier green palette references.

# KavachScan Design System and UX Specification

**Status:** MVP visual and interaction source of truth  
**Last reviewed:** 2026-10-28

## Visual direction

KavachScan should feel calm, capable, and approachable to a small-business owner. Keep the existing warm paper background, deep green actions, restrained lime accents, white content surfaces, and plain language. Avoid generic gradients, decorative dashboards, fake trust badges, unverified customer logos, and alarmist security visuals.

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

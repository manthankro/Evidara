# KavachScan brand guidelines

## Positioning

Protection through clarity. KavachScan helps owners and authorized developers interpret selected public website and email settings and decide what to review next. Use calm evidence-led language. “Understand your website security. Fix what matters.” is the product tagline, not a promise to discover every defect.

The name draws on *kavach*, meaning armour. Never imply government approval, certified security, verified ownership, or DPDP compliance. Distinguish the working one-off scanner from proposed monitoring and multilingual services.

## Identity: the perimeter K

Four open corner brackets describe a digital boundary. A geometric K gives the symbol a recognizable silhouette. Two short teal strokes at the midline suggest a scan crossing the perimeter. The open space expresses observation and transparency rather than an impenetrable shield. There is no tick, lock, stock security illustration or gradient.

The symbol geometry is original artwork for this repository. This is a design rationale, not a trademark-clearance claim. Obtain a name/mark clearance review before commercial registration.

## Asset family

| Asset | Use |
| --- | --- |
| [Primary logo](../public/brand/logo-primary.svg) | Navy wordmark on an off-white field; default repository lockup |
| [Light-background logo](../public/brand/logo-light.svg) | Explicit light variant, matching the primary |
| [Dark-background logo](../public/brand/logo-dark.svg) | Off-white wordmark on deep navy |
| [Symbol](../public/brand/logo-symbol.svg) | Transparent, navy/teal perimeter K; use on a light field |
| [Favicon](../public/brand/favicon.svg) | Simplified K on a navy tile with teal scan strokes |
| [Open Graph image](../public/brand/og-image.png) | 1200 × 630 social card |
| [Social preview](../public/brand/social-preview.png) | 1280 × 640 repository/presentation preview |

SVG lockups have a 480 × 128 viewBox; symbol is 96 × 96 and favicon 32 × 32. Wordmark letterforms are outlined vectors using DejaVu Sans bold/regular, so rendering requires no font download. The symbol is handmade path geometry. All assets are local; no external logo, raster embedding, script, tracking pixel or remote font is used in the SVGs. PNGs are local renders of vector composition, not product screenshots.

## Colour

| Role | HEX | Application |
| --- | --- | --- |
| Primary navy | `#101B2B` | Wordmarks, headings, icon fields |
| Deep background | `#0B1220` | Dark lockups and social canvases |
| Off-white | `#F7F8FA` | Light canvas and dark-mode text |
| Security teal | `#20B6A6` | Scan accent; use sparingly |
| Secondary blue | `#3978D5` | Supporting links/diagrams when contrast permits |
| Muted grey | `#8994A5` | Secondary large text on dark canvases |

These are brand colours, not a guarantee of accessible combinations. Teal/grey must not be used for small text on white without contrast validation. Severity must always have text labels and must not rely on brand teal as a “secure” signal.

## Typography and space

Use a restrained sans-serif stack for supporting materials: Inter when an approved self-hosted font is available, otherwise system-ui/Arial. Do not fetch third-party fonts from private report pages. The outlined logo does not depend on that stack. Use sentence case, generous line-height, short headings, and an 8px spacing rhythm.

Leave clear space of at least one-quarter of the symbol width around the lockup. Display the full lockup at 240px wide or larger where possible; use the symbol below that size. Symbol minimum is 24px; the simplified favicon is intended for 16–32px. Never stretch the aspect ratio, crop the corners, add a checkmark, apply glow/shadows, recolour arbitrary parts, or set the dark-ink symbol directly on a dark field.

## Product UI and reports

The current app retains its documented green/neutral UI in DESIGN.md. This repository presentation update does not silently retheme the application. Adopt new UI colours only in a separate accessibility-checked design change; DESIGN.md remains the current UI source of truth.

Reports should put domain, observation time and expiry before severity, confidence, evidence, remediation and suggested owner. Use headings and spacing rather than decorative security graphics. Never replace missing results with a reassuring score. Keep print output legible in monochrome and keep bearer links out of public mockups.

For iconography, use simple perimeter, document, and directional geometry. Avoid weapon/hacker metaphors, visual threats, circuit textures, stock shields and dense illustrations. Decorative icons must not become the only accessible labels.

## Social and presentation use

Use the supplied cards with their original ratio. Keep the mark within the safe margins; do not overlay customer domains, private findings or bearer UUIDs. The cards describe product intent, not traction, availability or certification. Preview upload in GitHub settings is an operator action; storing the image in Git does not configure a repository social preview automatically.

Retain earlier assets in assets/ for history, but use public/brand/ for new repository presentations. These files are repository assets; FastAPI does not serve public/ automatically. Web/PDF integration is a separate product task, not an implied change to this release.

# DECTOVAR design system

Recorded from the built frontend (`frontend/src/app/globals.css`, `frontend/src/components/ui`). When code and this file disagree,
fix whichever is wrong on purpose; do not let them drift. Owner: EREN.

## World

**Forensic evidence documentation, in graphite.** A security product sells on trust, so the interface behaves like a chain-of-custody
record: every figure can say where it came from. Calm ground, one colour for *verified / act*, one for *data in motion*, a severity ramp
that never borrows either, and a separate stamp for anything that is not live.

Refuses: neon hacker consoles, glowing globes, hero-metric templates, icon-card walls, gradient text, decorative glass.

## Colour (OKLCH, dark only)

| Token | Value | Job |
|---|---|---|
| `ground` | `oklch(0.155 0.006 170)` | Page. The only surface that carries the scale grid |
| `sunken` | `oklch(0.135 0.006 170)` | Inputs, code, illustration wells |
| `panel` | `oklch(0.188 0.007 170)` | Working surfaces |
| `raised` | `oklch(0.222 0.008 170)` | Secondary buttons, selected segment, chips |
| `overlay` | `oklch(0.245 0.009 170)` | Menus, dialogs |
| `rail` | `oklch(0.165 0.008 205)` | Sidebar: the cooler second neutral |
| `line` / `line-strong` | white at 7.5% / 14% | Hairlines; strong for control borders |
| `ink` / `ink-2` / `ink-3` | L 0.965 / 0.80 / 0.66 | Primary, secondary, tertiary text. `ink-3` is the floor for readable text (≥4.5:1 on `panel`) |
| `ink-4` | L 0.52 | Decoration only, never text |
| `emerald` | `oklch(0.76 0.15 162)` | Primary action, current selection, healthy, "verified". Text on it is `emerald-ink` |
| `cyan` | `oklch(0.82 0.12 212)` | Data in motion: live packets, links, live feed, focus of attention in diagrams |
| `origin` | `oklch(0.8 0.09 305)` | Non-live origin stamp. Used for nothing else |

Strategy: **Restrained** on app screens (neutrals plus emerald; cyan only for live data). The landing may let emerald own the CTA and
diagram strokes, still no extra hues.

### Severity

Warm ramp plus slate, deliberately clear of emerald and cyan. Always shown with a **label** and a **pip glyph** (four bars filled up to the
rank; critical adds a frame), so it reads in greyscale.

| Level | Token | Pips |
|---|---|---|
| info | `sev-info` `oklch(0.74 0.025 255)` | 0 filled |
| low | `sev-low` `oklch(0.86 0.12 98)` | 1 |
| medium | `sev-medium` `oklch(0.8 0.15 72)` | 2 |
| high | `sev-high` `oklch(0.72 0.18 45)` | 3 |
| critical | `sev-critical` `oklch(0.66 0.215 22)` | 4 + frame |

Validated (dataviz `validate_palette.js --ordinal --mode dark --surface #101413`) on low→critical
(`#e6d271,#f8ac3d,#fd7933,#fa4752`): lightness monotone PASS, adjacent ΔL ≥ 0.06 PASS, contrast 5.38:1 PASS. The single-hue check fails
(76° spread) by design: this is a status scale with reserved meaning, and it never travels without glyph and label. Info is neutral
context and sits outside the validated list. In stacked charts critical sits on the baseline, with a 2 px surface gap between segments.

Risk score (0–100) maps to the same bands: ≥85 critical, ≥65 high, ≥40 medium, ≥20 low.

### Origin

`live` shows nothing by default (or a cyan "Live" dot where explicitness helps). `replay` and `simulation` always show a **stamp**:
lilac, 135° hatch, icon (history / flask), uppercase word. A page whose data includes non-live events shows an `OriginBand` at the top
with counts. The stamp never depends on hover or colour, so a screenshot cannot pass a simulation off as live.

## Type

| Role | Face | Notes |
|---|---|---|
| Display | Red Hat Display 600–800 | Page titles, section heads, wordmark (700, tracking 0.16em), module names (700, tracking 0.06em) |
| UI and prose | Red Hat Text 400–700 | Everything else |
| Data | JetBrains Mono 400–500 | Addresses, ports, rule ids, measured values. Never as decoration |

App scale is fixed rem, ratio about 1.2: 11/12/13/13.5/14/15/17 px for UI, h1 26–28 px, panel title 15 px semibold. Landing display:
hero 40/54/60 px at -0.035em, section heads 30/38 px at -0.025em. Tabular figures on all data. Headings `text-wrap: balance`.

## Space, shape, depth

- 4 px base. Panels pad 20 px; page gutters 16/24/32 px; max content width 1600 px (app), 1240 px (landing).
- Radii: 6 px controls (`sm`), 10 px buttons and fields (`md`), 14 px panels (`lg`).
- Depth is offset and blur, never a coloured halo: `shadow-panel` (inset top highlight, 12/32 soft drop), `shadow-float` for overlays.
- **Glass (`dv-sleeve`)** only where something moves behind it: sticky top bars, the hero's exhibit tag over the drawing, toasts.
  Panels are solid.

## Signatures

- **Scale grid** (`dv-grid`): 16 px minor, 64 px major, 3.5% white. Ground only; fade mask on hero surfaces.
- **Ruler** (`dv-ruler-x`, `dv-ruler-y`): tick marks along the edge of illustrations, like the scale on an evidence photograph.
- **Exhibit tag** (`<Exhibit mark source>`): hairline tag with a 7 px clipped corner. Mark in emerald display caps, source in `ink-3`.
  Labels previews, evidence and report sections with where they came from.
- **Logo**: a "D" drawn as a traced path, the flagged node in cyan on its apex.

## Components (`frontend/src/components/ui`)

Button (primary, secondary, quiet, ghost, danger · sm/md/lg · loading), ButtonLink, IconButton (always labelled), Panel / PanelHeader /
PanelBody, Field / Input / Select / Textarea (invalid state via `aria-invalid`; forms that range-check use `noValidate` so the field's own
message shows, not the browser's), Segmented (radio group, arrow keys, sliding plate; also the section switcher in Settings and the queue
filter in Response), SeverityBadge / SeverityGlyph / RiskScore, OriginStamp / OriginBand, StatusDot, Exhibit, Skeleton / SkeletonRows,
EmptyState (teaches), ErrorState (names the problem and the recovery; distinguishes unreachable, 501 not built, 403), Dialog (native
`<dialog>`, title plus description, actions in the footer), Toast, Counter, Kbd, Spinner.

Domain pieces built on them:

- **Evidence** (`components/evidence`): ObservationTable (observed against threshold, with a tick for the threshold), RiskBreakdown.
- **Response** (`components/response`): ActionCard, ActionStatusBadge, Lifecycle (Proposed → Approved or Rejected → Carried out by a
  person), ProposeActionForm. Every action screen repeats that DECTOVAR executes nothing.
- **Intel** (`components/intel`): ProviderCard (state word plus dot, never dot alone: Current, Stale, Last sync failed, Not configured,
  Not downloaded yet), VerdictBanner ("no match" is never "safe"), the Data credits footer with each source's data date.
- **Analysis** (`components/analysis`): ModelState (an untrained model shows the reason and the train command, and no figures),
  CopyCommand, SyntheticStamp, DetectionLimitsView (detection edge written as words: "from 40", "up to 120", "always", "never").

## Charts (`frontend/src/components/charts`)

Recharts, chrome from `charts/theme.ts`: grid white at 6%, axis 12%, ticks in `ink-3` at 11.5 px, cursor 18%. Built to the dataviz method:

- Every chart sits in a **ChartFrame** with a Chart / Table toggle; the table (`DataTable`, with a caption) is the accessible view and
  the one a screen reader gets.
- **TooltipCard** for hover: title plus rows, values in text inks, the series colour only as a swatch.
- Severity series use the severity ramp with its glyphs in the legend (`SeverityLegend`), critical on the baseline, 2 px surface gaps.
- Traffic is one hue, cyan, mirrored about a zero line (out above, in below, in at lower opacity), so direction is position, not
  colour. Single measures (BarList) are one hue too.
- The anomaly score histogram: below-threshold bars in `ink-3`, above in cyan, the threshold as a labelled line.
- Scroll containers around charts and tables are `relative overflow-auto`, so `sr-only` text inside them cannot widen the page.

## States and patterns

- Every data view has four states: loading (Skeleton), empty (EmptyState that says what would fill it), error (ErrorState), and data.
  Pages that need a role show a 403 explanation, not an empty view; non-admins see Settings rules read-only and no other sections.
- Not-found detail pages still have an `h1` ("Incident not found") so the page is navigable.
- Anything destructive or irreversible (delete sensor, deactivate user, approve, reject, record as carried out) confirms in a Dialog
  that names the target. A disruptive action proposed by an admin cannot be approved by that admin; the button explains why.
- A secret (sensor key) is shown once in a dialog with a copy button and "it can't be shown again". It never appears in a URL, toast
  or log, and is gone from the DOM once dismissed.
- Live pages reload on their WebSocket message type and also poll on a slow interval (30–60 s) in case a message was missed.

## Motion

- Ease `cubic-bezier(0.16, 1, 0.3, 1)`. App transitions 150–250 ms; page transition 280 ms rise plus un-blur.
- One authored moment per surface. Landing: the hero sequence (traffic → probe → flag → exhibit tag) and the pipeline track drawing
  once in view. App: live rows entering, the selection plate, counters easing to new values.
- Content is visible by default; motion never gates reading. `prefers-reduced-motion` stops loops and SMIL packets, shows the
  hero's final state, and is read through `useSyncExternalStore` so server and client markup agree.

## Browser surfaces

Selection in emerald at 32%, caret emerald, 2 px emerald focus ring with 2 px offset, thin translucent scrollbars, underline offset
0.22em, `color-scheme: dark`.

## Rules that are not taste

- Render every event field as text. Usernames, hostnames and paths are attacker-controlled.
- No invented customers, testimonials, certifications or figures anywhere. Metrics only from `/analytics/evaluation` (files the
  evaluation scripts wrote), always with "synthetic traffic" beside them and their limitations one step away.
- Illustrations are captioned as illustrations; component renders with sample values say so.
- Screenshots used anywhere (landing, README in `docs/images/`) are of the running app on a built-in simulation, captioned with an
  Exhibit tag ("screenshot of the running app") and the SIMULATION stamp, and show the stamps inside the frame. Landing exhibits run
  A (hero illustration) to F (origin components); add new ones at the end rather than relettering.
- Landing images are pre-sized JPEGs in `public/screens` (1080 w plus full size, `srcset` and `sizes`), with width and height set,
  `loading="lazy"` below the fold and `decoding="async"`. Keep each under about 300 KB.
- Unreachable is not empty, and 501 is not empty: show the error state, never zeros.
- The anomaly model is an Isolation Forest, named as such. Nothing is presented as a chat assistant or a language model.
- DECTOVAR recommends; people act. No screen implies that it blocks, isolates or executes anything.

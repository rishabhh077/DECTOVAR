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
PanelBody, Field / Input / Select / Textarea (invalid state via `aria-invalid`), Segmented (radio group, arrow keys, sliding plate),
SeverityBadge / SeverityGlyph / RiskScore, OriginStamp / OriginBand, StatusDot, Exhibit, Skeleton / SkeletonRows, EmptyState (teaches),
ErrorState (names the problem and the recovery; distinguishes unreachable, 501 not built, 403), Dialog (native `<dialog>`), Toast, Counter,
Kbd. Evidence: ObservationTable (observed against threshold, with a tick for the threshold), RiskBreakdown.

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
- No invented customers, testimonials, certifications or figures anywhere. Metrics only from `/analytics/evaluation`.
- Illustrations are captioned as illustrations; component renders with sample values say so.
- Unreachable is not empty, and 501 is not empty: show the error state, never zeros.

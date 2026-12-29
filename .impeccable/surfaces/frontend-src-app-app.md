---
version: 1
slug: "frontend-src-app-app"
primary_target: "frontend/src/app/(app)"
related_targets: ["frontend/src/app/login"]
---

# Application surfaces

Scope: everything under the authenticated app (Command Centre through User Profile) and `/login`. Mode: **Operate**.
Task: watch, triage, investigate, respond, report. Long sessions on large screens, also usable at 360 px.
Important states: loading (skeletons), empty (teaches), error (names problem and recovery), offline socket,
paused live list, role-refused controls, non-live origin.

## Direction contract

THESIS: The command centre is a case file that keeps itself up to date: dense, calm, and every number traceable to its evidence. It refuses the neon hacker console and the generic card-grid admin template.

OWN-WORLD: Inherits the landing world at operating volume. Graphite layers (ground, panel, raised) with a cooler sidebar; the scale grid only on the ground. Emerald for primary action, selection and healthy state; cyan for live data and links. Severity uses its own ramp (slate, sky-free amber, orange, red, magenta-red) with a distinct glyph per level so it never collides with brand colours. Origin is a persistent hatched stamp on every non-live row, panel and chart, plus a page-level band.

STORY: An analyst opens the Command Centre, sees posture and what the page is made of, follows an alert into its evidence, escalates to an incident, proposes an action, and exports a report that states its origins.

FIRST VIEWPORT: Command Centre: top bar with window selector and socket state; posture panel left with drivers in words; open alerts by severity; live event strip; top incidents; module health row. Primary action is triage of the newest high alert.

FORM: Same world as the landing, extended to Operate. seed:3fcf9451c1fa95a5

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

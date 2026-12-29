# Product

<!-- impeccable:product-schema 1 -->

> Written from the user's brief (quoted in `docs/assignments/EREN.md`) and the binding docs in `docs/`.
> No separate interview was run: the brief was explicit and the team rule was not to stop for direction.
> Facts marked *(inferred)* come from the docs rather than the user's own words.

## Platform

web

## Stack

Next.js (App Router) · TypeScript strict · Tailwind CSS 4 · Framer Motion · Recharts · `@xyflow/react`.
Pinned by the project lead in `docs/assignments/EREN.md`. The browser talks to the FastAPI backend through a
same-origin `/api/*` rewrite so the httpOnly auth cookies stay first-party.

## Users

- **SOC analyst** *(inferred from roles in `docs/CONTRACT.md`)*: watches live traffic and alerts, triages, investigates
  incidents, proposes response actions, writes reports. Spends long sessions in the product, often on a large screen.
- **Admin**: everything an analyst does, plus approving response actions, tuning rules, managing sensors and users,
  reading the audit log.
- **Viewer**: read-only. Managers, auditors, reviewers.
- **Evaluator** *(inferred)*: someone seeing DECTOVAR for the first time through the landing page and the demo
  sign-in, deciding whether the engine is real.

## Product Purpose

DECTOVAR turns network flow and authentication telemetry into alerts, correlated incidents and human-approved
response actions. Its success is an analyst going from "something is happening" to "here is the evidence, here
is what we did" without leaving the product.

Positioning line (user's words): **"Turning Network Activity Into Actionable Cyber Intelligence."**

## Positioning

Every alert carries its evidence: the observed value, the threshold that applied at that moment, and sample event
ids. Simulated and replayed traffic goes through the same pipeline as live traffic and keeps its `origin` label
all the way to the report. Nothing is invented: unavailable intelligence says "unavailable", never "clean", and
the analysis page shows a model's scores and limits rather than prose from a language model.

## Operating Context

- Seven modules: **GHOST** (ingest, flows, topology), **ARES** (rule engine), **PHANTOM** (Isolation Forest
  behavioural analysis), **CIPHER** (threat intelligence), **TITAN** (incidents and response), **ORACLE**
  (analytics and reports), **LEVI** (orchestration: dedupe, risk score, correlation).
- Telemetry comes from a sensor process (live interface, pcap, Zeek conn.log) or from the built-in run engine
  that plays simulation scenarios and dataset replays.
- Response actions are approved and recorded in DECTOVAR, then carried out by a human. DECTOVAR executes nothing.

## Capabilities and Constraints

- App pages: Command Centre, Live Threat Monitor, Network Activity, Threat Intelligence, Incident Investigation,
  AI Analysis, Incident Response, Reports & Analytics, System Settings, User Profile.
- REST is the source of truth; the WebSocket is a notification channel (refetch on gap or reconnect).
- `origin` (`live | replay | simulation`) must be visibly labelled whenever it is not `live`, including in a
  screenshot.
- Severity scale: info, low, medium, high, critical. Conveyed by shape and label as well as colour.
- Usernames, hostnames and similar fields are attacker-controlled and render as text only.
- No mock server. Until an endpoint works, the UI shows its real loading, empty or error state.

## Brand Commitments

- Name: DECTOVAR. Module names above are part of the identity.
- Visual direction pinned by the user: deep graphite, emerald green primary, cyan accents, elegant typography,
  subtle grid effects, refined glass-like panels, smooth animations, restrained glow, strong hierarchy.
- Avoid (user's words): excessive neon, random glows, too many colours, overloaded cards, needless animation,
  low contrast, gaming-style hacker looks, generic dashboard templates.

## Evidence on Hand

- No customers, testimonials, certifications, press or performance figures exist. None may be shown.
- Metrics may only come from `/api/v1/analytics/evaluation`, which reads files written by evaluation scripts.
- Product previews on the landing page must be screenshots or live renders of the real app.

## Product Principles

1. Evidence before assertion: every number and verdict points back to what produced it.
2. Origin is never lost: a viewer can always tell live traffic from a simulation.
3. Humans decide: the product recommends and records; people act.
4. Calm under load: the busiest moment is when the interface must be most legible.

## Accessibility & Inclusion

- Keyboard usable throughout; works at 360 px wide.
- Respect `prefers-reduced-motion`.
- Severity is never colour alone.
- axe: no serious issues (E14 acceptance).

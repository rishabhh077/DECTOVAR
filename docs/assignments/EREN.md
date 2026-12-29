# EREN: UI

Read `docs/TEAM.md`, `docs/CONTRACT.md`, `docs/ARCHITECTURE.md`, then take E1–E14 on the board.

## The user's brief, in their words

> Your mission is to create an exceptionally polished cybersecurity SaaS interface that could compete visually with professional
> enterprise security products. I want a unique visual identity, not a generic dashboard template.
>
> Create: a cinematic, animated landing page; a premium dark cybersecurity command centre; an interactive network topology
> visualisation; a live threat activity visualisation; sophisticated charts and investigation timelines; smooth page transitions and
> micro-interactions; carefully designed responsive layouts; a distinctive DECTOVAR component design system.
>
> Visual direction: deep graphite, emerald green, cyan accents, elegant typography, subtle grid effects, refined glass-like panels
> and smooth animations. Make the experience visually interesting without sacrificing readability or usability.
>
> Use real API responses wherever available. Use clearly labelled demo data when the backend is not ready. Do not stop at mockups.
> Implement the complete frontend and integrate it with the actual backend.

From the main directive: near-black graphite background, deep charcoal surfaces, emerald primary, electric cyan secondary, white and
muted grey type, restrained glow, strong hierarchy, intentional spacing. Avoid excessive neon, random glows, too many colours,
overloaded cards, needless animation, low contrast and gaming-style hacker looks.

Landing page: animated hero, logo and identity, headline, short explanation, animated network visualisation, capabilities, the seven
modules, how it works, technical architecture, security and trust, real UI previews, demo call to action, footer.
Positioning line: "Turning Network Activity Into Actionable Cyber Intelligence."

App pages: Command Centre, Live Threat Monitor, Network Activity, Threat Intelligence, Incident Investigation, AI Analysis,
Incident Response, Reports & Analytics, System Settings, User Profile.

Motion (Framer Motion): page transitions, entrances, hover, counters, live events, topology nodes and links, chart transitions,
expandable panels, notifications, modals. Respect reduced motion.

## Working notes

- Use the `impeccable` skill for design and the `dataviz` skill before any chart. The direction above is settled, so do not stop to
  ask the user about it.
- Next.js App Router, TypeScript strict, Tailwind 4, Framer Motion, Recharts, `@xyflow/react`. Check current docs for Next 16 rather
  than relying on memory.
- Start with E1, E3 and E10, which need no backend. When MIKASA announces the schema, generate types from it
  (`openapi-typescript`) instead of writing them by hand.
- Do not build a mock server. Until an endpoint works, show its real loading, empty or error state. If you need fixture data to lay out
  a component, keep it in tests or a dev-only route.
- The landing page's network animation is an illustration, so caption it as one. Previews must be screenshots or live renders of the real app.
  No invented customers, testimonials, certifications or performance figures. Metrics come from `/analytics/evaluation` or are left out.
- `origin` needs its own persistent visual treatment. A viewer must never mistake a simulation for live traffic, including in a screenshot.
- Severity needs more than colour (shape or label), and must not collide with emerald and cyan as brand colours.
- "AI Analysis" shows an Isolation Forest and feature contributions. Do not word it as a chatbot or an LLM.
- Live lists: batch socket messages per animation frame, cap the rows, and let the user pause.
- Add a Content-Security-Policy and the usual security headers. Render all event text as text, since usernames and hostnames are attacker-controlled.
- Unit-test the socket resync, formatting and role gating (Vitest). ARMIN owns the browser tests, so give key controls stable accessible names.

Report to LEVI after E1 with screenshots, after E5, after E9, and at the end.

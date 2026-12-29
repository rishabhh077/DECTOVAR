# Browser tests (A6, A8)

Run against ARMIN's own copies only: web on 127.0.0.1:3001, API on 127.0.0.1:8001, database
`dectovar_test`. EREN's dev server (3000) and build directory (`.next`) are never touched.

## Start the stack

API, from `backend/` (allow the QA web origin, or the socket closes with 4403 and the top bar shows
"Feed refused", `data-state="refused"`):

    DATABASE_URL=postgresql+asyncpg://127.0.0.1:5432/dectovar_test PORT=8001 DEMO_MODE=true \
      ALLOWED_ORIGINS=http://127.0.0.1:3001,http://localhost:3001 .venv/bin/python -m dectovar.serve

Web, from `frontend/`, in a separate build directory (`NEXT_DIST_DIR`; `.next-*` is gitignored).
The WebSocket URL needs the full path, and it must be set at start too: the proxy reads it at runtime
for the CSP `connect-src`, which otherwise allows only 8000.

    NEXT_DIST_DIR=.next-qa NEXT_PUBLIC_WS_URL=ws://127.0.0.1:8001/api/v1/ws npm run build
    NEXT_DIST_DIR=.next-qa PORT=3001 DECTOVAR_API_ORIGIN=http://127.0.0.1:8001 \
      NEXT_PUBLIC_WS_URL=ws://127.0.0.1:8001/api/v1/ws npm run start

Stop both when done (8 GB machine, four agents).

## Stable selectors (from EREN)

- Demo entry: accessible name "Open the interactive demo" (landing header, hero, closing CTA; footer
  link "Interactive demo"; a button on /login that calls `POST /auth/demo`).
- Sign-in: fields "Email" and "Password", button "Sign in".
- Account menu button "Account: <name>", items "Profile" and "Sign out".
- Mobile drawer: "Open navigation" / "Close navigation". Primary nav landmark `aria-label="Primary"`.
- Live feed: `data-testid="connection-status"`, `data-state` ∈ idle, connecting, open, reconnecting,
  offline, refused.
- Non-live origin band `data-testid="origin-band"`; origin stamps carry `data-origin`; severity
  badges carry `data-severity`.
- Routes: /command, /live, /network, /incidents, /intel, /analysis, /response, /reports, /settings,
  /profile, /login.

## Gate

Early A8 (keyboard, axe, 360 px on landing and /login) starts when E3 and E10 are both in review.

# A3 results: API contract, auth, roles, validation

Run 2026-12-29 against ARMIN's instance: `127.0.0.1:8001`, database `dectovar_test`, `DEMO_MODE=true`,
backend at commit c508d60. Command (from `qa/`, admin credentials in the environment):

    .venv/bin/pytest -q          # 10 failed, 260 passed, 64 skipped, 109 xfailed, 2 errors (26 s)

All 10 failures and 2 errors trace to D4, D5, D6 and D7. Skips: 62 demo cases + 1 demo detail (D5), 1 last-admin.

Role matrix (`qa/api/results/role_matrix.json`, 62 routes × 6 roles = 372 cases):

| Outcome | Cases | Meaning |
|---|---|---|
| pass | 196 | refused exactly as the contract says, or allowed and answered |
| not built | 109 | allowed, and the route answers 501. Not a pass |
| blocked | 62 | demo role: `/auth/demo` cannot sign in (D5) |
| fail | 5 | `POST /ingest` answers 501 without checking the sensor key (D7) |

Every response is validated against the live OpenAPI document (status documented for the operation,
body matches its schema) and against the contract's error shape.

Auth section: 37 of 45 checks pass. Covered and passing: CSRF on every auth POST and on cookie
mutations, Bearer exemption, Bearer ignores cookies even when invalid; cookie attributes; logout
(cookie), password change and deactivation/role-change revocation of access, refresh and other
sessions; refresh rotation, 409 within 10 s (D2 backend), family revocation after 10 s; throttling per
pair (5), per IP (20) and per account (50), shared by `/auth/login` and `/auth/token`, correct password
refused while throttled; client IP is the right-most untrusted X-Forwarded-For hop, loopback hops
skipped, garbage headers harmless, audit `ip` uses it; enumeration: identical body and headers, and
timing medians 51.9 ms vs 51.9 ms (n=24 each); password policy bounds; duplicate email (also by case);
413, 405, 422, no internals in error bodies; Argon2 off the event loop (D3).

Failing: D4, D5, D6, D7 (see the board). Not tested: last-active-admin 409 (skipped: the run had two
active admins); WebSocket ticket use (A4).

Observation, not a defect: the per-account limit means anyone can lock an account out of password
sign-in for 15 minutes with 50 wrong guesses from any addresses. That is what the contract asks for;
it is listed for the A7 security write-up.

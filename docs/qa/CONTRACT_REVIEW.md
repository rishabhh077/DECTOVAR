# Contract v1 review (ARMIN, 2026-12-29)

Gaps and contradictions found in `docs/CONTRACT.md` v1 while writing the test strategy.
Each needs a decision by LEVI. "Proposal" is ARMIN's suggestion only. Status: all answered by LEVI in contract v1.1 (commit 9482d22). ARMIN tests against v1.1.

## High: affects correctness or security

| # | Topic | Gap | Proposal | Status |
|---|---|---|---|---|
| C1 | Origin isolation in the engine | Runs shift event times into the recent past and use internal addresses. Engine windows are keyed by source IP, so a simulation can combine with live events from the same internal IP into one alert, and correlation can put live and simulated alerts in one incident. `Incident.origin` is a single value, and `DELETE /runs/{id}` would then delete part of a live incident | Key engine state and correlation by `(origin, run_id)`; an alert and an incident never mix origins | answered in v1.1 |
| C2 | Login throttling bypass | Rate limiting is stated for `/auth/login` only. `/auth/token` takes the same credentials | Same per-IP and per-account limits and the same generic error on `/auth/token`; state the limits (attempts, window) or the config keys | answered in v1.1 |
| C3 | CSRF scope | Not stated whether the header is required on `/auth/login`, `/auth/demo`, `/auth/refresh`, `/auth/logout` (login CSRF, forced logout). Not stated what happens when a request has both a cookie and a Bearer header | Require the header on every non-GET under `/api/v1` that is not Bearer-only, including the auth routes; if a Bearer header is present, ignore cookies | answered in v1.1 |
| C4 | Role per route | The role paragraph does not cover: `PATCH /assets/{id}`, `POST /actions/{id}/complete`, `POST /runs/{id}/stop`, `DELETE /runs/{id}`, `GET /users/assignable`, `GET /actions`, `GET /reports`, `GET /sensors`, `GET /users`, `POST /intel/...` reads. Separation of duties is not stated: may an admin approve an action they requested? | Add a role column to every route table. Proposed: stop/delete run analyst+ (own run, or admin any); complete action analyst+; requester ≠ approver | answered in v1.1 |
| C5 | Session revocation | After `change-password` ("revokes other sessions") and `logout`, and after a user is deactivated, existing 15-minute access tokens and open WebSockets: still valid? | Check a session/token version on every request; close sockets of revoked sessions with 4401 | answered in v1.1 |
| C6 | Evaluation input path | Rules evaluation needs labelled events in. `/ingest` stores them as `live` origin; there is no way to submit an external labelled set to the run engine, and no pure engine entry point is specified. "The JSON that the API serves" lives in `qa/`, owned by ARMIN, but read by backend | Either (a) a stable in-process entry `dectovar.ares.evaluate(events, params) -> candidates` for offline eval, plus `/ingest` for end-to-end latency, or (b) `POST /runs` accepting a file replay. And state the path and config key the API reads `rules.json` from | answered in v1.1 |

## Medium: tests cannot be written without guessing

| # | Topic | Gap | Proposal | Status |
|---|---|---|---|---|
| C7 | Alert dedupe | When does continuing activity update an alert (`alert.updated`, `event_count`, `last_seen`) and when is a new alert created? No key or window | Dedupe key `(rule_id, origin, run_id, src_ip, dst_ip?)` with a quiet period, stated per rule | answered in v1.1 |
| C8 | `detection_latency_ms` | "the triggering event" is undefined for a windowed rule | The event whose arrival made the threshold cross | answered in v1.1 |
| C9 | Distributed attacks | `src_ip` for an alert raised from many sources is not defined | `src_ip: null`, `dst_ip` the target, sources in evidence | answered in v1.1 |
| C10 | Alert status transitions | Incidents have a transition table; alerts do not (e.g. resolved → open? false_positive → acknowledged?) | Add one; anything else 409 | answered in v1.1 |
| C11 | Error codes missing | 413 (oversize body, more than 1000 events), 405, 501 (M2 says unfinished routes return 501) are not in the code list | Add `payload_too_large` 413 and `not_implemented` 501; say whether 1001 events is 413 or 422 | answered in v1.1 |
| C12 | Ingest details | Bad/missing `X-Sensor-Key` status (401?). `rejected.kind` values. Timestamps far in the future or past: accepted? Clock skew allowed? Ingest rate limit? | 401 `unauthenticated`; `kind: "flow" | "auth_event"`; reject `ts` more than 5 min in the future; accept the past | answered in v1.1 |
| C13 | List parameters | `limit > 200`, negative `offset`, unknown `window`: 422 or clamp? Does `window` default to `1h` on `/alerts`, `/incidents`, `/actions` too (old open alerts would be hidden by default)? | 422 for invalid values; `window` default only on analytics, none on triage lists | answered in v1.1 |
| C14 | Request bodies not defined | `POST /users` (password? policy?), `POST /sensors` (`{name}`) and the name of the key field in its response, `/auth/change-password` password policy | Define them | answered in v1.1 |
| C15 | WebSocket | Allowed `Origin` values (127.0.0.1:3000 vs localhost:3000); first `seq` value; whether `hello` counts; what "too slow" means (queue size or time) | List allowed origins in config; `hello` is seq 1; close 4408 when the per-client queue exceeds N | answered in v1.1 |
| C16 | Same-state updates | Incident PATCH to the current status: 409 or no-op? Re-approving a decided action? Completing twice? | Same status: 200 no-op; decided action: 409 | answered in v1.1 |
| C17 | Evaluation shape | No latency field, no per-rule precision. A5 needs both | Optional `latency_ms: {p50, p95, n} | null` and `per_rule: {rule_id, tp, fp, fn}[]` (optional, non-breaking) | answered in v1.1 |
| C18 | Ten-step journey | Only defined in `scripts/checkpoint.py`, not in the docs | Name it in `ARCHITECTURE.md` or the README. `TEST_STRATEGY.md` §7 follows the script | answered in v1.1 |

## Low

| # | Topic | Gap | Status |
|---|---|---|---|
| C19 | `/health` HTTP status when `degraded` (200 or 503) | answered in v1.1 |
| C20 | `dv_access` cookie path not stated (refresh is `/api/v1/auth`) | answered in v1.1 |
| C21 | `q` filter: which fields are searched | answered in v1.1 |
| C22 | Timestamps: fractional seconds allowed or required? Inputs without `Z` (offsets) accepted? | answered in v1.1 |
| C23 | `DELETE /runs/{id}` while it is running: 409 or stop then delete? | answered in v1.1 |
| C24 | Demo user: may it `PATCH /auth/me`, create reports, delete runs it did not start? | answered in v1.1 |

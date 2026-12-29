# A3 results: API contract, auth, roles, validation

Run 2026-12-29 against ARMIN's instance: `127.0.0.1:8001`, database `dectovar_test`, `DEMO_MODE=true`,
backend at commit c508d60. Command (from `qa/`, admin credentials in the environment):

    .venv/bin/pytest -q          # 10 failed, 261 passed, 63 skipped, 109 xfailed, 2 errors (26 s)

All 10 failures and 2 errors trace to D4, D5, D6 and D7. Skips: 62 demo cases + 1 demo detail (D5).

Role matrix (`qa/api/results/role_matrix.json`, 62 routes × 6 roles = 372 cases):

| Outcome | Cases | Meaning |
|---|---|---|
| pass | 196 | refused exactly as the contract says, or allowed and answered |
| not built | 109 | allowed, and the route answers 501. Not a pass |
| blocked | 62 | demo role: `/auth/demo` cannot sign in (D5) |
| fail | 5 | `POST /ingest` answers 501 without checking the sensor key (D7) |

Every response is validated against the live OpenAPI document (status documented for the operation,
body matches its schema) and against the contract's error shape.

Auth section: 38 of 45 checks pass. Covered and passing: CSRF on every auth POST and on cookie
mutations, Bearer exemption, Bearer ignores cookies even when invalid; cookie attributes; logout
(cookie), password change and deactivation/role-change revocation of access, refresh and other
sessions; refresh rotation, 409 within 10 s (D2 backend), family revocation after 10 s; throttling per
pair (5), per IP (20) and per account (50), shared by `/auth/login` and `/auth/token`, correct password
refused while throttled; client IP is the right-most untrusted X-Forwarded-For hop, loopback hops
skipped, garbage headers harmless, audit `ip` uses it; enumeration: identical body and headers, and
timing medians 51.9 ms vs 51.9 ms (n=24 each); password policy bounds; duplicate email (also by case);
413, 405, 422, no internals in error bodies; Argon2 off the event loop (D3).

Failing: D4, D5, D6, D7 (see the board). Last-active-admin: the test deactivates the other QA-created
admins, checks that demoting or deactivating the only admin is 409 and keeps its session, then restores them.
Not tested here: WebSocket ticket use (A4).

Accepted risk (LEVI, 2026-12-29): the per-account limit means anyone can lock an account out of password
sign-in for 15 minutes with 50 wrong guesses from any addresses. It is kept because it slows distributed
guessing and existing sessions keep working; A7 records it as an accepted risk.

## Detection, tuning only (not published)

Seed 101 through `dectovar.orchestrator.offline.evaluate` at backend 414bc8d, scored by
`qa/eval/offline.py`: precision 0.9091, recall 1.0, F1 0.9524, false positive rate 0.0652,
tp 30 / fp 3 / tn 43 / fn 0. The 3 false positives are the three `benign_backup` episodes
(`ares.data_exfiltration`). They are a fair false positive and the scenario stays as it is; the
operator's remedy is the rule's allowlist. Same input twice and fully shuffled input give the same
43 alerts. This is a tuning result only; published numbers come from seed 202 end to end.

## M6 routes (backend c587bd5)

`qa/api/test_m6_live.py`: 63 of 63 pass (`.venv/bin/pytest -q api/test_m6_live.py`, about 90 s with the slow test).

- Role matrix with M6 built: 331 pass, 41 not built (intel, analysis, reports), 0 fail.
- Alert transitions: all 25 from/to pairs match the contract (same status 200 no-op; `escalated` only via `/escalate`).
- Incident transitions: all 25 pairs match (forward and skips, resolved/closed → investigating, rest 409); `resolved_at` set.
- Escalation creates an analyst incident, then joins an existing one; `alert_count` equals its alerts.
- Origin mixing is 409, both on `POST /incidents` and on escalating a simulation alert into a live incident.
- Actions: the requester cannot approve their own disruptive action (403), another admin can; non-disruptive
  self-approval is allowed; decision only from proposed, completion only from approved (409 otherwise);
  `execution` is always `manual`; proposal, decision and completion are on the timeline.
- Rules through the API: D9 holds (allowlisted scanner ignored, attack on it alerts); out-of-range params,
  unknown params, unknown rule and bad CIDRs refused.
- P-7 alert and asset halves: live and simulated alerts for the same attacker and target never merge; each
  alert's evidence cites only flows of its own origin; deleting the run removes its alert and leaves the live
  alert's count and last_seen unchanged; no incident mixes origins or runs; the live asset keeps origin `live`.
- `multi_stage` gives exactly one incident (`created_by: correlation`) holding all the run's alerts;
  `baseline` gives none.

## Early A8: login and signed-in shell (API c587bd5, web b4a1ad3 on 3001)

`qa/e2e/test_login_shell.py`: 12 pass, 3 fail (`.venv/bin/pytest -q -p no:playwright e2e`, ~27 s, 3 identical runs).

- Pass: login page axe (no serious or critical issues), no horizontal scroll and no console errors at
  360/768/1280 px; keyboard-only sign-in with focus order Email → Password → Sign in and visible focus;
  wrong password and unknown account give the same announced message; demo entry; shell layout at all
  widths with the socket open; mobile drawer (Escape closes, focus returns to the opener); account menu
  and sign-out (cookie gone, shell redirects to /login); reduced motion (no long or infinite animations);
  deactivated user is sent to /login without any navigation by the test; D2 two-tab race with and
  without Web Locks.
- Fail: shell axe at 360/768/1280 px: D15 (ink-4 contrast 3.37:1, 11 nodes) and D16 (account button
  name does not contain its visible initials).
- Not tested here: the 4401 close code on deactivation (A4, on the socket itself); screen reader output;
  browsers other than Chromium.

## A6 journey, steps 1-9 (API dba8362, web f913998, clean dectovar_test)

`qa/e2e/test_journey.py` after `qa/e2e/reset_test_db.sh`: passes, about 36 s. 9 of 10 runs passed; the one
failure printed a bare `assert (False)`, which points to the stored-note check reading the API before the
note was saved; that check now polls for 5 s and names what is missing. 3/3 since. Screenshots in
`qa/e2e/shots/` (gitignored).

- Driven through the page: landing → /login → demo button → Command Centre (four KPIs equal `/overview`
  on the clean DB) → Live Threat Monitor, Multi-stage intrusion at 20× → alerts arrive with no
  navigation, every row `data-origin="simulation"`, row count equals the run's alerts → Command Centre
  Simulation posture equals `/overview?origin=simulation` → the highest-risk alert from the feed: title,
  observation rows and values, sample-flow count, risk score, severity and recommendations equal the API
  → its Incident panel → incident moved Investigating, Contained, Resolved through "Change status" (API
  agrees each time) → note added and stored.
- A simulation label is on /live, /command (simulation posture), /alerts/<id> and /incidents/<id>.
- No console errors or uncaught exceptions during the journey.
- Not yet covered: the action approval path as admin (step 9, needs E8 /response) and step 10, reports
  (needs E9).

## A6 journey, all ten steps (checkpoint 2)

Final: **5 of 5 passed**, each from a freshly reset database. Web d2ef232 and API 33d7986, both built or
served from clean `git archive` exports, so no uncommitted change was included. Times per run were 41.1, 41.7,
41.6, 41.2 and 40.8 s (`journey took`). Database at migration 0001, reset from the same export.

Step 10: "Create report" on the incident → /reports/<id> shows the simulated-origin statement, status Resolved
and the step-9 note; API `origins == ["simulation"]` and `incident_id` match. "Download PDF", "Download CSV" and
"Download JSON" each give a file: the PDF starts `%PDF-` and its text states simulated origin, the status and
the note; the CSV and JSON contain the incident id, origin simulation and the note. The report is listed on
/reports with a simulation stamp.

Earlier runs, for the record:
- Steps 1-9 on web f913998: 9 of 10 runs passed. The one failure (a bare `assert (False)`) has no proven
  cause, most likely the stored-note check reading the API before the note was saved. After that check
  was made to wait up to 5 s, 3 of 3 passed.
- Ten steps on web c51fac6: 5 of 5 passed, 37.8 to 39.5 s. The API was served from the working tree at 33d7986,
  and the reset ran its migrations from there; the database ended at migration 0002, which was uncommitted
  (MIKASA's work in progress). That run therefore does **not** count as a committed-code result.
  `reset_test_db.sh` now takes a backend export directory to prevent this.

## Reports (M10) and M9 totals (API ecc5e5c from a clean export, clean dectovar_test)

`qa/api/test_reports_live.py`: 17 of 17 pass.
- Invalid field combinations are 422 (9 cases); an unknown incident is refused. The summary defaults to 24h.
  A viewer can read and download but cannot create (403). An unknown format is 422.
- Origins in every format: an incident report of a simulated incident says `simulation` in the API, the
  JSON (`report.origins`), the CSV `origins` row and the PDF text. `/reports?origin=` filters on it. A
  live-only summary never lists simulated data.
- A report is a snapshot: renaming the incident afterwards changes neither the content nor the CSV.
- CSV formula injection: the incident title, notes, action title, rationale and target were set to
  `=HYPERLINK(..)`, `+SUM(1,2)`, `-2+3`, `@cmd`, tab and CR forms. In the incident and summary CSVs, no
  cell starts with a trigger character, the text is kept (escaped, not dropped), and the JSON keeps it as
  entered.
- D11 regression: 230 high live alerts. The summary content, CSV (`shown,50,of,230`) and PDF state both
  numbers, and the total equals a database count.
- D10 regression (destructive, ARMIN's database only): with every row aged 3 days and the incident
  updated today, the 24h summary lists it, has origins including simulation, and says "contains no
  events" in no format.

`qa/api/test_m9_live.py`: 21 of 21 pass, covering all origins, live and simulation, at 1h and 24h.
- Overview: open_alerts by severity (any age) equal `/alerts` with the open statuses; open_incidents;
  alerts_window equals `/alerts?window`; events equal flows plus auth events, also per origin;
  recent_alerts are in the window; top_incidents are open; the posture score and level follow the
  contract formula.
- `/network/stats`: flows, bytes, packets, unique sources and destinations, protocols, conn_states, series
  and top_ports each equal a full page-through of `/flows`.
- Topology: at most 60 nodes, every edge refers to a node, edge flows never exceed flows.
- `/analytics/trends` severity sums and `/analytics/detections` per-rule alerts, resolved and
  false_positives (and the rate) equal `/alerts?window`.

## Approval path in the browser (A6 step 9, web and API 47d58d7 from a clean export)

`qa/e2e/test_approval.py`: 3 of 3 pass, about 12 s each, with three real accounts in separate browser contexts.
- An analyst proposes a disruptive action through "Propose action" on the incident page, and gets no Approve button.
- An admin proposes a disruptive action: no Approve button, the reason is shown, and Reject is still
  offered. `POST /actions/{id}/decision` with their own token gives 403. They can still approve someone
  else's action.
- A second admin approves both through the dialog, which says DECTOVAR will not do it itself.
  `decided_by` is that admin.
- The analyst opens the "To carry out" queue and uses "Mark as carried out". The status becomes completed,
  `execution: manual` and `completed_at` are set, and the action moves to "Carried out", whose history
  shows the proposer and the approver.
- The incident timeline has every action entry, and there were no console errors.
- My first attempts failed on test bugs: a label that matched twice, reading the API before the dialog's
  request finished, and not choosing the queue a person would choose.

## A4 WebSocket (API 47d58d7 from a clean export)

`qa/api/test_ws_live.py`: 20 of 20 pass (17 fast in about 41 s, plus 3 slow in about 117 s).
- Tickets: none, made-up, reused (single use) and 31 s old are all refused; a ticket needs a session (401).
- Origin: the allowed origin and no Origin connect. `http://evil.example`,
  `http://127.0.0.1:3001.evil.example` and `null` are closed with 4403.
- `hello` is seq 1 with the user and the server version. seq runs 1, 2, 3… with no gaps, starts at 1 per
  connection, and every envelope is exactly {type, seq, ts, data} with ms-precision UTC `Z` times.
- Events equal REST: alert.created is sent once per alert, then alert.updated on PATCH; incident.created
  and incident.updated; action.updated on proposal; run.updated through completion. A run's alert.created
  ids equal `/alerts?run_id`, all labelled simulation.
- Flows: no frame holds more than 25 flows, at most 4 frames in any second, and shown + dropped equals the
  3000 flows sent.
- stats arrive at 0.7–5.8 s intervals, and open_alerts and open_incidents equal `/alerts` and `/incidents`.
- ping arrives within 20 s.
- Logout, deactivation, a role change, and a password change from another session each close the socket
  with 4401.
- A client that never reads is closed with 4408 after 8000 events' worth of alerts.

## A8 across all pages (2026-12-30)

Commit a98ff52 (web and API from one clean `git archive` export, `qa/tools/clean_stack.sh`), Chromium headless
through Playwright, signed in as a fresh admin. Data: live traffic among 90 hosts and 30 external peers (so the
topology is cut to 60 nodes), a port scan, a multi_stage run at 20x, its incident and a report.

Command: `qa/.venv/bin/pytest -q -p no:playwright qa/e2e/test_pages_a8.py -m "not slow"`, giving **51 passed** at 360,
768 and 1280 px. With 1920 px added afterwards, `-k 1920` gives **15 passed**, so the total is 66 of 66.

- 15 pages (/, /login, /command, /live, /network, /incidents, an incident, an alert, /intel, /analysis, /response,
  /reports, a report, /settings, /profile) at 360, 768, 1280 and 1920 px:
  - no serious or critical axe issue;
  - no sideways scroll;
  - no console or page error;
  - 40 Tabs that never stay on one element, each focused element drawn with a ring or shadow.
- 6 pages with `prefers-reduced-motion: reduce`: no animation longer than 50 ms, and none infinite.
- The first run on a948ea7 found D29 (three sideways-scrolling regions a keyboard could not reach), D30 (landing
  header overflow from 768 to 1000 px) and D31 (focus not visible on the Recharts charts and the landing module
  rows). EREN fixed all three in a98ff52, and this run is the retest (51/51 at 360, 768 and 1280 px; 1920 px came later).

### Topology frame rate at 60 nodes

Command: `pytest -q -s -p no:playwright qa/e2e/test_pages_a8.py -m slow`, three runs on a quiet machine
(load averages 1.6–1.9). It uses `/network/topology?window=1h` with 60 nodes (`truncated: true`) and checks that
60 nodes are drawn. It measures `requestAnimationFrame` intervals for 3 s idle, 3 s during a mouse-drag pan,
and 1.5 s after a wheel zoom. The test asserts that the viewport transform changes on the pan and on the zoom.
An earlier version dragged from a spot that did not pan, so its numbers measured a still graph; they were
discarded.

| Run | Edges | Idle fps / p95 ms | Pan fps / p95 ms | After zoom fps / p95 ms | Worst frame ms |
|---|---|---|---|---|---|
| 1 | 310 | 60.0 / 16.8 | 60.0 / 16.8 | 60.0 / 16.8 | 16.8 |
| 2 | 256 | 60.0 / 16.7 | 60.0 / 16.8 | 60.0 / 16.7 | 16.8 |
| 3 | 225 | 60.0 / 16.8 | 60.0 / 16.8 | 60.0 / 16.8 | 16.8 |

Headless Chromium caps `requestAnimationFrame` at 60 Hz, so 60 fps is the ceiling of this method, not a measure
of headroom. The edge count grows because each run adds traffic to the same database. The last run's JSON is
written to `qa/e2e/results/topology_fps.json`.

Not tested in A8: browsers other than Chromium, screen-reader output, real GPU or high-refresh displays, touch.

## A3 rerun on HEAD (2026-12-30)

Commit c2e2ae1: API and web from one clean export, with a reset `dectovar_test` (`qa/tools/clean_stack.sh HEAD`).
The product code is the same as a98ff52.

- **Role matrix updated.** The 67 routes in `qa/api/role_matrix.py` match the 67 operations in the served
  `/api/v1/openapi.json` exactly. Intel, analysis and reports are built, so the "not built" outcome is gone:
  a 501, or any 5xx, is now a failure for every role. `qa/api/test_roles_live.py` gives **375 passed**, with 372
  of 372 route × role checks passing and no 5xx (`qa/api/results/role_matrix.json`). Before, there were 331
  passes and 41 "not built".
- **Full API suite.** `qa/.venv/bin/pytest -q -p no:playwright qa/api` gives **583 passed, 7 failed** in 5 min 47 s:
  - D32: 2 failures. `/network/stats` series leaves out a flow stamped up to 5 minutes ahead (accepted by
    `/ingest`). Reproduced on its own: one flow at now+3 min makes flows 11840 and series 11839.
  - D33: 1 failure. `Provider.attribution` and `data_as_of` are served but not in CONTRACT.md.
  - Test too strict: 4 failures. `false_positive_rate` is rounded to 4 decimals (0.4667 for 7/15), and the
    tolerance was 1e-6; it is now 5e-5. Run on its own afterwards, `test_m9_live.py` gives 21 passed.

## A9 clean clone (2026-12-30)

`git clone` of 7aeadd3 into a new directory (the product code is the same as a98ff52 and c2e2ae1). macOS,
Python 3.12.16, Node 26.13.0, PostgreSQL 16. The README was followed literally, with three deviations that
ARMIN's limits require (port 8001/3001 and the `dectovar_test` database, never `dectovar`):

1. Instead of `createdb dectovar`, the public schema of `dectovar_test` was dropped and recreated, and
   `DATABASE_URL` in `.env` was pointed at it.
2. `.env`: `PORT=8001` and `ALLOWED_ORIGINS` for 3001; `frontend/.env.local`: both lines changed to 8001; then
   `PORT=3001 npm run dev`. All of this comes from backend/README.md and the comments in `.env.example`.
3. In the Tests section, `createdb dectovar_test` was skipped because the database exists (see unclear point 2).

| Step | Result |
|---|---|
| `python3.12 -m venv .venv`; `pip install -c constraints.txt -e '.[dev]'` | ok, 16 s |
| `cp ../.env.example ../.env`, DEMO_MODE=true | ok |
| `dectovar.cli migrate` | ok, "database migrated to 0002" |
| `dectovar.cli seed-demo` | ok, three demo runs (1, 1, 6 alerts) |
| `python -m dectovar.serve` | ok, /health `{"status":"ok","database":true}` |
| `cp .env.example .env.local`; `npm ci`; `npm run dev` | ok, 5 s; /, /login and /command answer 200 |
| Open the app, "Open the interactive demo" | ok: landing page → /login → demo button → /command, WebSocket open, no console errors (Chromium) |
| `cd backend && .venv/bin/pytest -q` | **139 passed** in 66 s |
| `cd frontend && npm test && npm run typecheck && npm run lint` | **109 passed** (17 files); typecheck and lint clean |
| `python3 scripts/checkpoint.py --base http://127.0.0.1:3001` | **10 of 10 PASS**, clean-up PASS, 22 s |

Unclear points (nothing failed):
1. Quick start: "choose **Open the interactive demo**". On the landing page that control is a link to /login, and
   the demo itself is a second control with the same name there, so it takes two clicks.
2. Tests: `createdb dectovar_test && .venv/bin/pytest -q`. On a machine where `dectovar_test` exists,
   `createdb` fails and, because of `&&`, the tests never run. `createdb dectovar_test 2>/dev/null; …` or a
   separate line would avoid this.
3. Tests: the three lines each start from the repository root (`cd backend`, then `cd frontend`). As one block
   pasted into a single shell, the second `cd frontend` runs inside backend/ and fails.
4. `npm ci` prints `npm warn install-scripts … fsevents@2.3.3`. It is harmless (an optional macOS dependency),
   but the README does not say so.
5. Running on other ports takes four edits across two files (`PORT`, `ALLOWED_ORIGINS`, and both `.env.local`
   lines). backend/README.md says this, but the Quick start only points there.

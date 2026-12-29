# Task board

P1 is needed for the ten-step user journey. P2 is needed for acceptance. P3 is a bonus.

## MIKASA

| ID | Task | Pri | Needs | Status | Acceptance | Files |
|---|---|---|---|---|---|---|
| M1 | Project skeleton, config, DB models, first Alembic migration | P1 | – | done | `alembic upgrade head` works on an empty database | `backend/` |
| M2 | OpenAPI for the whole contract; every route present with its final schema | P1 | M1 | done | EREN can generate types. Unfinished routes return 501, never made-up data | `backend/dectovar/api` |
| M3 | Auth, roles, CSRF header, rate limit, audit log, WS tickets | P1 | M1 | done | Contract section passes ARMIN's tests | `core/` |
| M4 | Ingest pipeline and persistence | P1 | M1 | done | 1000-event batch accepted; bad rows are reported individually | `ghost/` |
| M5 | ARES rule engine, pure and event-time | P1 | – | done | Unit tests on both sides of every threshold, and out-of-order events | `ares/` |
| M6 | Orchestrator: dedupe, risk score, correlation, incidents | P1 | M4 M5 | done | `multi_stage` gives one incident, not many | `orchestrator/` `titan/` |
| M7 | Simulation and replay run engine | P1 | M4 | done | Same seed gives same alerts at 1x and 20x | `runs/` |
| M8 | WebSocket hub | P1 | M3 | done; ARMIN's own tests follow in A4 | Slow client cannot stall ingest | `core/` |
| M9 | Overview, network, analytics endpoints | P1 | M4 | done: ARMIN's 21 checks match every total against a recount of the raw lists (47d58d7) | Totals reconcile with the lists | `ghost/` `oracle/` |
| M10 | Reports: PDF, CSV, JSON | P1 | M6 | done | Opens, states its origins, CSV is injection-safe | `oracle/` |
| M11 | CIPHER feeds and enrichment | P2 | M4 | done: 119 tests; one live download per feed parsed by MIKASA, a sync into a database not run by LEVI | Offline shows `stale` or `never_synced`, never "clean" | `cipher/` |
| M12 | PHANTOM training, inference, evaluation on UNSW-NB15 | P2 | M4 | code done; evaluation blocked, the official UNSW-NB15 site is down (503) | One command reproduces the metrics file | `phantom/` |
| M13 | Sensor: pcap file, live interface, Zeek conn.log | P2 | M4 | done; live capture and real Zeek output **untested** | pcap to alerts, end to end, without root | `sensor/` |
| M14 | Dockerfiles for both apps, Compose (files only) | P2 | M1 E1 | done as files: reviewed by reading, **untested** until L7 | Files written and reviewed, marked **untested**. Nothing else depends on them | root |
| M16 | Native setup: npm, venv and local PostgreSQL, without Docker | P1 | M1 | done: followed literally from a fresh clone on macOS at b9bcffb, journey passes; Linux untested | Documented commands go from a clean clone to a running API; the database is set by `DATABASE_URL` alone | `backend/` `.env.example` |
| M15 | Throughput and latency benchmark | P2 | M6 | done: MIKASA measured 6,405 events/s, p50 270 ms, p95 316 ms under load on a busy M2 laptop; LEVI repeats it on a quiet machine before publishing | Script writes the results file | `bench/` |

## EREN

| ID | Task | Pri | Needs | Status | Acceptance | Files |
|---|---|---|---|---|---|---|
| E1 | Next.js skeleton, tokens, type, core components, `DESIGN.md` | P1 | – | done | Builds under `strict` | `frontend/` |
| E2 | API client, auth flow, WebSocket client with resync | P1 | M2 M3 | done | Handles 401 refresh, reconnect and `seq` gaps | `lib/` |
| E3 | App shell, login, demo entry, page transitions | P1 | E1 | done: menu, titles, sign-out and redirects checked by LEVI on 3208df8; pages open in about 0.33 s the first time, 0.2 s after | Keyboard usable; works at 360 px | `app/` |
| E4 | Command Centre | P1 | E2 M9 | done | Real data; origin labelled | |
| E5 | Live Threat Monitor with run controls | P1 | E2 M7 M8 | done | Start a scenario, watch alerts arrive | `/live`; frame-batched, capped, pausable |
| E6 | Network Activity with topology | P1 | E2 M9 | done; frame rate at 60 nodes not measured yet (A8) | 60 nodes stays smooth; has a table alternative | `/network`; graph and table views |
| E7 | Incident list and investigation, alert evidence | P1 | E2 M6 | done | Evidence shows observed against threshold | |
| E8 | Incident Response with approval | P1 | E2 M6 | done; ARMIN tests the approval path in A6 | Says plainly that DECTOVAR executes nothing | |
| E9 | Reports and Analytics | P1 | E2 M9 M10 | done | Generate and download | |
| E10 | Landing page | P1 | E1 | done: LEVI checked 9a33c10 at 1440 and 360 px | Previews are the real UI, no invented customers or numbers | |
| E11 | Threat Intelligence | P2 | E2 M11 | Feodo synced and shown (1 indicator, credit with date). Spamhaus sync failed with a 500 on a duplicate CIDR (sent to MIKASA); not retried | `unavailable` and `no_match` look different | |
| E12 | AI Analysis | P2 | E2 M12 | done; the screens for a trained model are not seen on real data yet (M12) | Shows evaluation limits; handles `not_trained` | |
| E13 | Settings, users, sensors, rules, profile | P2 | E2 M3 | done: LEVI created, changed and deactivated users, switched a rule off and on and saw detection follow, and used a sensor key, on a private copy of 300549b | Hidden and refused by role | |
| E14 | Loading, empty, error, offline, reduced motion, a11y pass | P2 | E3–E13 | done: no axe violations on any route (EREN), no motion with reduced motion on (LEVI); ARMIN repeats it independently in A8 | axe has no serious issues | |

## ARMIN

| ID | Task | Pri | Needs | Status | Acceptance | Files |
|---|---|---|---|---|---|---|
| A1 | Test strategy and cases mapped to the acceptance list | P1 | – | done | Each acceptance item has a check | `docs/qa/` |
| A2 | Independent labelled scenario generator, including hard benign cases | P1 | – | done | Written from the contract, not from MIKASA's code | `qa/scenarios` |
| A3 | API contract, auth, role and validation tests | P1 | M2 M3 | doing | Every route by every role | `qa/api` |
| A4 | WebSocket tests | P1 | M8 | done: 20 of 20 (b63fc70) | Ticket reuse, origin, order, slow client | `qa/api` |
| A5 | Detection evaluation: P, R, F1, FPR, FNR, latency | P1 | A2 M6 | doing | Script writes the JSON that the API serves | `qa/eval` |
| A11 | Detection limits: recall against attack intensity (scan rate, guess rate, sources, volume), at and below each threshold | P2 | A5 | done | A curve or table per rule that shows where misses begin. Thresholds are not tuned from it | `qa/eval` |
| A6 | Browser test of the ten-step journey | P1 | E4–E9 | done: ten steps, 5 of 5 runs from a reset database, about 41 s each (web d2ef232, API 33d7986); the approval path passes 3 of 3 with three real accounts (47d58d7) | Passes from a clean database | `qa/e2e` |
| A7 | Security assessment | P2 | M3 | done: docs/qa/SECURITY.md (f37f953); two low defects, D27 fixed, D28 open | Written findings with reproduction | `docs/qa/` |
| A8 | Responsive, accessibility, browser checks | P2 | E14 | done: 66 of 66 page checks at four widths, 60 fps at 60 nodes (29b7e17); LEVI found no sideways scroll on 15 pages at 17 widths | 360, 768, 1280, 1920 | `qa/e2e` |
| A9 | Clean-clone startup check of the README, native services only | P2 | L4 | todo | Followed literally | |
| A10 | Regression and release-readiness report | P2 | all | todo | Lists what was not tested | `docs/qa/` |

## LEVI

| ID | Task | Status |
|---|---|---|
| L1 | Architecture, contract, board, delegation | done |
| L2 | Integration checkpoint 1: login, run a scenario, alert on screen | done: API by script, screen by EREN's E5 captures |
| L3 | Integration checkpoint 2: full journey | done: over the API, by hand in the browser (LEVI, c51fac6), and by ARMIN's test from a clean database, 5 of 5 (web d2ef232, API 33d7986) |
| L4 | README, setup guide, demo script, limitations | doing: README and demo guide first version in, final pass after the last pages |
| L5 | Final review and acceptance | todo |
| L6 | `docs/DOCKER.md`: separate deployment and testing guide, written after all other work is finished | draft written, final check against the release commit at the end |
| L7 | Run the Docker guide for real | approved by the user on 2026-12-29: install Colima, Docker CLI and Compose with Homebrew and run the guide after all other tasks (decision 17) |

## Defects

ARMIN adds rows. The owner fixes, ARMIN retests and closes.

| ID | Severity | Owner | Summary | Status |
|---|---|---|---|---|
| D1 | high | MIKASA | Copying `.env.example` sets `SECRET_KEY` to an empty string: the API starts, then every sign-in fails (`InvalidKeyError`). Treat empty as unset, and have start-up reject it outside development | done (ARMIN retest on c508d60: empty SECRET_KEY → sign-in 200 in development; ENV=production and ENV=test refuse to start) |
| D2 | high | MIKASA, EREN | Two tabs refreshing at once are taken for token theft and the session ends. Contract v1.2: 409 within 10 s of rotation | done (ARMIN on API c587bd5, web b4a1ad3, two real tabs in one browser context, access cookie removed, both navigate at once: with Web Locks one rotation [200], both tabs stay signed in; with `navigator.locks` removed and both refreshes held then released together the server sees reuse [200, 409], the tab retries, both stay signed in; `/auth/me` 200 in both. 4/4 runs. `qa/e2e/test_login_shell.py::test_d2_two_tabs_survive_a_simultaneous_refresh`) |
| D3 | low | MIKASA | Argon2 runs on the event loop, so each sign-in pauses ingest and WebSockets. Run it in a thread | done (ARMIN retest on c508d60: /health worst 60–118 ms during 8 sign-ins vs ~360 ms before; serial chain ~430 ms; 5/5) |
| D4 | low | MIKASA | OpenAPI `ErrorBody` lists `details` as required; the contract has `details?` and responses omit it, so generated TS types are wrong. Repro: `qa/api/test_schema.py::test_error_body_matches_contract` | done (ARMIN retest on b80fa5f: `test_error_body_matches_contract` passes) |
| D5 | high | MIKASA | `python -m dectovar.cli seed-demo` crashes (`ModuleNotFoundError: dectovar.seed`), so with `DEMO_MODE=true` `/auth/demo` is always 404 and the journey's demo entry cannot start. Blocks 62 role-matrix cases. Repro: run it against `dectovar_test`, then `POST /auth/demo` | done (ARMIN retest on b80fa5f: seed-demo creates the demo analyst; `/auth/demo` 200, is_demo; 62 demo role cases now run and pass or are not built) |
| D6 | medium | MIKASA | `POST /auth/logout` with a Bearer token returns 204 but the token keeps working (contract: logout ends that session). Repro: `qa/api/test_auth_live.py::test_logout_with_bearer_ends_that_token` | done (ARMIN retest on b80fa5f: Bearer logout → 204, then the token is 401) |
| D7 | low | MIKASA | `/ingest` answers 501 before checking `X-Sensor-Key`: no key, a bad key, a user token and a deleted sensor's key all give 501, not 401. Repro: `test_roles_live.py -k ingest`, `test_auth_live.py -k "ingest_and or sensor_key"` | done (ARMIN retest on b80fa5f: missing, bad and deleted-sensor keys and user tokens → 401 on /ingest) |
| D8 | high | MIKASA | `pipeline.process` changes engine and dedupe state before the database commit. If the write fails, memory holds an alert that has no row: later activity updates nothing and the attack goes unreported until the quiet period ends. Found by code review, not yet reproduced | done (ARMIN retest on c587bd5: `TEST_DATABASE_SCHEMA=armin_qa pytest tests/qa` 9/9, resend and control pass; no ghost broadcast verified with MIKASA's dba8362 `tests/test_ingest.py -k d8` 1/1, reviewed: hub patched, the committed batch is recorded so the patch is live, the failed batch adds no flows frame and no alert.created, the resend sends exactly one alert.created whose id is the only stored alert) |
| D9 | medium | MIKASA | `engine.py:279` passes source and destination to the allowlist, so allowlisting a host also hides attacks against it. Contract v1.3 defines the direction | done (ARMIN retest on 015bc5d: `backend/tests/qa/test_d9_allowlist.py` 7/7 pass; on 460d13d 3 fail exactly at the bug and both exceptions) |
| D10 | high | MIKASA | A summary report can show simulated incidents while stating `origins: []` and "This report contains no events": `origins` counts flows, sign-ins and alerts in the window, but incidents are listed by `updated_at`. Repro: age all events and alerts by 3 days, update an incident today, `POST /reports {"kind":"summary","window":"24h"}` | done (LEVI retest on 3d67587: aged repro now gives origins [simulation] and the simulated statement) |
| D11 | medium | MIKASA | A summary report cuts high and critical alerts at 50 and incidents at 25 without saying so. Repro: 210 such alerts in the window, 50 listed, no total next to the list | done (LEVI retest on 3d67587: 50 of 210 stated in content and CSV) |
| D12 | medium | EREN | `/live` at 1440 px: the flow stream table is wider than its panel, so the origin stamp in the last column is cut off to a sliver. The stamp must be visible without scrolling sideways | done (LEVI retest in Brave on d2ef232) |
| D13 | medium | EREN | The top bar is see-through while scrolling: on `/live` the run panel's text shows through behind "Demo account" and the account menu, and both become hard to read | done (LEVI retest in Brave on d2ef232) |
| D14 | low | EREN | `topology.tsx:250` hides the React Flow attribution; its authors ask that only paying subscribers do that, and the console says so. Show it | done (shown on /network, checked by LEVI on c51fac6) |
| D15 | medium | EREN | Shell text in `ink-4` has a contrast of 3.37:1 against the 4.5:1 minimum, 11 nodes on `/command` (ARMIN, `qa/e2e/test_login_shell.py`; first reported as D14) | done (ARMIN retest on web f913998: `qa/e2e` 15/15, shell axe clean at 360/768/1280 px) |
| D16 | low | EREN | The account button's accessible name does not contain its visible initials (ARMIN; first reported as D15) | done (ARMIN retest on web f913998: `qa/e2e` 15/15, shell axe clean at 360/768/1280 px) |
| D17 | medium | EREN | The incident and alert lists default to the last 7 days, so older open work is hidden. The contract gives these lists no default window for that reason. Add "All time" and make it the default | done (LEVI retest in Brave on d2ef232) |
| D18 | low | EREN | Alert evidence says a feature's contribution is "how much it pushed the anomaly score". Contract v1.7: it is the feature's share of the distance from normal traffic, not the model's reasoning | done (LEVI read the new text in d2ef232; not seen on screen, there is no trained model) |
| D19 | medium | EREN | Toasts are see-through and stack up over the page: after three downloads they cover the "Create report" button on `/reports` for several seconds, and the text behind shows through | done (LEVI retest in Brave on d2ef232) |
| D20 | high | MIKASA | Importing a pcap file or a Zeek log stores its events and alerts as `origin: live`, and `--rebase` moves their times to now, so an old recording appears as a live attack. `tests/test_sensor.py:190` expects `live`. Contract v1.8 defines recordings as `replay` | done (LEVI retest on a clean copy of HEAD: a 2024 capture with --rebase is replay in alerts, flows and report; live posture stays 0; deleting it leaves the rest) |
| D21 | high | MIKASA | `python -m dectovar.sensor pcap file.pcap` reads 0 flows from a valid Ethernet capture and exits 0. `flows.py` opens the file before scapy's layers are imported, so every packet stays raw ("unknown LL type [1]"). The tests import the layers themselves, which hides it. Repro: `--dry-run pcap` in a fresh process on any Ethernet pcap; importing `scapy.layers.l2` and `inet` first gives 60 flows | done (LEVI retest on 9d53052: the real command reads Ethernet, raw IP, loopback and pcapng files; a file with no IP traffic is an error) |
| D22 | medium | MIKASA | Docker files, found by reading: (1) `frontend.Dockerfile` copies `/app/public`; `frontend/public` is an empty folder that git does not track, so the build fails from a fresh clone; (2) `NEXT_PUBLIC_WS_URL` is set only at build time, but `src/proxy.ts` also reads it when running, so the page's security policy would allow `ws://127.0.0.1:8000` while the browser uses `ws://localhost:8000`; (3) `TRUSTED_PROXIES` trusts the whole subnet, including the gateway that host traffic comes through, so a client on port 8000 could forge its address | done (LEVI read d7a119f; not run, no Docker) |
| D23 | low | MIKASA | In Docker the AI Analysis page would show no rule results and no detection limits, because neither file is in the image. Two read-only mounts at the default paths (`/qa/eval/results`, `/qa/limits/results`) fix it without any setting; LEVI checked the paths natively with the same folder layout | done (LEVI read d563b87; not run, no Docker) |
| D24 | low | MIKASA, EREN | Settings: a rule nobody has edited says "Changed 01 Jan 2026", a made-up date (`ares/config.py:48`); contract v1.11 makes it null and the page says "Default settings". The PHANTOM rule says "On" although no model is trained, so it cannot fire; the page must say so | done (265a2b8, 3208df8; LEVI checked on screen) |
| D25 | medium | MIKASA, EREN | Response actions carry no origin, so an action on a simulated incident is not stamped in /response (found by EREN). Contract v1.12 adds `origin` | done (f702dfb, a948ea7; LEVI saw the stamp in the queue and on the incident) |
| D26 | high | MIKASA | The first real Spamhaus DROP sync failed with a 500: that day's list names 45.221.116.0/22 twice (found by EREN) | fixed in 1fb28b2: repeats are merged and a storage failure is recorded; closes after one real sync, not before 00:30 on 30 December |
| D27 | low | MIKASA | Responses that carry a secret have no `Cache-Control`: `/auth/token` (access token), `/auth/login` (user, sets session cookies), `/auth/ws-ticket` (ticket) and `POST /sensors` (the only time the sensor key is shown). A shared or misconfigured proxy or a browser cache may keep them; they should be `Cache-Control: no-store`. Also: the API answered directly on its port sends no `X-Content-Type-Options`/`X-Frame-Options` (the web proxy adds them) and says `server: uvicorn`. Repro: `qa/api/test_security_live.py::test_secret_responses_are_not_cacheable` (API 4c80b98) | done (ARMIN retest on 7a18b4b, includes 937d933: `test_security_live.py` 11/11; /health has nosniff, X-Frame-Options, Referrer-Policy, no-store, no server line) |
| D28 | low | MIKASA | `python -m dectovar.sensor pcap` imports a truncated capture as if it were whole: a pcap cut mid-packet (ARMIN's own `truncated.pcap`, half of a 92-packet file) gives `sent 15 flows … stored as recording` and exit 0. The only sign is Scapy's generic `WARNING: Pcap: packet has been truncated`; the last flow is cut short (a probe without its answer). The sensor should say the file is truncated and the import partial (with the packet count read), and exit non-zero or ask for a flag. Repro: `qa/capture/make_pcaps.py <dir>` then `pcap --dry-run <dir>/truncated.pcap` (backend 7a18b4b) | done (ARMIN retest, sensor CLI from a clean export of cfe35a1, includes ce7964f: `qa/capture/test_capture_cli.py` 13/13; truncated.pcap exits 2 with "cut short after 35 packets; imported as a partial recording", the run is named "truncated.pcap (partial)"; whole files still exit 0) |
| D29 | medium | EREN | Keyboard users cannot scroll three sideways-scrolling regions (axe `scrollable-region-focusable`, serious): the landing page's pipeline diagram (`.-mx-4.overflow-x-auto`, 672 px in 352 px at 360 px wide), /network "Recent flows" table (680 in 286 at 360 px, also at 768 px) and the alert page's Evidence table (444 in 294 at 360 px). None holds a focusable element, so Tab never reaches them. Fix: `tabIndex={0}`, `role="region"` and an `aria-label` on each scroll wrapper, with a visible focus ring. Repro: `qa/e2e/test_pages_a8.py -k "360"` (web a948ea7 via export 7a18b4b) | done (ARMIN retest on a98ff52: `qa/e2e/test_pages_a8.py` 51/51, plus 15/15 at 1920 px) |
| D30 | medium | EREN | The landing page scrolls sideways between about 768 and 1000 px wide (128 px at 768, 76 at 820, 0 at 900): the header's "Sign in" and "Open the interactive demo" group (`div.ml-auto`) ends at x=896 in a 768 px window. Repro: `qa/e2e/test_pages_a8.py -k "test_page and /-768"` | done (ARMIN retest on a98ff52: `qa/e2e/test_pages_a8.py` 51/51, plus 15/15 at 1920 px) |
| D31 | low | EREN | Focus not visible in two places. (1) The Recharts charts on /command and /network are Tab stops (`svg.recharts-surface`, `role="application"`, `tabindex=0`) with `outline: none` and an empty `<title>`: focus shows only as the tooltip, and a screen reader hears an unnamed application. Give the chart an accessible name and a focus ring, or `accessibilityLayer={false}` with a data table nearby. (2) The landing page's module rows (`div[tabindex=0]`) show focus only as `focus-visible:bg-[oklch(1 0 0/0.025)]`, a 2.5% tint. Repro: `qa/e2e/test_pages_a8.py -k "command or network or /-1280"` | done (ARMIN retest on a98ff52: `qa/e2e/test_pages_a8.py` 51/51, plus 15/15 at 1920 px) |
| D32 | low | MIKASA | `GET /network/stats` counts a flow stamped up to 5 minutes in the future (which `/ingest` accepts, CONTRACT "over 5 minutes in the future is rejected") in `flows`, but its `series` stops at the current minute's bucket, so `sum(series.flows) < flows`. Repro on c2e2ae1: `window=1h` gave flows 11839 = series 11839; after ingesting one flow at now+3 min, flows 11840, series 11839, last bucket still the current minute. Seen in the full A3 run as `test_network_stats_reconcile[all-1h]`/`[live-1h]` off by one (20887 vs 20886). Either extend the last bucket to cover accepted future skew, or clamp the window's upper bound to the series end for every total | open |
| D33 | low | MIKASA | Contract drift: `Provider` is served with `attribution` and `data_as_of` (added in 6922d08, used by the intel page), but `docs/CONTRACT.md` `interface Provider` has neither. `qa/api/test_schema.py::test_interfaces_match_components` fails: "Provider: missing [], extra ['attribution', 'data_as_of']". Add both to the contract (with their types and meaning), with LEVI's approval as contract owner | open |

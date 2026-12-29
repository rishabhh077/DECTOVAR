# DECTOVAR test strategy (A1)

Owner: ARMIN. Version 1.1, 2026-12-29. Binding inputs: `docs/CONTRACT.md` v1.1, `docs/ARCHITECTURE.md`,
`docs/TASKBOARD.md`. Where those are silent or contradict each other, the gap is listed in §8 and
was sent to LEVI.

## 1. Scope and rules of engagement

- Targets: ARMIN's own instances on `127.0.0.1:3001` (web) and `127.0.0.1:8001` (API), database
  `dectovar_test` only. Ports 3000 and 8000 belong to EREN's and MIKASA's dev servers and are not touched.
- No packets are sent. Pcap tests build packets with Scapy and write them to a file.
- No `sudo`, nothing outside the project folder, no push.
- ARMIN does not fix production code. Defects go on the board with a reproduction, the owner is
  messaged, ARMIN retests and closes.
- **No Docker on this machine (user decision).** Every test runs against native services: the backend
  venv, the npm frontend and local PostgreSQL (`dectovar_test`). Docker deployment is **not tested**;
  reading the Dockerfiles and Compose file is a review, not a test.
- Every result in a report is produced by a script or command that is named next to it.
  An untested item is listed as untested, with the reason.

## 2. Layers

| Layer | Where | Tool | Runs against |
|---|---|---|---|
| Scenario generator self-tests | `qa/scenarios/tests` | pytest | nothing (pure) |
| Contract conformance | `qa/api` | pytest + httpx, jsonschema | `/api/v1/openapi.json` and live responses |
| Auth, roles, validation | `qa/api` | pytest + httpx | API on :8000 with `dectovar_test` |
| WebSocket | `qa/api` | pytest + `websockets` | API on :8000 |
| Detection evaluation | `qa/eval` | Python | labelled scenarios → `/ingest` → `/alerts` |
| Pcap path | `backend/tests/qa` | pytest + Scapy (write only) | sensor in file mode |
| Browser journey | `qa/e2e` | Playwright (Chromium; WebKit and Firefox for A8) | web on :3000 |
| Responsive / a11y | `qa/e2e` | Playwright + axe-core | web on :3000 |
| Security | `docs/qa/SECURITY.md` + scripts in `qa/security` | httpx, pip-audit, npm audit, gitleaks-style regex scan | :3000, :8000, the repo |
| Clean clone | scratch directory | the README, followed literally | fresh clone, native setup: Python venv, npm, local PostgreSQL |

## 3. Test data

- **Seeded users** created by the test fixture through the admin API: one admin, one analyst, one
  viewer, one deactivated analyst, plus the demo analyst when `DEMO_MODE=true`.
- **Labelled scenarios** (A2): `qa/scenarios`, seeds 101 (tuning) and 202 (held-out). Synthetic.
- **Contract scenarios** (MIKASA's run engine, `baseline` … `multi_stage`): used for the journey and
  the 1x/20x determinism check, never as the evaluation yardstick.
- Every fixture creates what it needs and removes only what it created.

## 4. Detection evaluation: definitions fixed before any run

Implemented in `qa/scenarios/matching.py`; changing it after a run requires a note in the report.

- **Episode.** A labelled stretch of activity. Every generated event belongs to exactly one.
  Attack episodes carry `expected_rules` (any one suffices) and `tolerated_rules`.
- **Match.** An alert matches an attack episode when
  (1) `rule_id ∈ expected_rules`;
  (2) `src_ip ∈ episode.src_ips`, or `src_ip` is null and `dst_ip ∈ episode.dst_ips`;
  (3) `[first_seen, last_seen]` overlaps `[start − 120 s, end + 120 s]` (after the ingest time shift).
- **Charging.** Each alert is charged at most once, in this order: matches an attack episode (TP
  alert); near an attack episode with a tolerated rule (neutral); near an attack episode with another
  rule (one wrong-rule FP); near benign episodes only (charged to the shortest one); near nothing
  (one unattributed FP). An attack episode takes an alert before a benign episode with the same
  source and time, since an infected workstation also has background traffic.
- **TP** attack episode with ≥ 1 matching alert. **FN** attack episode with none.
  **FP** (`confusion.fp`) benign episodes charged with an alert + wrong-rule alerts + unattributed
  alerts. **TN** benign episode charged with none.
- **Rates.** `precision = tp / (tp + fp)` with that wide fp. `false_positive_rate` = benign episodes
  charged / all benign episodes, so unattributed and wrong-rule alerts are not in it (contract v1.1).
- **Change note.** v1 of this section let one alert count against both an attack and a benign
  episode, and put unattributed alerts in the false positive rate. LEVI found it in review; it was
  fixed before any evaluation had run, so no published number was affected.
- **Tuning and publishing (C6).** Tuning uses `dectovar.orchestrator.offline.evaluate(...)`.
  Published numbers come only from an end-to-end run through `/ingest`; A5 checks that the offline
  and end-to-end paths give the same alerts and reports any difference. The API reads the result
  from `RULE_EVALUATION_PATH` (default `qa/eval/results/rules.json`).
- **Units.** Benign units are one per background workstation, one for admin SSH, and one per hard
  benign case. The false positive rate depends on that choice and the report says so.
- **Latency (contract v1.3).** Detection latency is measured by the client only: a WebSocket listener
  records when each `alert.created` arrives; the alert's `last_seen` at creation is the triggering
  event's time and identifies the batch that carried it; latency = arrival − that batch's send time.
  It goes to `Evaluation.latency_ms {p50, p95, n}` over matched alerts. The alert's own
  `detection_latency_ms` is the engine's decision time and is never published as detection latency
  (`matching.py` ignores it; a test enforces that). Caveats stated in the file: the replay sends as fast
  as the API accepts, so the batch includes queueing; latency varies between runs on a shared machine.
  `per_rule` gives tp, fp, fn per rule as defined in `matching.py`.
- **Tuning discipline.** MIKASA may tune on seed 101. Only seed 202 results are published in
  `qa/eval/results/rules.json`. If thresholds change after a held-out run, a fresh held-out seed is
  generated and the old result is kept in the report, not replaced.
- Only `ares.*` alerts count for the rules evaluation; PHANTOM has its own evaluation (M12).

## 5. Acceptance checks

The board's acceptance column and the architecture principles, each with the check that proves it.
"Owner" is who makes it pass; ARMIN runs every check. IDs are referenced from test names.

### 5.1 Architecture principles

| ID | Acceptance | Check | Task |
|---|---|---|---|
| P-1 | Rule windows use event time | Ingest the same labelled set in time order and shuffled within 30 s; alerts must be equal (rule, src, first_seen, last_seen). Replay contract scenario at 1x and 20x with the same seed; alerts equal after removing the start-time offset | A5 |
| P-2 | Deterministic engine | Same events twice into a fresh database → identical alert multiset | A5 |
| P-7 | Runs are isolated (C1) | Ingest live flows from internal IP X, and run a simulation that uses X, at overlapping times: no alert or incident contains both a live and a simulated event (check sample ids and `run_id`); `DELETE /runs/{id}` removes only that run's flows, alerts and incidents, and live counts before and after are equal | A5 |
| P-3 | Origin is never lost | For a simulation run: every flow, alert, incident, report section has `origin=simulation`; `/ingest` with a body claiming another origin still stores `live`; UI shows the origin badge on every non-live item | A3, A6 |
| P-4 | Evidence or it did not happen | Every alert detail has ≥ 1 observation with `observed` and `threshold`; `risk_factors` sum to `risk_score` before the cap; every sample id resolves via `/flows/{id}` or `/auth-events` | A3, A5 |
| P-5 | No invented facts | With no network: providers are `stale`/`never_synced`/`unconfigured`, `/intel/ip/…` verdict is `unavailable`, never `no_match`; summary `method="template"` | A3, A6 |
| P-6 | DECTOVAR never acts | No route or code path executes a response action: grep for subprocess/socket send in backend; `/actions/{id}/complete` only records | A7 |

### 5.2 MIKASA

| ID | Acceptance | Check | Task |
|---|---|---|---|
| M1 | `alembic upgrade head` on an empty database | Drop and recreate `dectovar_test`, run it, then `alembic check` | A9 |
| M2 | OpenAPI covers the contract; unfinished routes 501 | Diff every method+path and every schema in the contract against `/openapi.json`; call every route, accept only contract status codes or 501 | A3 |
| M3 | Auth, roles, CSRF, rate limit, audit, tickets | Role × route matrix (§6); CSRF header on every cookie mutation; login throttling per IP and per account; refresh reuse revokes family; ticket single use and 30 s expiry; every mutation leaves one audit row | A3, A4, A7 |
| M4 | 1000-event batch accepted; bad rows reported individually | 1000 valid → `accepted=1000`; 1001 → rejected whole; batch with bad rows at known indexes → those indexes and kinds in `rejected`, the rest stored | A3 |
| M5 | Thresholds both sides; out-of-order | Black-box: labelled set shuffled within 30 s gives the same alerts. White-box unit tests are MIKASA's | A5 |
| M6 | `multi_stage` gives one incident | Run `multi_stage` → exactly one incident with `created_by=correlation`, containing all its alerts | A5, A6 |
| M7 | Same seed, same alerts at 1x and 20x | As P-1 | A5 |
| M8 | Slow client cannot stall ingest | Open a socket and never read; ingest 20 × 1000 events; ingest p95 stays within 2× the no-socket baseline and the slow client is closed with 4408 | A4 |
| M9 | Totals reconcile with the lists | `/network/stats.flows` = `/flows.total` for the same window and origin; `/overview.open_alerts` sum = `/alerts?status=open.total`; `open_incidents` likewise | A3 |
| M10 | Report opens, states origins, CSV injection-safe | PDF parses and has ≥ 1 page; JSON states `origins`; CSV cells starting with `= + - @ \t \r` are escaped, tested with a hostname and username of `=HYPERLINK(...)` | A3, A7 |
| M11 | Offline intel is never "clean" | As P-5, with feeds unreachable | A3 |
| M12 | One command reproduces model metrics | Run the documented command twice; files equal except `evaluated_at`; `/analysis/model.evaluation` equals the file | A5 |
| M13 | pcap to alerts without root | Scapy writes a scan pcap to a file; sensor in file mode as the normal user ingests it; a `port_scan.vertical` alert appears | A5 |
| M14 | Compose builds and starts healthy | **Not tested**: no Docker on this machine (user decision). Static review of the Dockerfiles and Compose file only, reported as a review | A10 |
| M15 | Benchmark writes its results file | Run it; `/analytics/evaluation.throughput` equals the file and names the hardware | A5 |

### 5.3 EREN

| ID | Acceptance | Check | Task |
|---|---|---|---|
| E1 | Builds under `strict` | `npm run build` and `tsc --noEmit` exit 0; grep `any` and review each | A10 |
| E2 | 401 refresh, reconnect, `seq` gaps | Expire `dv_access` mid-session → request retried after refresh; kill and restart the API → socket reconnects with a new ticket; inject a gap (drop a frame via a proxy) → REST refetch observed | A6 |
| E3 | Keyboard usable; works at 360 px | Journey by keyboard only; no horizontal scroll at 360 px | A6, A8 |
| E4 | Command Centre on real data, origin labelled | Values on screen equal `/overview`; a simulation run makes the origin label appear | A6 |
| E5 | Start a scenario, watch alerts arrive | Start `port_scan` from the UI; alert row appears without reload | A6 |
| E6 | 60 nodes smooth; table alternative | Topology with 60 nodes: frame time p95 < 50 ms over 5 s of pan (Playwright trace); table lists the same nodes | A6, A8 |
| E7 | Evidence shows observed against threshold | Alert page shows each observation's observed and threshold values equal to the API | A6 |
| E8 | Says DECTOVAR executes nothing | Text present on the response page and on the approval dialog | A6 |
| E9 | Generate and download | Create summary report, download PDF/CSV/JSON; files non-empty and match the API | A6 |
| E10 | Landing has no invented customers or numbers | Every number on the landing page traced to the API or removed; no logos or testimonials | A6 |
| E11 | `unavailable` and `no_match` look different | Screenshot both; differ in text, not only colour | A6 |
| E12 | Shows evaluation limits; `not_trained` | Model page lists `limitations`; with no model the page explains it and shows no metrics | A6 |
| E13 | Hidden and refused by role | Viewer sees no admin controls; forcing the URL gets a refusal from the API (403), not just a hidden button | A6, A7 |
| E14 | axe has no serious issues | axe-core on every page at 1280 and 360: 0 serious or critical; `prefers-reduced-motion` honoured | A8 |

### 5.4 Cross-cutting

| ID | Acceptance | Check | Task |
|---|---|---|---|
| X-1 | Ten-step journey from a clean database | `scripts/checkpoint.py` as smoke; Playwright on fresh `dectovar_test` for the real check; steps in §7 | A6 |
| X-2 | README startup works literally | Clean clone into a scratch directory, follow the native setup in the README word for word (venv, npm, local PostgreSQL), note every deviation | A9 |
| X-3 | No secrets in the repo | Regex scan of the tree and of `git log -p` for keys, tokens, private keys, `.env` | A7 |
| X-4 | Errors never leak internals | Force 404/405/422/500 paths; bodies follow the error shape and contain no stack, SQL, path or version string | A7 |

## 6. Role × route matrix (A3)

Generated from `/openapi.json` at test time, so a new route cannot be missed. Each route is called
as anonymous, viewer, analyst, admin and deactivated user, and for object routes with an id that
belongs to another run/user where that matters. Expected results come from the contract's role
paragraph; where the contract does not say, the expectation is marked `unspecified` in the test
output and listed in §8, rather than guessed.

## 7. Ten-step journey

As defined by LEVI's `scripts/checkpoint.py`. That script runs the journey over the API and is the
quick smoke check; A6 runs the same ten steps in the browser and does not replace it.

1. The application is up (`/health`, web on :3000).
2. Sign in (demo entry and analyst login).
3. Dashboard data: Command Centre shows real numbers equal to `/overview`.
4. Run a labelled simulation from the Live Threat Monitor.
5. Detection results arrive on screen without reload, labelled `simulation`.
6. Open an alert.
7. Supporting evidence: observed against threshold, sample events.
8. Severity and recommendations shown.
9. Incident status changed through the workflow (and the action approval path, as admin).
10. Report generated and downloaded (PDF and CSV), stating its origins.

## 8. Contract gaps found while writing this (sent to LEVI)

All 24 points are answered in contract v1.1 (commit 0c0564e); see `docs/qa/CONTRACT_REVIEW.md`.

## 9. Exit criteria for release readiness (A10)

- Every check in §5 has a result: pass, fail with a defect id, or not tested with a reason.
- No open defect of severity critical or high.
- Held-out detection metrics published from the script, with their limitations.
- The not-tested list is part of the report, and always includes Docker deployment.

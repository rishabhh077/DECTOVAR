# A10 release readiness

ARMIN (QA), 2026-12-30. This report covers every acceptance check in [TEST_STRATEGY.md](TEST_STRATEGY.md) §5,
with its result, the commit it ran on and what was not tested. It reports only what a script produced; the
command for each result is in the table or in the linked record.

## Release commit

**8b46841.** Its backend tree is exactly 87fafad (tree 5b2e2cb), MIKASA's frozen backend, and its frontend tree is
exactly 9271f91 (tree 6f73ae6), EREN's frozen frontend. API and web ran from one clean `git archive` export of
that commit (`qa/tools/clean_stack.sh`), on ARMIN's own ports (API 127.0.0.1:8001, web 127.0.0.1:3001), with the
database `dectovar_test`, reset from the same export. The machine was a shared 8 GB macOS laptop running
headless Chromium.

- The full API suite ran on **28108c6**, whose backend, frontend, scripts and Docker files are identical to
  8b46841's. In between there are only QA and board commits.
- After 8b46841, **6e3475d** changed one sentence on the landing page (the D36 wording: "the same events in the
  same order"). That copy was not in the runs below; see "After the release commit".

## Verdict

Ready for release, with one accepted known limitation (D36) and the gaps listed under "Not tested".

- Defects on the board: D1–D40, found by ARMIN, LEVI and EREN. All are done except D36, which LEVI accepted
  as a known limitation, and D40 (low, the trainer's note guard; the documented command is not affected), which is open. Each fix was retested by ARMIN or LEVI, except D22 and D23
  (Docker fixes): LEVI read those, and they were not run.
- Detection on the held-out seed 202 is identical to its first publication on 09778ae: precision 0.9091, recall
  1.0, F1 0.9524, false positive rate 0.0652.

## Summary of the final runs (8b46841 unless stated)

| Run | Command | Result |
|---|---|---|
| Full API suite (A3), on 28108c6 | `qa/.venv/bin/pytest -q -p no:playwright qa/api` | **590 passed**, 0 failed, 5 min 41 s |
| Role matrix (in the suite above) | `qa/api/test_roles_live.py` | 372 of 372 route × role checks; a 5xx now counts as a failure |
| Ten-step journey (browser) | `pytest -q -p no:playwright qa/e2e/test_journey.py` (reset database) | 1 passed, 42.8 s |
| Approval path (browser) | `qa/e2e/test_approval.py` | 1 passed, 13.1 s |
| Login and shell (browser) | `qa/e2e/test_login_shell.py` | 15 passed |
| Stored text (browser) | `qa/e2e/test_stored_xss.py` | 11 passed |
| Capture import (CLI, ARMIN's own pcaps) | `qa/capture/test_capture_cli.py` | 13 passed |
| A8 all pages, on 9271f91 (same frontend tree) | `qa/e2e/test_pages_a8.py` | 66 passed; topology 60 fps at 60 nodes in 3 runs |
| Held-out seed 202 (A5) | `python -m eval.e2e --data scenarios/out/heldout --split heldout --publish --backend-commit 8b46841` | see M5/A5 below |
| P-1 / P-2 | `python -m eval.event_time --data scenarios/out/tuning [--no-shuffle]` | P-1 fails in part (D36); P-2 passes |
| Limits sweep (A11) | `qa/tools/run_export.py <export>/backend qa/limits/sweep.py 8b46841` | every recall value unchanged from 5763906 |
| Clean clone (A9), on 385f11e (same product tree) | README Quick start and Tests, literally | passes; 3 deviations and 5 unclear points, below |

## Every acceptance check

Results: **pass**; **pass in part** (what passed and what was not checked are both stated); **fails in part**;
**not tested**.

### Principles

| ID | Check | Result | Commit | Evidence, and what was not checked |
|---|---|---|---|---|
| P-1 | Event time: shuffled within 30 s gives the same alerts; 1x and 20x give the same alerts | **fails in part**: D36, accepted as a known limitation (LEVI) | 8b46841 | Tuning seed 101 (59,711 events), in order and shuffled within 30 s in batches of 250, gives 43 and 43 alerts with the same rule, source, severity and risk. 3 alerts differ: `connection_rate` 10.20.1.12 first_seen 10:35:25.472 vs 10:35:52.157 (2311 vs 2310 events); `port_scan.horizontal` 10.20.1.12 dst_port 8080 vs 445 (1761 vs 1760); `port_scan.horizontal` 10.20.1.10 1218 vs 1217 events. The same over 2 runs. `qa/eval/results/event-time.json`. 1x vs 20x: see M7 |
| P-2 | Deterministic engine | **pass** | 8b46841 | The same 59,711 events twice, through two fresh sensors (fresh engine contexts, C1), give identical alert multisets (43 = 43, all 9 fields). `qa/eval/results/determinism.json`. A fresh *database* per pass was not used |
| P-3 | Origin is never lost | **pass** | 8b46841, 28108c6 | Simulation runs label every alert and event `simulation` (`test_ws_live`, `test_m6_live`); reports state origins in JSON, CSV and PDF (`test_reports_live`). A recording is `replay` only. A row that names its own `origin` is rejected per row (contract v1.8, `test_security_live`). The journey checks the simulation stamp on /live, /command, /alerts/<id> and /incidents/<id> |
| P-4 | Evidence or it did not happen | **pass** | 28108c6, 8b46841 | Observations with observed and threshold values; `risk_factors` add up to at least `risk_score` (`test_m6_live`); the journey checks that observations, values and sample-flow count equal the API |
| P-5 | No invented facts | **pass** | 8b46841 | With no feed downloaded: providers `never_synced` and `unconfigured`; `/intel/ip/198.51.100.66` verdict `unavailable` from every source; the UI says "No source could answer … nothing was checked", never safe or clean. All 26 incident summaries have `method: "template"` |
| P-6 | DECTOVAR never acts | **pass** (code review) | 8b46841 | `git grep subprocess|os.system|Popen|socket.socket|sendto|scapy send|iptables|pfctl|nft` in backend/dectovar: `subprocess` only in `bench/run.py`, to read the CPU name and memory size with `sysctl`; the live sensor uses Scapy's `AsyncSniffer` (receive only). `/actions/{id}/complete` only records (`test_m6_live`, `test_approval`). The response page and the approval dialog state it (E8) |
| P-7 | Runs are isolated (C1) | **pass** | 28108c6 | Live and simulated events for the same internal IP never share an alert or incident; deleting a run leaves the live data (`test_runs_live::test_p7_…`, `test_m6_live`) |

### Engine and API (MIKASA)

| ID | Check | Result | Commit | Evidence, and what was not checked |
|---|---|---|---|---|
| M1 | Migrations on an empty database | **pass** | 8b46841 | `clean_stack` drops and recreates the schema and migrates to 0002 on every start; `alembic check`: "No new upgrade operations detected" |
| M2 | OpenAPI covers the contract | **pass** | 28108c6 | The contract's interfaces match the OpenAPI components (`test_schema`, 3 of 3, including D33's Provider fields in contract v1.13); the 67 routes in the matrix equal the 67 served operations; every response conforms to its schema (`conftest.conform`). No route is 501 any more |
| M3 | Auth, roles, CSRF, rate limit, audit, tickets | **pass** | 28108c6 | `test_auth_live`, `test_roles_live`, `test_ws_live`, `test_security_live`: throttling per pair, IP and account; refresh rotation and family revocation; CSRF header on cookie mutations; ticket single use and 30 s; audit without passwords or keys |
| M4 | 1000-event batch; bad rows reported individually | **pass** | 8b46841 | 1000 → 202, accepted 1000; 1001 → 422 "at most 1000 events per batch, got 1001"; 10 rows with bad rows at 3 and 7 → accepted 8, rejected [(3, flow), (7, flow)] (`test_ingest_live` and a direct probe) |
| M5 | Thresholds both sides; out of order | **fails in part** (D36, as P-1) | 8b46841 | The out-of-order half is P-1. Threshold boundaries are MIKASA's unit tests (white box) and the A11 limits sweep (black box) |
| M6 | `multi_stage` gives one incident | **pass** | 28108c6, 8b46841 | Exactly one incident, `created_by: correlation`, with all the run's alerts (`test_m6_live`); also in the journey |
| M7 | Same seed, same alerts at different speeds | **pass in part** | 28108c6 | `port_scan` seed 11 at 20x and 10x: the same events and the same number of alerts (`test_runs_live::test_same_seed_same_events_at_different_speeds`). Not checked: 1x (too slow for the suite), and alert fields beyond the count |
| M8 | A slow client cannot stall ingest | **pass in part** | 4bd752a (A4) | A client that never reads is closed with 4408, and ingest carries on (`test_ws_live`). Not measured: ingest p95 against a no-socket baseline (the "within 2×" figure) |
| M9 | Totals reconcile with the lists | **pass** | 28108c6, 8b46841 | `test_m9_live` 21 of 21 in the full run; D32 retest: a flow stamped 3 min ahead is in both `flows` and `series` (15m, 1h, 24h); D35: 2502 requests across a minute boundary, all 200 |
| M10 | Report opens, states origins, CSV injection-safe | **pass** | 28108c6, 8b46841 | `test_reports_live` (formula triggers `= + - @ \t \r` escaped, origins in every format); the journey downloads the PDF, CSV and JSON and parses the PDF |
| M11 | Offline intel is never "clean" | **pass** | 8b46841 | As P-5 |
| M12 | One command reproduces the model metrics | **pass** | d304146, dd7b7c7 | The documented command (docs/ML.md step 2, with `--note`), run in clean exports from copies of the two CSVs (sha256 equal to `training.json`), gives an `evaluation.json` equal to the installed one except `evaluated_at` (both commits). The forest scores all 82,332 test rows identically to the installed model, with the same threshold. Counted with ARMIN's own features and confusion code, not `metrics()`: TP 9740, FP 664, TN 36336, FN 35592; recall 0.2149, FPR 0.0179. On dd7b7c7, `training.json` also gains `notes`. A non-official `--source-url` without `--note` exits 2 and writes nothing (D38); leaving out `--source-url` skips that guard (D40, low). The files are unofficial copies, not compared with the official download |
| M13 | pcap to alerts without root | **pass** | 8b46841 | ARMIN's Scapy pcap (written to file, never sent) through `dectovar.sensor pcap` as the normal user: 43 flows, stored as a replay recording, `port_scan.vertical` alert with origin `replay` (`test_capture_cli`) |
| M14 | Compose builds and starts healthy | **pass** | 85a59a9 (against 89a3b23: only Docker-file comments, and `.screens/` added to the frontend dockerignore) | Retest on 2026-12-30 with Colima (2 CPUs, 3 GB), from a fresh `git clone` with its own `.env` (docs/DOCKER.md §2–3). Project `dectovar-qa`, with an override that puts the database and /app/data (uid 10001) on tmpfs, so no named volume was used; the result files were mounted read-only. Results: both images build with `--no-cache` (59 s); the frontend build context is about 2.5 MB (2.55 MB sent). Three containers healthy 19 s after `up`, all running as uid 10001; the database publishes no port; the API and web listen on 127.0.0.1 only. `create-admin` works with `DECTOVAR_ADMIN_PASSWORD`, and through its prompt ("Password (12-128 characters):" then "Repeat:", not echoed). On http://localhost:3000: the ten-step journey 1 passed (42.4 s), approval 3 of 3 (one earlier failure was a race in ARMIN's test, now fixed), login and shell 15 passed. A sensor made by the admin; ARMIN's `mixed.pcap` sent from the host through `dectovar.sensor pcap --api http://localhost:8000`: 43 flows, all `replay`, a `port_scan.vertical` alert with origin `replay`, no live flows. WebSocket: a ticket works once, then 4401; `http://evil.example` and a lookalike origin get 4403; a made-up ticket gets 4401. X-Forwarded-For: a forged XFF sent directly to 8000 is ignored (the audit shows the peer, 172.28.0.1); an XFF sent from the web container is trusted (the audit shows it). The web strips browser XFF (DECISIONS #11), so every browser counts as 172.28.0.20: 20 failed sign-ins with made-up emails then block every web sign-in for up to 15 minutes, which ARMIN reproduced (the real admin got 429 through the web and 200 directly on 8000). That is the documented cost of decision 11, but neither DOCKER.md nor the README mentions it. Logs: none of the six secret values (both admin passwords, the sensor key, SECRET_KEY, POSTGRES_PASSWORD, the wrong passwords) and no traceback, in the 1,238 lines of the second stack; the first stack's logs went with its `down`. Clean-up: `down`, both dectovar-qa images removed, the user's volumes `dectovar_pgdata` and `dectovar_dectovar_data` unchanged. Not tested: data surviving `restart`/`down` (tmpfs by design; LEVI's checklist covers it), and access from a second device |
| M15 | Benchmark writes its results file | **not tested by ARMIN** | — | LEVI runs the throughput benchmark after this report, so the latency measurements below had a quiet machine |

### Web app (EREN)

| ID | Check | Result | Commit | Evidence, and what was not checked |
|---|---|---|---|---|
| E1 | Builds under strict | **pass** | 8b46841 | `npm run build` (in `clean_stack`) and `npm run typecheck` exit 0; `"strict": true`; `git grep` finds no `: any`, `as any`, `<any>` or `any[]` in frontend/src |
| E2 | 401 refresh, reconnect, seq gaps | **pass in part** | 8b46841 | An expired or revoked session returns to /login; two tabs survive a simultaneous refresh (D2), with and without Web Locks (`test_login_shell`). The server's seq has no gaps (`test_ws_live`). Not tested: socket reconnect after an API restart, and the REST refetch after an injected seq gap |
| E3 | Keyboard usable; works at 360 px | **pass in part** | 9271f91, 8b46841 | Sign-in by keyboard only, with focus order and visible focus (`test_login_shell`); 40 Tabs on each of 15 pages, never trapped, with a visible ring; no sideways scroll at 360 px (`test_pages_a8`). Not tested: the whole journey by keyboard only |
| E4 | Command Centre on real data, origin labelled | **pass** | 8b46841 | Journey: four KPIs equal `/overview`; simulation posture equals `/overview?origin=simulation`; the simulation band appears |
| E5 | Start a scenario, watch alerts arrive | **pass** | 8b46841 | Journey: Multi-stage intrusion at 20x from /live; rows appear without navigation and equal the run's alerts |
| E6 | 60 nodes smooth; table alternative | **pass in part** | 9271f91 | 60 nodes drawn; requestAnimationFrame intervals while panning: p95 16.7–16.8 ms over 3 s, in 3 runs (limit < 50 ms); the viewport transform checked to move. Measured with rAF in headless Chromium, which is capped at 60 Hz, not with a Playwright trace. Not checked: that the table lists the same nodes |
| E7 | Evidence shows observed against threshold | **pass** | 8b46841 | Journey: each observation row's observed and threshold values equal the API |
| E8 | Says DECTOVAR executes nothing | **pass** | 8b46841 | `test_approval`: text on the response page and in the approval dialog |
| E9 | Generate and download | **pass** | 8b46841 | Journey step 10: PDF, CSV and JSON non-empty and matching the API; the PDF parsed with pypdf |
| E10 | Landing has no invented customers or numbers | **pass in part** (review) | 8b46841 | No logos, customers, testimonials or performance claims. The numbers are documentation-range addresses in an illustrative diagram, step numbers, and screenshot captions stamped SIMULATION. One static figure, "1,840 simulated events", is labelled simulated but is not traced to the API |
| E11 | `unavailable` and `no_match` look different | **pass in part** | 8b46841 | `unavailable` reads "No source could answer … nothing was checked", with "No answer · Not synced yet" per source. Not tested: `no_match`, which needs a downloaded feed (ARMIN does not download from the internet) |
| E12 | Shows evaluation limits; `not_trained` | **pass** | 8b46841, de94634, 24e871a | Untrained (8b46841): "The model is not trained", the dataset instructions, "it has not been evaluated", no metrics. Trained (model installed): every figure, the four confusion counts, the threshold and all 8 limitations, "unofficial copies" included, match `/analysis/model`; no "not trained" text or overclaim; the alert rule is said to be off by default. axe, sideways scroll, console and keyboard at 360/768/1280/1920 with filled tables pass on 24e871a, after D39 |
| E13 | Hidden and refused by role | **pass in part** | 8b46841, 28108c6 | A viewer on /intel sees no "Sync now" button (an admin sees one per feed), and /settings shows the rules with "Changing them, and managing sensors, users and the audit log, is for admins". The API refuses forced calls (403 in the role matrix). Not checked one by one: every other analyst-only control |
| E14 | axe has no serious issues; reduced motion | **pass** | 9271f91 | 0 serious or critical issues on 15 pages at 360, 768, 1280 and 1920 px; no animation over 50 ms with reduced motion on 6 pages (`test_pages_a8`, 66 of 66). Found and fixed on the way: D29, D30, D31 |

### Cross-cutting

| ID | Check | Result | Commit | Evidence, and what was not checked |
|---|---|---|---|---|
| X-1 | Ten-step journey from a clean database | **pass** | 8b46841 | Playwright on a reset `dectovar_test`: 1 passed in 42.8 s; `scripts/checkpoint.py` 10 of 10 on the clean clone (A9). Checkpoint 2 earlier: 5 of 5 |
| X-2 | README startup works literally | **pass**, with 3 deviations and 5 unclear points | 385f11e (same product tree) | [A3_RESULTS.md](A3_RESULTS.md#a9-clean-clone-2026-12-30): venv, pip, migrate, seed, serve, `npm ci`, dev, the demo, backend 139 passed, vitest 109 passed, typecheck and lint clean, checkpoint 10 of 10. Deviations: ARMIN's port and database. Unclear: the demo takes two clicks; `createdb dectovar_test && pytest` never runs pytest if the database exists; the Tests block assumes the repository root for each line; the fsevents npm warning; other ports need four edits in two files |
| X-3 | No secrets in the repo | **pass** | 8b46841 | A regex for AWS, GitHub, Slack and OpenAI keys, private keys, `dvs_` sensor keys, JWTs and `SECRET_KEY/PASSWORD/API_KEY/TOKEN=` values: 0 hits in the tree, and 0 in the 109,140 lines of `git log -p --all`. Only `.env.example` files are tracked. ARMIN's admin password lives outside the repository |
| X-4 | Errors never leak internals | **pass in part** | 8b46841 | 404, 405 and 422 (bad id, unknown id, bad body, bad query, bad window, broken JSON) all follow `{error: {code, message, request_id}}`, with no traceback, SQL, path, package or version string. Not tested: a 500 (there is no way to force one from outside) |

## Detection (A5) on the release commit

The held-out seed 202 (76 episodes, 30 attacks, 70,592 events) ran end to end through `/ingest`. Regenerated
from the committed generator, it is byte-identical to the files used. MIKASA confirmed that no default ARES
threshold, window or severity changed since 09778ae, so republishing seed 202 is allowed (TEST_STRATEGY §4).

| | 09778ae (first publication) | 8b46841 (release) |
|---|---|---|
| Precision / recall / F1 | 0.9091 / 1.0 / 0.9524 | 0.9091 / 1.0 / 0.9524 |
| False positive rate | 0.0652 | 0.0652 |
| TP / FP / TN / FN | 30 / 3 / 43 / 0 | 30 / 3 / 43 / 0 |
| Detection latency p50 / p95 (n = 31) | 105.4 / 200.5 ms | 104.6 / 225.7 ms |

The latency was measured by the client, with no other build or test running: MIKASA and EREN were on standby,
and LEVI held the benchmark back. The 1-minute load average was 3.56 before and 3.22 after. Latency varies
between runs; these two differ by 25 ms at p95. Published in `qa/eval/results/rules.json`.

Limits sweep (A11): rerun on 8b46841 from the export; every recall value at every step is unchanged from
5763906. [DETECTION_LIMITS.md](DETECTION_LIMITS.md) now names 8b46841.

## Defects

| ID | Severity | Owner | Status |
|---|---|---|---|
| D1–D31 | — | — | done. Retested by ARMIN (D1–D9, D15, D16, D27–D31) or LEVI (the rest); D22 and D23 (Docker) read, not run. See docs/TASKBOARD.md |
| D32 | low | MIKASA | done: series include events stamped ahead (retest 28108c6) |
| D33 | low | LEVI | done: Provider `attribution` and `data_as_of` in the contract (retest 28108c6) |
| D34 | low | MIKASA | done: MIKASA's test from the clean export; not checked live (feeds never synced) |
| D35 | low | MIKASA | done: one clock per request; tests from the export plus 2502 boundary requests |
| D36 | low | MIKASA | **accepted as a known limitation (LEVI)**: an event that arrives late, but earlier in event time than the alert it belongs to, can leave that alert's first_seen, event count or reported port different from in-order arrival. No detection is missed or added; severity and risk are unchanged. Documented in the README limitations, docs/DETECTION.md and the contract |
| D37 | high | MIKASA | done: the model's alert rule is off on a new install (b953e0c; contract v1.16). Retest: seed 202 alerts identical to 8b46841 with the model installed |
| D38 | medium | LEVI | done: the guide's training command now carries `--note` (de94634); dd7b7c7 also refuses a non-official `--source-url` without one |
| D39 | medium | EREN | done: every scrolling table is a keyboard-reachable region when it overflows (24e871a); retest at 4 widths with filled tables |
| D40 | low | MIKASA | **open**: the D38 guard is skipped when `--source-url` is left out (exit 0, no note). The documented command is not affected |

## Not tested

- **Docker** (M14) was retested with Colima and passes. Not tested there: data surviving a restart or `down` (ARMIN
  used tmpfs on purpose; LEVI's DOCKER.md checklist covers it), access from a second device, and Linux hosts.
- **HTTPS and Secure cookies over HTTPS.** LEVI exercised `ENV=production` Secure cookies on http://localhost in
  Brave (cd4ec4e); not over HTTPS and not in Safari.
- **Live capture** (`dectovar.sensor live`): it needs root, and `sudo` is not allowed.
- **Threat-intelligence downloads**: no feed was synced (it would reach the internet). So `no_match`, a listed
  verdict, D34 against a real list, and `INTEL_AUTO_SYNC` were not tested.
- **The model (PHANTOM)**: the training files are unofficial copies (decision 19) and were not compared with the
  official download (the UNSW site is offline until 4 January 2027). The model alert rule was not run on (D37: off by
  default), so no alert or incident from it was tested. Scoring was checked offline and against stored scores only.
- **Threat-intelligence pages with data**: /intel was filled for the D39 checks from a made-up feed in the DROP
  format (1,766 entries, documentation and benchmark ranges), synced with the download replaced, never from the
  internet. This checks the pages, not the real list.
- **The throughput benchmark** (M15): LEVI runs it after this report.
- **Browsers other than Chromium**; screen-reader output; touch; real GPUs and high-refresh displays (the frame
  rate method tops out at 60 Hz).
- **Linux**: everything ran on macOS.
- **Load and denial of service** beyond the documented limits (413 at 2 MB, 1000 events per batch, the 4408 slow
  client); ingest p95 against a no-socket baseline (M8).
- Socket reconnect after an API restart and the REST refetch after a seq gap (E2); the whole journey by keyboard
  only (E3); the topology table against the graph (E6); replay at 1x (M7); a forced 500 (X-4).
- Supply chain beyond the advisory databases: `npm audit` 0 and `pip-audit` 1 (pillow, not reachable;
  [SECURITY.md](SECURITY.md)).

## After the release commit

6e3475d (after 8b46841) changes one sentence of landing-page copy for D36: "The same events in the same order
always give the same alerts". Against 8b46841, it is the only change to backend, frontend or scripts. Checked on
89a3b23 (a clean export with a reset database): the ten-step journey (which starts on the landing page) 1
passed in 42.1 s; the landing page at 360, 768, 1280 and 1920 px (axe, sideways scroll, console, keyboard) 4
passed; the new sentence is served. Every other result above stands for 89a3b23 too.

### The trained model (D37–D40)

The model was trained after the release, on unofficial copies of UNSW-NB15 (decisions 19 and 20). **Final commit:
24e871a.** Its backend tree is exactly dd7b7c7's (37727f1; against 8b46841 it changes the trainer, the model rule's
default (D37), the backend tests and a Dockerfile comment). Its frontend tree (6ea00c7) is dd7b7c7's plus D39 (6
files). scripts are unchanged (dcd54df). Runs used clean exports with MIKASA's `backend/data/models` copied in:

| Check | Commit | Result |
|---|---|---|
| M12, reproduce (above) | d304146, dd7b7c7 | equal except timestamps (and `notes` in `training.json` on dd7b7c7) |
| Seed 202 with the model, default rules | de94634 (backend = d304146) | TP 30, FP 3, TN 43, FN 0; the 43 alerts are equal field for field to 8b46841's. Latency p50 134.3 ms, p95 234.4 ms (n=31), was 104.6 / 225.7; ingest 11.0 s for 70,592 events, was 9.0 s. Not published: `rules.json` stays 8b46841's |
| Share of seed 202 flows the model flags (offline, installed model; stored scores agree within 5e-7 on 200 flows) | de94634 | benign 80.1% (47,618 of 59,426), attack 40.7% (3,871 of 9,518); all 46 benign units have flagged flows, median 94.2% per unit |
| E12 trained (above) | de94634, 24e871a | pass after D39 |
| Full API suite | de94634 | 590 passed (6 min 6 s) |
| Ten-step journey | de94634, 24e871a | 1 passed (43.7 s, 42.4 s) |
| A8 page checks, /analysis /intel /settings | 24e871a | 13 passed; plus 24/24 views (four Settings sections) at four widths with filled tables |
| Trainer guard | dd7b7c7 | GitHub and lookalike URLs without `--note`: exit 2, nothing written; no `--source-url`: exit 0, no note (D40) |

Commands: `python -m dectovar.phantom.train --source-url … --note …` (docs/ML.md, from the export's backend,
`DATA_DIR` pointing at the export); `qa/.venv/bin/python -m eval.e2e --data scenarios/out/heldout --split heldout
--backend-commit <sha>` (without `--publish`); `pytest qa/api`; `pytest qa/e2e/test_journey.py`; `pytest
qa/e2e/test_pages_a8.py -k "intel or analysis or settings"`.

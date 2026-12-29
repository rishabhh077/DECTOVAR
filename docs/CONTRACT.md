# DECTOVAR interface contract v1.16

Owner: LEVI. This file is the agreement between `backend/`, `frontend/` and `qa/`.

**Changing it:** message LEVI and the affected agent with the reason. LEVI edits this file and adds
a line to the changelog at the bottom. Adding an optional field is not breaking; anything else is.
FastAPI's generated `/api/v1/openapi.json` must agree with this file, and ARMIN tests that it does.

## Conventions

- Base path `/api/v1`. JSON, `snake_case`. Ids are UUID strings. Times are ISO 8601 UTC with `Z`.
- Lists return `{ items: T[], total: number, limit: number, offset: number }`. `limit` defaults to 50, max 200.
- Invalid parameters (`limit` over 200, negative `offset`, unknown enum or `window`) are 422, never clamped.
- `window` is one of `15m | 1h | 6h | 24h | 7d | 30d`. It defaults to `1h` on telemetry, network, analysis, analytics
  and overview routes. On `/alerts`, `/incidents` and `/actions` there is no default: omitted means all time, so old open work is never hidden.
- Input times are RFC 3339 with any offset; a time without an offset is 422. Output is UTC with milliseconds and `Z`.
- `origin` filter on every list and analytics endpoint: `live | replay | simulation`; omitted means all.
- Creating returns 201. `PATCH /alerts/{id}` returns `AlertDetail`; `POST /incidents` and `PATCH /incidents/{id}` return `IncidentDetail`;
  an incident note returns its timeline entry. `/rules`, `/intel/providers` and `/scenarios` use the list shape.
- A malformed id in a path is 422. The CSRF check runs before authentication, so a signed-out write without the header is 403.
- Errors: `{ error: { code: string, message: string, details?: unknown, request_id: string } }`.
  Codes: `validation_error` 422, `unauthenticated` 401, `forbidden` 403, `not_found` 404,
  `method_not_allowed` 405, `conflict` 409, `payload_too_large` 413 (body over 2 MB), `rate_limited` 429 (with `Retry-After`),
  `internal` 500 (never leaks internals), `not_implemented` 501 (during development only).

## Shared types

```ts
type Origin = "live" | "replay" | "simulation";
type Severity = "info" | "low" | "medium" | "high" | "critical";
type Role = "admin" | "analyst" | "viewer";
type Module = "ghost" | "ares" | "phantom" | "cipher" | "titan" | "oracle" | "levi";
type Protocol = "tcp" | "udp" | "icmp" | "other";
type ConnState = "S0" | "SF" | "REJ" | "RSTO" | "RSTR" | "OTH";   // Zeek meanings

interface User { id: string; email: string; name: string; role: Role; is_demo: boolean; is_active: boolean; created_at: string; last_login_at: string | null }
interface UserRef { id: string; name: string }
```

## Authentication

Cookies: `dv_access` (15 min) and `dv_refresh` (7 days, rotated on use, path `/api/v1/auth`).
Both httpOnly, `SameSite=Strict`, and `Secure` outside development.
`dv_access` has path `/api/v1`.

- **CSRF.** Every `POST/PATCH/DELETE` must send `X-Requested-With: dectovar`, including `/auth/login`, `/auth/demo`, `/auth/refresh`
  and `/auth/logout`; otherwise 403. Exempt: `/auth/token`, `/ingest`, and requests with a Bearer header. When a Bearer header is
  present, cookies are ignored, even if the token is invalid.
- **Throttling.** `/auth/login` and `/auth/token` share the same counters and the same generic error. Failures per 15 minutes: 5 per
  account and IP pair, 20 per IP, 50 per account. All configurable. The client IP comes from `X-Forwarded-For` only when the peer is in
  `TRUSTED_PROXIES` (default loopback), taking the right-most untrusted address.
- **Revocation.** Access tokens carry a session id that is checked on every request. Logout ends that session; a password change ends all
  others; deactivation or a role change ends all of them. Ended sessions get 401 at once and their WebSockets close with 4401.
- **Passwords.** 12 to 128 characters and not the account's email.
- **Demo user.** 403 on `PATCH /auth/me` and `/auth/change-password`. Otherwise an ordinary analyst.

| Method | Path | Body → Response |
|---|---|---|
| POST | `/auth/login` | `{email, password}` → `{user: User}` and cookies. Rate limited per IP and per account. Same error for unknown user and wrong password |
| POST | `/auth/demo` | → `{user: User}` and cookies. 404 unless `DEMO_MODE=true`. Signs in the seeded demo analyst |
| POST | `/auth/refresh` | → `{user: User}`. Reuse of a rotated token revokes the whole family, except within 10 seconds of its rotation: that is 409 `conflict`, issues nothing and revokes nothing (two tabs refreshing at once). On 409 the client retries its original request |
| POST | `/auth/logout` | → 204 |
| POST | `/auth/token` | form `username, password` → `{access_token, token_type: "bearer", expires_in}` |
| POST | `/auth/ws-ticket` | → `{ticket: string, expires_in: 30}`. Single use |
| GET / PATCH | `/auth/me` | PATCH `{name}` → `User` |
| POST | `/auth/change-password` | `{current_password, new_password}` → 204. Revokes other sessions. 403 for the demo user |

Roles. **viewer** reads. **analyst** also triages alerts and incidents, starts runs, proposes actions,
creates reports. **admin** also approves actions, edits rules, manages sensors and users, reads the audit log.

Every `GET` is open to any signed-in role, except `/users`, `/sensors` and `/audit`, which are admin. `/users/assignable` is analyst.
Analyst or above: `PATCH /assets/{id}`, `POST /actions/{id}/complete`, all alert, incident, report and run writes. Stopping or deleting
a run: whoever started it, or an admin. A **disruptive** action cannot be approved by the user who requested it (403).

## Telemetry (GHOST)

```ts
interface FlowIn {                 // what a sensor sends
  ts: string; src_ip: string; dst_ip: string; src_port: number | null; dst_port: number | null;
  protocol: Protocol; service?: string | null; duration_ms: number;
  bytes_out: number; bytes_in: number; packets_out: number; packets_in: number;   // out = src→dst
  conn_state: ConnState;
}
interface AuthIn { ts: string; src_ip: string; dst_ip: string; dst_port: number | null; service: string; username: string | null; outcome: "success" | "failure" }

interface Flow extends FlowIn { id: string; origin: Origin; run_id: string | null; sensor_id: string | null; received_at: string; anomaly_score: number | null }
interface AuthEvent extends AuthIn { id: string; origin: Origin; run_id: string | null; sensor_id: string | null; received_at: string }
```

| Method | Path | Notes |
|---|---|---|
| POST | `/ingest` | Header `X-Sensor-Key`, 401 if missing or wrong. More than 1000 events is 422. `kind` is `flow` or `auth_event`. A `ts` over 5 minutes in the future is rejected; the past is accepted. A row with unknown fields is rejected. `{flows?: FlowIn[], auth_events?: AuthIn[]}`, at most 1000 in total → 202 `{accepted, rejected: {index, kind, reason}[]}`. Always `origin: "live"`; a sensor cannot claim otherwise |
| GET | `/flows` | Filters `window, origin, run_id, src_ip, dst_ip, ip, dst_port, protocol, conn_state, min_anomaly` → page of `Flow`, newest first |
| GET | `/flows/{id}` | `Flow` |
| GET | `/auth-events` | Filters `window, origin, src_ip, dst_ip, outcome` |
| GET | `/network/stats` | `NetworkStats` |
| GET | `/network/topology` | `Topology`, at most 60 nodes, by bytes and risk |

```ts
interface NetworkStats {
  window: string; flows: number; bytes: number; packets: number; unique_sources: number; unique_destinations: number;
  series: { ts: string; flows: number; bytes_in: number; bytes_out: number }[];
  protocols: { protocol: Protocol; flows: number; bytes: number }[];
  top_ports: { port: number; service: string | null; flows: number }[];
  top_talkers: { ip: string; is_internal: boolean; flows: number; bytes: number }[];
  conn_states: { state: ConnState; flows: number }[];
}
interface Topology {
  nodes: { id: string; ip: string; label: string | null; kind: "internal" | "external" | "aggregate"; asset_id: string | null; flows: number; bytes: number; open_alerts: number; risk_score: number }[];
  edges: { id: string; source: string; target: string; flows: number; bytes: number; protocols: Protocol[]; max_severity: Severity | null }[];
  truncated: boolean;
}
```

## Assets

```ts
interface Asset { id: string; ip: string; hostname: string | null; kind: "server" | "workstation" | "network" | "iot" | "unknown"; criticality: 1 | 2 | 3 | 4 | 5; first_seen: string; last_seen: string; open_alerts: number; risk_score: number; origin: Origin }
```

`GET /assets`, `GET /assets/{id}` (adds `recent_alerts: Alert[]`), `PATCH /assets/{id}` `{hostname?, kind?, criticality?}`.
Unique per `(ip, origin)`. Assets are discovered from internal addresses (RFC 1918, ULA, plus `INTERNAL_CIDRS`).

## Alerts (ARES, PHANTOM, CIPHER)

```ts
type AlertStatus = "open" | "acknowledged" | "escalated" | "resolved" | "false_positive";
interface Alert {
  id: string; rule_id: string; module: "ares" | "phantom" | "cipher"; title: string; description: string;
  severity: Severity; risk_score: number /* 0–100 */; confidence: number /* 0–1 */; status: AlertStatus;
  src_ip: string | null; dst_ip: string | null; dst_port: number | null;
  first_seen: string; last_seen: string; created_at: string; event_count: number;
  detection_latency_ms: number;      // created_at − received_at of the triggering event
  mitre: { tactic: string; technique_id: string; technique: string } | null;
  incident_id: string | null; origin: Origin; run_id: string | null;
}
interface AlertDetail extends Alert {
  evidence: {
    summary: string;
    observations: { key: string; label: string; observed: number | string; threshold: number | string | null; unit: string | null; comparison?: "at_least" | "at_most" | null }[];   // how observed relates to threshold
    risk_factors: { label: string; points: number }[];                // sums to risk_score, before the 100 cap
    features?: { name: string; value: number; baseline_median: number; contribution: number }[];   // phantom only
    sources?: string[];   // distributed attacks, where src_ip is null
    sample_flow_ids: string[]; sample_auth_event_ids: string[];        // at most 50 each
  };
  recommendations: { id: string; title: string; rationale: string; disruptive: boolean }[];
  notes: { id: string; author: UserRef; body: string; created_at: string }[];
}
```

| Method | Path | Notes |
|---|---|---|
| GET | `/alerts` | Filters `window, origin, run_id, severity` (repeatable), `status` (repeatable), `module, rule_id, src_ip, dst_ip, incident_id, q`; `sort=created_at|risk_score|last_seen`, `order=asc|desc` |
| GET | `/alerts/{id}` | `AlertDetail` |
| PATCH | `/alerts/{id}` | `{status}` → `AlertDetail` |
| POST | `/alerts/{id}/notes` | `{body}` → note |
| POST | `/alerts/{id}/escalate` | `{incident_id?}` → `Incident`; creates one when omitted |

**Transitions.** open or acknowledged → acknowledged, resolved, false_positive. escalated → resolved, false_positive. resolved or
false_positive → open. `escalated` is set only by `/escalate`. Anything else is 409. Setting the current status is a 200 no-op, here and
for incidents. Correlation may set `incident_id` without changing the status.

**Isolation.** The *context* of an event is its `run_id`, or its `sensor_id` when live. Rule windows and deduplication are per context.
Correlation is per run, or across all sensors when live. An alert or incident never mixes origins or runs; a request that would mix them is 409.

**Deduplication.** Key: rule, context, `src_ip`, and `dst_ip` for per-target rules. Further activity updates the alert until 10 minutes
of event time pass without any, or the alert is resolved or false_positive; after that a new alert is created.

**Latency.** `detection_latency_ms` is the engine's decision time. It excludes the database commit and delivery, and the UI labels it "engine decision".
`Evaluation.latency_ms` and `throughput` latencies are measured by a client, from sending the event to receiving `alert.created`; only these may be called detection latency.

**Fields.** The *triggering event* for latency is the one whose arrival crossed the threshold. When many sources attack one target,
`src_ip` is null, `dst_ip` is the target, and the sources are in the evidence. `q` searches title, rule id, `src_ip` and `dst_ip`
(for incidents: ref, title and source addresses).

Rule ids: `ares.port_scan.vertical`, `ares.port_scan.horizontal`, `ares.brute_force.auth`,
`ares.brute_force.flow`, `ares.brute_force.success`, `ares.connection_rate`, `ares.suspicious_port`,
`ares.data_exfiltration`, `phantom.flow_anomaly`, `cipher.indicator_match`.

```ts
interface Rule { id: string; module: Module; name: string; description: string; enabled: boolean; severity: Severity;
  params: { key: string; label: string; value: number; min: number; max: number; unit: string | null }[];
  mitre: Alert["mitre"]; allowlist: string[] /* CIDRs */; alerts_24h: number; false_positives_24h: number; updated_at: string | null }
```

**Allowlist.** It exempts the *source* address, so an allowlisted scanner is ignored but an attack on it is not. Two exceptions:
`ares.data_exfiltration` matches the external destination, and `cipher.indicator_match` the external address. It never applies to a distributed alert.

`GET /rules`; `PATCH /rules/{id}` (admin) `{enabled?, severity?, params?: Record<string, number>, allowlist?}`. Applies without a restart.

## Incidents and response (TITAN)

```ts
type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";
type ActionStatus = "proposed" | "approved" | "rejected" | "completed";
interface Incident { id: string; ref: string /* INC-0001 */; title: string; severity: Severity; risk_score: number; status: IncidentStatus; assignee: UserRef | null; alert_count: number; asset_count: number; src_ips: string[]; created_at: string; updated_at: string; resolved_at: string | null; created_by: "correlation" | "analyst"; origin: Origin; run_id: string | null }
interface IncidentDetail extends Incident {
  summary: { text: string; method: "template"; generated_at: string };
  correlation: { reason: string; keys: string[] } | null;
  alerts: Alert[]; assets: Asset[];
  timeline: { id: string; ts: string; kind: "alert" | "status" | "note" | "action" | "assignment"; title: string; detail: string | null; actor: UserRef | null; alert_id: string | null; severity: Severity | null }[];
  actions: ResponseAction[];
}
interface ResponseAction { id: string; incident_id: string; incident_ref: string; origin: Origin /* the incident's */; title: string; rationale: string; target: string | null; disruptive: boolean; status: ActionStatus; requested_by: UserRef | null; decided_by: UserRef | null; decided_at: string | null; decision_note: string | null; completed_at: string | null; execution: "manual"; created_at: string }
```

| Method | Path | Notes |
|---|---|---|
| GET / POST | `/incidents` | Filters `status` and `severity` (repeatable), `assignee_id, origin, window, q`. POST `{title, severity, alert_ids}` |
| GET / PATCH | `/incidents/{id}` | PATCH `{status?, severity?, assignee_id?, title?}`. Allowed: open→investigating→contained→resolved→closed, any earlier state may skip forward, resolved/closed→investigating reopens. Anything else is 409 |
| POST | `/incidents/{id}/notes` | `{body}` |
| GET | `/incidents/{id}/related` | `{items: {incident: Incident, reason: string}[]}` |
| POST | `/incidents/{id}/actions` | `{title, rationale, target?, disruptive}` → `ResponseAction` |
| GET | `/actions` | Filter `status` |
| POST | `/actions/{id}/decision` | admin; only from `proposed`, otherwise 409; `{decision: "approve" | "reject", note?}` |
| POST | `/actions/{id}/complete` | `{note?}`; only from `approved`. Records that a human did it. DECTOVAR executes nothing |
| GET | `/users/assignable` | `{items: UserRef[]}` |

**Correlation.** Alerts link when they share an entity (the source, or the internal target) with gaps of up to 30 minutes, within one run or across
live sensors. An unlinked alert opens an incident when it is high or critical, or when two alerts of different rules, both medium or higher, share an
entity. Titles are generated until an analyst renames the incident.

## Threat intelligence (CIPHER)

```ts
type ProviderState = "ok" | "stale" | "unconfigured" | "error" | "never_synced";
interface Provider { id: string; name: string; kind: "feed" | "lookup"; state: ProviderState; indicators: number | null; last_success_at: string | null; last_error: string | null; stale_after_hours: number; homepage: string;
  attribution?: string | null /* the credit the provider asks for, shown next to its data */; data_as_of?: string | null /* the list's own date, not our download time */ }
interface IpReport {
  ip: string; is_internal: boolean;
  verdict: "malicious" | "suspicious" | "no_match" | "unavailable";   // "no_match" is not "safe"
  sources: { provider_id: string; provider: string; state: ProviderState; listed: boolean | null; score: number | null; categories: string[]; detail: string | null; as_of: string | null /* the date of the source's data, the same whether or not the address is listed; our download time only if the source gives no date */ }[];
  activity: { flows: number; alerts: number; first_seen: string | null; last_seen: string | null };
  related_alerts: Alert[]; related_incidents: Incident[];
}
interface Indicator { id: string; value: string; type: "ip" | "cidr"; provider_id: string; categories: string[]; first_seen: string | null; as_of: string }
```

`GET /intel/providers`; `POST /intel/providers/{id}/sync` (admin); `GET /intel/ip/{ip}`;
`GET /intel/indicators?q=&provider_id=`; `GET /intel/matches?window=` → page of `{indicator: Indicator, ip: string, flows: number, last_seen: string, alert_id: string | null}`.
Internal addresses are never sent to a provider.

## Behavioural analysis (PHANTOM)

```ts
interface ModelInfo {
  status: "ready" | "not_trained"; name: string; version: string; trained_at: string | null; training_rows: number | null;
  dataset: string | null; features: { name: string; description: string }[]; threshold: number | null;
  evaluation: Evaluation | null;
  reason?: string | null; train_command?: string | null;   // set while not_trained: why, and the command to run
}
interface Evaluation { dataset: string; split: string; rows: number; positives: number; precision: number; recall: number; f1: number; false_positive_rate: number; false_negative_rate: number; roc_auc: number | null; confusion: { tp: number; fp: number; tn: number; fn: number }; per_category: { category: string; rows: number; recall: number }[]; evaluated_at: string; limitations: string[];
  latency_ms?: { p50: number; p95: number; n: number } | null; per_rule?: { rule_id: string; tp: number; fp: number; fn: number }[] }
interface Anomaly { flow: Flow; score: number; threshold: number; features: AlertDetail["evidence"]["features"]; alert_id: string | null }
```

`GET /analysis/model`; `GET /analysis/anomalies?window=` (page of `Anomaly`);
`GET /analysis/score-distribution?window=` → `{bins: {from, to, count}[], threshold}`.
`false_positive_rate` is negative units that raised an alert, over all negative units. `confusion.fp` can be larger, because it also counts wrong-rule and
unattributable alerts; precision uses that larger number.
A feature's `contribution` is its share of the flow's distance from normal traffic (in IQRs from the training median). It is a reading aid, not the
model's own reasoning, and the UI labels it that way. The threshold is set for a target false positive rate of 1 % on normal validation rows.

Every number in `Evaluation` is read from a file written by the evaluation script. None is typed in by hand.

## Analytics and reports (ORACLE)

| Method | Path | Response |
|---|---|---|
| GET | `/overview?window=` | `Overview` |
| GET | `/analytics/trends?window=` | `{series: {ts, info, low, medium, high, critical}[]}` alert counts |
| GET | `/analytics/detections?window=` | `{rules: {rule_id, name, alerts, resolved, false_positives, false_positive_rate: number | null, median_latency_ms: number | null}[]}`. The rate is over triaged alerts and null when none are triaged |
| GET | `/analytics/evaluation` | `{rules: Evaluation | null, model: Evaluation | null, throughput: {events_per_second, p50_latency_ms, p95_latency_ms, hardware, measured_at} | null, detection_limits: DetectionLimits | null}` |
| – | *evaluation files* | `RULE_EVALUATION_PATH` (default `qa/eval/results/rules.json`), `DETECTION_LIMITS_PATH` (default `qa/limits/results/limits.json`) and `MODEL_EVALUATION_PATH`. Missing or invalid file → null and a log line |
| GET / POST | `/reports` | POST `{kind: "summary" | "incident", title?, window?, incident_id?, origin?}` → `Report` |
| GET | `/reports/{id}` | `Report & {content: object}` |
| GET | `/reports/{id}/download?format=pdf\|csv\|json` | file. CSV cells are escaped against formula injection |

```ts
interface Overview {
  window: string; posture: { score: number /* 0 calm – 100 severe */; level: Severity; drivers: string[] };
  open_alerts: Record<Severity, number>; open_incidents: number; events: number; events_per_second: number;
  mean_time_to_acknowledge_s: number | null; alerts_previous_window: number; alerts_window: number;
  top_incidents: Incident[]; recent_alerts: Alert[];
  modules: { module: Module; state: "operational" | "degraded" | "idle"; detail: string }[];
  origins: Record<Origin, number>;      // events by origin, so the UI can say what the page is made of
}
interface DetectionLimits {              // qa/limits/results/limits.json, served as the sweep wrote it
  generated_at: string; note: string; seeds: number[];
  rows: { attack: string; rule: string; unit: string; value: number; trials: number; detected: number; recall: number; other_rules_on_misses: string[] }[];
}
interface Report { id: string; kind: "summary" | "incident"; title: string; created_by: UserRef; created_at: string; window: string | null; incident_id: string | null; origins: Origin[] }
```

**Overview.** `open_alerts`, `open_incidents`, `posture` and `top_incidents` cover open work of any age; `events`, `origins`, `alerts_window`, `recent_alerts`
and `mean_time_to_acknowledge_s` cover the window. Posture score is `min(100, Σ weight × open alerts + 5 × open incidents + 10 × critical incidents)` with weights
info 0, low 2, medium 5, high 12, critical 25. Levels: under 10 info, under 30 low, under 55 medium, under 80 high, otherwise critical.
The score is a heuristic, and the UI shows its drivers next to it. **A posture is always shown for one origin**: the client sends `origin`, so a simulated
attack never raises the posture of the live network. Module details state only what is available.

**Reports.** A report is a snapshot taken when it is created. A summary defaults to window `24h` and takes no `incident_id`; an incident report needs
`incident_id` and takes no `window` or `origin`; other combinations are 422. `origins` lists the origin of **everything the report shows**: events, alerts
and incidents, including an older incident that was only updated in the window. "Contains no events" is said only when nothing at all is shown.
A list that is cut short says so in every format, with both numbers ("50 of 210"). `GET /reports?origin=` returns reports that contain that origin.
The keys of `content` are defined in `oracle/reports.py`; the web app shows report content through them and the downloads.

## Simulation and replay

```ts
interface Scenario { id: string; name: string; description: string; kind: "simulation" | "replay"; duration_s: number; events: number; expected_rules: string[]; attack: boolean; source: string }
interface Run { id: string; scenario_id: string; scenario_name: string; kind: "simulation" | "replay"; status: "running" | "completed" | "stopped" | "failed"; speed: number; progress: number /* 0–1 */; events_emitted: number; alerts_created: number; started_at: string; finished_at: string | null; started_by: UserRef; error: string | null }
```

`GET /scenarios`; `POST /runs` `{scenario_id, speed: 1 | 5 | 10 | 20, seed?}` (409 while another runs); `GET /runs`;
`GET /runs/{id}`; `POST /runs/{id}/stop`; `DELETE /runs/{id}` (409 while running; removes the run, its events, alerts, incidents, and
assets left without events; never anything of another origin or run).

A run shifts event times so its last event is at the moment it started: event times are never in the
future at any speed. External addresses come only from documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). No packets are sent.
Scenario ids: `baseline`, `port_scan`, `horizontal_sweep`, `ssh_brute_force`, `credential_compromise`,
`data_exfiltration`, `multi_stage`.

**Recordings.** A pcap file or a Zeek log read from disk is a recording, whoever sends it, so its data is `origin: "replay"`, never `live`. Only live capture
sends `live`. `/ingest` takes an optional `recording: {id: string /* uuid chosen by the importer, the same for every batch */, name: string}`. With it, the
first batch creates a finished `Run` of kind `replay` (`scenario_id: "recording"`, `scenario_name` the given name, `started_by` whoever created the sensor),
and every event carries that `run_id` and origin `replay`. So a recording has its own rule context, never merges with live data, and can be deleted like any
run. It does not count as the one running simulation, and it does not make a sensor `online`. Shifting its times to now changes the times, not the origin.
A recording id that belongs to another sensor's import is 409.

**Resends.** `/ingest` takes an optional `batch_id: string /* uuid */`. A resend of the same id by the same sensor returns the first answer and stores nothing.
Ids are remembered in memory for 15 minutes and lost on a restart, so a resend after a restart can still be stored twice.

## Administration

`GET /users`, `POST /users` `{email, name, role, password}`, `PATCH /users/{id}` `{role?, is_active?, name?}` (409 if it would leave no active admin);
`GET /sensors`, `POST /sensors` `{name}` → `Sensor & {key: string}` (the only time the key is shown), `DELETE /sensors/{id}`; `GET /audit` → page of `{id, ts, actor: UserRef | null, action, target_type, target_id, ip, detail}`.
Sensor: `{id, name, created_at, last_seen_at: string | null, events_24h: number, state: "online" | "offline" | "never_seen"}`.
`GET /health` (public; 503 when degraded) → `{status: "ok" | "degraded", database: boolean, version: string}`. `GET /config` (public) → `{demo_mode: boolean, version: string}`.

## WebSocket

`ws://127.0.0.1:8000/api/v1/ws?ticket=…`; the browser reads the base from `NEXT_PUBLIC_WS_URL`.
The server checks `Origin` against `ALLOWED_ORIGINS` (default `http://localhost:3000` and `http://127.0.0.1:3000`; a client that sends none is allowed, since the ticket
is still required) and closes with 4401 (bad ticket), 4403 (bad origin) or 4408 (client too slow).

```ts
interface Envelope<T extends string, D> { type: T; seq: number; ts: string; data: D }
type ServerMessage =
  | Envelope<"hello", { user: User; server_version: string }>
  | Envelope<"flows", { flows: Flow[]; dropped: number }>          // at most 4 per second and 25 flows each; dropped = not shown
  | Envelope<"stats", { events_per_second: number; bytes_per_second: number; open_alerts: Record<Severity, number>; open_incidents: number; origins: Record<Origin, number> }>  // every second while there is activity, else every 5 s
  | Envelope<"alert.created" | "alert.updated", Alert>
  | Envelope<"incident.created" | "incident.updated", Incident>
  | Envelope<"action.updated", ResponseAction>
  | Envelope<"run.updated", Run>
  | Envelope<"ping", {}>;                                          // every 20 s; the client replies {"type":"pong"}
```

`hello` is `seq` 1. A client is too slow when more than 256 messages are waiting for it. `seq` increases by one per connection. On a gap or a reconnect, the client refetches over REST.
The socket is a notification channel, and REST is the source of truth.

## Offline engine

`dectovar.orchestrator.offline.evaluate(flows, auth_events, rules=None) -> list[Alert]` takes contract-shaped dicts, uses no database, and
runs the same rules and deduplication as the live pipeline. It is for tuning. Published results come from `/ingest`, end to end, and the two must agree.

## Changelog

- v1.16 (2026-12-30): no shape change. `phantom.flow_anomaly` is `enabled: false` on a new install (decision 20). While it is off, flows are still scored and `Anomaly.alert_id` is null.
- v1.15 (2026-12-30): known limitation D36 written down. An event that arrives late, but is earlier in event time than the alert it belongs to, may not be merged, so `first_seen`, event counts or the example port can differ from in-order arrival. The set of alerts, their severity and risk do not.
- v1.14 (2026-12-30): meaning of `IpReport.sources[].as_of` (D34).
- v1.13 (2026-12-30): `Provider.attribution` and `data_as_of`, served since M11 but missing here. Accepted events stamped up to 5 minutes ahead count in totals and in the last bucket of a series.
- v1.12 (2026-12-29): `ResponseAction.origin`, so an action on a simulated incident carries its stamp.
- v1.11 (2026-12-29): `Rule.updated_at` is null for a rule nobody has changed (it was a made-up date).
- v1.10 (2026-12-29): `detection_limits` on `/analytics/evaluation`, so the limits are always shown next to the metrics.
- v1.9 (2026-12-29): optional `batch_id` on `/ingest`, so a resend is not stored twice.
- v1.8 (2026-12-29): imported recordings are `replay`, through an optional `recording` on `/ingest`.
- v1.7 (2026-12-29): `ModelInfo.reason` and `train_command`; what `contribution` means; how the PHANTOM threshold is set.
- v1.6 (2026-12-29): reports defined: allowed fields per kind, `origins` covers everything shown, shortened lists say so.
- v1.5 (2026-12-29): how correlation opens and links incidents.
- v1.4 (2026-12-29): overview definitions, posture shown per origin, optional `comparison` on observations.
- v1.3 (2026-12-29): allowlist direction, the meaning of the two latencies, optional `evidence.sources`, repeatable incident filters, unknown ingest fields.
- v1.2 (2026-12-29): refresh race returns 409 instead of ending the session; status codes and return types that MIKASA chose in M2 confirmed;
  optional filters confirmed: `run_id` on `/incidents`; `action, actor_id, target_type, target_id, window` on `/audit`; `kind, q, sort` on `/assets`.
- v1.1 (2026-12-29): answers C1–C24 in `docs/qa/CONTRACT_REVIEW.md`. Main changes: isolation by run, session revocation, throttling on
  `/auth/token`, CSRF scope, role per route, alert transitions, no default window on triage lists, `Incident.run_id`, offline engine.

- v1 (2026-12-29): first version.

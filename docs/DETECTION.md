# Detection

How events become alerts and incidents. Field shapes, isolation, dedupe, allowlist and correlation rules are
binding in [CONTRACT.md](CONTRACT.md); this page explains the implementation. The rule catalogue in code is
`backend/dectovar/ares/rules.py`, and `GET /rules` serves it with any overrides.

## Pipeline

`POST /ingest` (or a simulation run) → row validation → events and assets stored → ARES rules, PHANTOM score,
CIPHER match → deduplication and risk score → alerts stored → TITAN correlation → one commit → WebSocket
notifications. If the commit fails, the in-memory state is put back in line with the database, and nothing is
broadcast (D8). Ingest never waits for WebSocket clients or for external intelligence.

* **Event time.** Windows use the events' own timestamps, anchored at the newest event per key, so a replay at 20×
  gives the same alerts as at 1×.
* **Late events.** If events arrive out of order, the same alerts are raised with the same severity and risk, but an
  alert's first-seen time, event count or example port can differ slightly: an event that arrives after its alert fired
  is not always merged in. ARMIN measured this on 59,711 synthetic events shuffled within 30 seconds: 3 of 43 alerts differed (D36).
* **Context.** State is kept per run, or per sensor for live data, and never mixed.
* **Bounded memory.** Idle keys are evicted, each rule keeps at most 50,000 keys per context (least recently used
  goes first, so a spoofed-source flood cannot grow the table), and each key keeps a bounded number of window entries.
* **Internal addresses.** RFC 1918, loopback (IPv4 and IPv6), IPv4 link-local, IPv6 ULA and link-local, plus
  `INTERNAL_CIDRS`.

## Rules (defaults)

| Rule | Severity | Fires when (defaults, all editable) | MITRE |
|---|---|---|---|
| `ares.port_scan.vertical` | medium | ≥15 distinct ports of probe-like connections (state S0, REJ, RSTO, RSTR or OTH, or no reply bytes) from one source to one host in 900 s. A client reusing one port never counts | T1046 |
| `ares.port_scan.horizontal` | medium | ≥20 distinct hosts probed on one port by one source in 120 s; answered connections are ignored | T1046 |
| `ares.brute_force.auth` | high | ≥10 failed logins from one source to one service on one host in 300 s. Distributed: ≥10 sources and ≥30 failures against one service in 1800 s (one alert, `src_ip` null, `sources` in the evidence) | T1110 |
| `ares.brute_force.flow` | medium | ≥15 short completed sessions (≤20 kB) to a login port in 120 s, without auth logs for the pair. Distributed variant as above | T1110 |
| `ares.brute_force.success` | critical | A successful login from a source that already crossed a brute-force threshold, within 3600 s | T1078 |
| `ares.connection_rate` | low | ≥300 connections from one source in 60 s | T1498 |
| `ares.suspicious_port` | high | An established connection to a backdoor, C2 or IRC port (1337, 4444, 4445, 5555, 6666–6669, 12345, 27374, 31337, 54321) | T1571 |
| `ares.data_exfiltration` | high | An internal host sends ≥200 MB to one external host in 1800 s, at ≥10× what it receives | T1048 |
| `phantom.flow_anomaly` | medium | The model scores the flow at or above its threshold ([ML.md](ML.md)). **Off by default** (decision 20): on our simulated harmless traffic it flagged 324 of 362 flows. Flows are still scored and shown under AI Analysis; an admin can turn the rule on | – |
| `cipher.indicator_match` | high | A flow's external address is on a synced feed (below) | – |

Each alert copies the thresholds it was judged against into `evidence.observations`, so later edits do not
rewrite history. The allowlist of a rule exempts the source; for `ares.data_exfiltration` the external destination,
and for `cipher.indicator_match` the external address. It never applies to a distributed alert.

## Deduplication and risk

An alert stays open for updates until 10 minutes of event time pass without activity for its key (rule, context,
source, and the target for per-target rules); after that, new activity opens a new alert. The risk score is the sum
of the factors listed in `evidence.risk_factors`, capped at 100:

| Factor | Points |
|---|---|
| Rule severity: info / low / medium / high / critical | 10 / 25 / 40 / 55 / 70 |
| Observed at ≥2× / ≥5× / ≥10× the threshold | 5 / 10 / 15 |
| External source, internal target | 5 |
| Target asset criticality 4 / 5 | 5 / 10 |
| Source or destination on a threat-intelligence list | 15 |
| Distributed attack with ≥20 sources | 5 |

## Correlation (TITAN)

Within one run, or across all live sensors, an alert joins an open incident when they share an entity key (the
alert's source, or its internal target) and the incident saw activity in the last 30 minutes. An unlinked alert
opens an incident when it is high or critical, or when two alerts of different rules, both medium or above, share a
key. Correlation sets `incident_id` only; it never changes an alert's status. Titles are generated until an analyst
renames the incident.

## Threat intelligence (CIPHER)

Matching uses only the local indicator set, held in memory and rebuilt at start and after each sync.

| Provider | Kind | Source | Terms, as read on 2026-12-29 |
|---|---|---|---|
| Spamhaus DROP (`spamhaus_drop`) | feed | `https://www.spamhaus.org/drop/drop_v4.json` | Free for all; when used in a product, credit The Spamhaus Project and keep the date and copyright text with the data. Automated downloads at least one hour apart. The Fair Use Policy grants no licence in the content and does not address software that downloads the list itself, so DECTOVAR never ships or redistributes it: each installation downloads it when an admin syncs, and the raw file is kept as downloaded, copyright line included |
| abuse.ch Feodo Tracker (`feodo_tracker`) | feed | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json` | CC0, commercial and non-commercial use. abuse.ch currently describes the dataset as empty, so 0 indicators is a valid result. Note: the abuse.ch terms (§7.3) forbid using their data for "AI Training" without Spamhaus' written consent; DECTOVAR does not train any model on intelligence data |
| AbuseIPDB (`abuseipdb`) | lookup | `https://api.abuseipdb.com/api/v2/check` | Keyed; off without `ABUSEIPDB_API_KEY`. Only external addresses are ever sent; answers are cached for 24 hours |

* `python -m dectovar.cli sync-intel` or the admin sync button downloads the feeds. A download closer to the last one
  than the provider's limit is refused (409 on the API, "skipped" on the CLI); failed attempts count too.
* A failed download or an unexpected format records `last_error` and keeps the previous indicators.
* `INTEL_AUTO_SYNC=true` re-syncs stale feeds hourly within those limits. It is off by default.
* **Verdicts** never invent facts. `malicious`: a feed lists the address, or AbuseIPDB scores ≥75. `suspicious`:
  AbuseIPDB scores ≥25. `no_match`: at least one source could answer and none lists it, which is not the same as
  safe. `unavailable`: nothing is synced and there is no key.

## How well it works

Numbers come only from scripts, with their limits next to them:

* Rule evaluation: ARMIN's `qa/eval/results/rules.json`, served at `GET /analytics/evaluation` (`rules`). Thresholds
  were tuned on seed 101 only; seed 202 is held out.
* Detection limits (how slow or small an attack can be before a rule misses it): `qa/limits/results/limits.json`,
  served as `detection_limits`.
* Throughput and detection latency (client-side, send to `alert.created`): `python -m dectovar.bench --yes`, served
  as `throughput`.
* PHANTOM: [ML.md](ML.md).

# DECTOVAR architecture

Owner: LEVI. Change it by proposing to LEVI, not by editing it in passing.

## System

```
 packet source                 backend (FastAPI, one process)                       browser
┌───────────────┐   HTTP(S)  ┌───────────────────────────────────────────┐        ┌────────────┐
│ sensor        │  X-Sensor  │ GHOST ingest → validate → normalise       │  REST  │ Next.js    │
│  scapy live   ├──────────► │   │                                       │◄──────►│ (proxies   │
│  pcap file    │   -Key     │   ├─► persist batch ─────► PostgreSQL     │  /api  │  /api/*)   │
│  zeek conn.log│            │   ├─► ARES rules (event-time windows)     │        │            │
└───────────────┘            │   ├─► PHANTOM (IsolationForest inference) │   WS   │            │
┌───────────────┐            │   └─► CIPHER (local indicator match)      │ ticket │            │
│ run engine    ├──────────► │            │ candidate detections         ├───────►│            │
│ simulation /  │ same path  │            ▼                              │        └────────────┘
│ dataset replay│            │ LEVI dedupe → score → correlate → TITAN   │
└───────────────┘            │            │            incidents         │
                             │            └─► WebSocket hub ─────────────┘
                             │ ORACLE analytics + reports (read side)    │
                             └───────────────────────────────────────────┘
```

Simulated and replayed events enter through the *same* pipeline as sensor events.
Nothing downstream of ingest may special-case them, other than carrying `origin`.

## Modules to code

| Module | Package | Purpose |
|---|---|---|
| GHOST | `dectovar.ghost` | ingest, normalisation, flows, topology, traffic stats |
| ARES | `dectovar.ares` | rule engine, rule config |
| PHANTOM | `dectovar.phantom` | features, training, inference, evaluation |
| CIPHER | `dectovar.cipher` | indicators, provider adapters, enrichment cache |
| TITAN | `dectovar.titan` | incidents, workflow, response actions |
| ORACLE | `dectovar.oracle` | analytics, reports |
| LEVI | `dectovar.orchestrator` | dedupe, risk score, correlation, summaries |
| – | `dectovar.core` | config, db, security, audit, rate limit, ws hub |

## Principles

1. **Event time, not wall-clock time.** Rule windows use `event.ts`, so a replay at 20x gives the
   same detections as at 1x. Detection latency is the exception: it is measured in wall-clock time.
2. **Deterministic engine.** The same events in the same order give the same alerts. The rule engine is pure Python
   with no I/O, so it can be unit-tested and benchmarked without a database.
3. **Origin is never lost.** Every event, alert, incident and report section carries
   `origin: live | replay | simulation`. The UI must display it whenever it is not `live`.
4. **Evidence or it did not happen.** An alert stores observed values, the thresholds that applied
   at that moment, and sample event ids.
5. **No invented facts.** Unavailable intelligence is `unavailable`, never "clean".
   Summaries are templates over stored evidence and are labelled as such. No LLM is involved.
6. **DECTOVAR never acts on a network.** Response actions are approved, recorded and carried out
   by a human. There is no execution code.

## Runtime

| Service | Dev | Notes |
|---|---|---|
| web | `127.0.0.1:3000` | Next.js; `src/proxy.ts` forwards `/api/*` to the API so cookies are same-origin |
| api | `127.0.0.1:8000` | Uvicorn, **one worker** (engine windows and the WS hub are in memory) |
| db | `127.0.0.1:5432` | PostgreSQL 16; databases `dectovar` and `dectovar_test` |

One worker is a deliberate limitation, documented in the README. Scaling out needs a broker
and partitioning by source IP.

## What needs Docker

| | Native (npm, Python venv, local PostgreSQL) | Docker |
|---|---|---|
| Every product feature: UI, API, WebSocket, detection, simulation, ML, intelligence, reports | Yes, this is the supported path | Not needed |
| All automated tests, evaluation and benchmarks | Yes | Not needed |
| Pcap and Zeek log import | Yes | Not needed |
| Live capture sensor | Yes, needs root | Run it on the host; Docker on macOS cannot see the host's interfaces |
| `docker-compose.yml` deployment | – | Required |

**Docker status: not tested.** Docker is not installed on the development machine, so no image has been
built and Compose has not been started. This line changes only when someone has run it and recorded the output.

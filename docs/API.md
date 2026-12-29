# API

The binding description of every endpoint, field and status code is [CONTRACT.md](CONTRACT.md). The served schema is
`GET /api/v1/openapi.json` (also committed as `backend/openapi.json`, regenerated with
`cd backend && .venv/bin/python -m dectovar.openapi_dump > openapi.json`). This page covers only what those two do not.

## Running it

`cd backend && .venv/bin/python -m dectovar.serve` starts one worker on `HOST:PORT` (default `127.0.0.1:8000`).
One worker is deliberate: rule windows, deduplication and the WebSocket hub live in that process. Setup and
start-up errors are in [backend/README.md](../backend/README.md).

## Authentication, in practice

| Client | How |
|---|---|
| Browser (the web app) | `POST /auth/login` sets httpOnly cookies. Every write also sends `X-Requested-With: dectovar` (CSRF). The web app calls `/api/*` on its own origin and its server forwards them, so the cookies stay first-party |
| Scripts | `POST /auth/token` (form `username`, `password`) → bearer token |
| Sensors | `X-Sensor-Key` on `POST /ingest` only. A key is shown once when an admin creates the sensor; it is stored hashed |
| WebSocket | `POST /auth/ws-ticket` (single use, 30 s), then `ws://…/api/v1/ws?ticket=…`. Browsers must come from an `ALLOWED_ORIGINS` origin |

Logins are throttled per address and per account (`LOGIN_*` in `.env.example`). Outside `ENV=development` cookies are
`Secure`, and start-up refuses the default `SECRET_KEY`.

## Ingest

* At most 1000 events per request; bad rows are listed in `rejected`, the rest are stored.
* **Recordings** (contract v1.8): a pcap or Zeek import sends `recording: {id, name}` and becomes its own finished
  replay run, never live data. `python -m dectovar.sensor pcap|zeek` does this for you; `live` never does.
* **Retries** (contract v1.9): send a `batch_id` (UUID) with each batch and reuse it on retry. A resend returns the
  first answer and is not stored twice; a resend that arrives while the first is still being stored waits for it.
* Ingest never waits for WebSocket clients or for an external intelligence service.

## Known limitations

* `batch_id`s are remembered in memory for 15 minutes per sensor; after an API restart a resend of an old batch is
  stored again.
* One process, no horizontal scaling. At start the API reloads rule settings, asset criticality and up to 20,000
  open alerts (so deduplication continues), but rule windows start empty: an attack in progress during a restart
  is counted again from zero.
* No automatic data retention: events, alerts and runs stay until deleted (runs via `DELETE /runs/{id}`).
* The AbuseIPDB lookup is synchronous within `GET /intel/ip/{ip}` (cached for 24 hours) and bounded by
  `INTEL_HTTP_TIMEOUT_S`.
* Docker files exist but are untested; see `docker-compose.yml`.

## Command-line tools

| Command (from `backend/`) | What it does |
|---|---|
| `python -m dectovar.cli migrate` / `check` | Create or upgrade the schema / check connection and migration head |
| `python -m dectovar.cli create-admin --email … --name …` | Password from `DECTOVAR_ADMIN_PASSWORD` or a prompt |
| `python -m dectovar.cli seed-demo` | Demo analyst and three demo runs |
| `python -m dectovar.cli sync-intel [--provider id]` | Download the keyless feeds ([DETECTION.md](DETECTION.md)) |
| `python -m dectovar.sensor pcap|zeek|live …` | The sensor ([backend/README.md](../backend/README.md)) |
| `python -m dectovar.phantom.train` | Train the anomaly model ([ML.md](ML.md)) |
| `python -m dectovar.bench --yes` | Throughput and detection latency, against a running server and a throwaway database |

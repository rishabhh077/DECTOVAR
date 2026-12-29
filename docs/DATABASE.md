# Database

PostgreSQL 16. SQLAlchemy 2 (async, asyncpg) models in `backend/dectovar/models.py`; Alembic migrations in
`backend/alembic/versions/`. The API shapes built from these tables are in [CONTRACT.md](CONTRACT.md).

## Setup and migrations

* `DATABASE_URL` is the only database setting; `DATABASE_SCHEMA` optionally puts every table in one schema (tests do
  this, one schema per test process in `dectovar_test`, dropped at the end).
* `python -m dectovar.cli migrate` creates or upgrades the schema; `check` verifies it. The API refuses to start on a
  database that is missing, unmigrated or behind, with a one-line fix.
* Migrations: `0001` initial schema; `0002` `runs.sensor_id` (recordings belong to the sensor that imported them,
  contract v1.8).
* All timestamps are `timestamptz` and written in UTC.

## Tables

| Area | Tables | Notes |
|---|---|---|
| Accounts | `users`, `auth_sessions`, `refresh_tokens`, `audit_log` | Argon2id password hashes; refresh tokens stored as SHA-256, rotated per family; the audit log keeps the actor after a user is deleted (`SET NULL`) |
| Sensors | `sensors` | Key stored as SHA-256 with a display prefix; deleting sets `deleted_at` |
| Telemetry | `flows`, `auth_events`, `assets` | Every event carries `origin` (`live`, `simulation`, `replay`) and, unless live, `run_id`. Indexed by time, by `(src_ip, ts)` and `(dst_ip, ts)`, by origin and run. `assets` is unique per `(ip, origin)` |
| Simulation and replay | `runs` | One row per simulation, scenario replay or imported recording. Deleting a run cascades to its events, alerts and incidents |
| Detection | `rules`, `alerts`, `alert_notes` | `rules` holds only overrides of the catalogue in code (enabled, severity, params, allowlist). `alerts.evidence` is JSONB as in the contract; `ix_alerts_dedupe` serves deduplication |
| Response | `incidents`, `incident_events`, `response_actions` | Incident numbers are unique (`INC-…`); the timeline and actions go with their incident |
| Intelligence | `intel_providers`, `indicators`, `intel_lookups` | One row per provider with sync state; indicators unique per `(provider_id, value)`; keyed lookups cached per `(provider, ip)` |
| Reports | `reports` | A snapshot of its content at creation (JSONB); downloads render from it |

## Isolation and deletion

* Live data never has a `run_id`; everything a run produced has one. `ON DELETE CASCADE` from `runs` removes a run's
  flows, auth events, alerts and incidents (with their notes, timeline and actions) and nothing else. Assets of that
  origin that no remaining event mentions are removed by the delete endpoint.
* Users are never hard-referenced: authorship columns are `SET NULL`, so deleting a user keeps the records.

## Not in the database

* Rule windows and open-alert state are in memory in the API process (open alerts are reloaded at start).
* The PHANTOM model and evaluation (`backend/data/models/`), downloaded feed files (`backend/data/cache/intel/`) and
  benchmark results (`backend/data/bench/`) are files, ignored by git.
* There is no retention job: data stays until deleted.

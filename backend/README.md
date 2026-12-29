# DECTOVAR backend

Engine and API: FastAPI, PostgreSQL 16, Python 3.12. No Docker needed. The interface is `docs/CONTRACT.md`;
the running API serves `/api/v1/openapi.json`.

## Native setup (macOS with Homebrew; Linux is the same with your package manager)

From a clean clone. Every command runs from `backend/`.

```sh
# 0. Prerequisites: Python 3.12 and PostgreSQL 16, running
brew install python@3.12 postgresql@16
brew services start postgresql@16

# 1. Virtual environment and dependencies
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'

# 2. Database (DATABASE_URL is the only database setting; default postgresql+asyncpg://127.0.0.1:5432/dectovar)
createdb dectovar
cp ../.env.example ../.env          # optional in development; edit DATABASE_URL here if yours differs

# 3. Schema
.venv/bin/python -m dectovar.cli migrate

# 4. Users: an admin, and/or the demo analyst with three demo runs
DECTOVAR_ADMIN_PASSWORD='choose-12-or-more-chars' .venv/bin/python -m dectovar.cli create-admin --email admin@example.test --name "Admin"
.venv/bin/python -m dectovar.cli seed-demo          # then set DEMO_MODE=true to enable POST /auth/demo

# 5. Start (127.0.0.1:8000; HOST and PORT change it)
.venv/bin/python -m dectovar.serve

# 6. Tests (each run uses its own schema in dectovar_test, created and dropped automatically)
createdb dectovar_test
.venv/bin/pytest -q
```

`python -m dectovar.cli check` checks the connection and migrations without changing anything.

## When something is wrong

`serve`, `migrate`, `check`, `create-admin` and `seed-demo` print one line and exit with status 3 (checked: server down, database
missing, schema missing and default secret):

| Situation | Message |
|---|---|
| PostgreSQL not running | `cannot reach PostgreSQL at 127.0.0.1:5432 (…). Is it running? e.g. brew services start postgresql@16` |
| Database missing | `database 'dectovar' does not exist on 127.0.0.1:5432. Create it: createdb -h 127.0.0.1 dectovar` |
| Wrong user or password | `PostgreSQL at … refused the credentials in DATABASE_URL: …` |
| Migrations not run | `database 'dectovar' has no schema. Run: cd backend && .venv/bin/python -m dectovar.cli migrate` |
| Old schema | `database 'dectovar' is at migration …, code expects …. Run: … migrate` |
| Default or short SECRET_KEY outside development | `SECRET_KEY is the default value; …` or `SECRET_KEY must be at least 32 characters …` (generate one with the command in `.env.example`) |

`seed-demo` exits 1 if a demo run fails, and says which.

## Layout

| Path | What |
|---|---|
| `dectovar/ghost/` | ingest and telemetry queries |
| `dectovar/ares/` | detection rules (event time, bounded memory) and rule configuration |
| `dectovar/orchestrator/` | the pipeline: dedupe, risk score, persistence, notification; `offline.evaluate` |
| `dectovar/titan/` | alerts, incidents, correlation, response actions, assets |
| `dectovar/oracle/` | overview, analytics, reports |
| `dectovar/runs/` | deterministic scenarios and the run engine |
| `dectovar/core/` | config, database, auth, sessions, WebSocket hub, errors |
| `alembic/` | migrations |
| `tests/` | API and engine tests; `tests/qa/` belongs to QA |

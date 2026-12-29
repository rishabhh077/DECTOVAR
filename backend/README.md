# DECTOVAR backend

Engine and API: FastAPI, PostgreSQL 16, Python 3.12. No Docker needed. The interface is `docs/CONTRACT.md`;
the running API serves `/api/v1/openapi.json`.

## Native setup (macOS with Homebrew)

Tested on macOS from a fresh clone. Not tested: Linux (use your package manager for Python 3.12, PostgreSQL 16
and Node; the remaining commands are the same) and the `brew install` line itself (the test machine already had
the packages).

From a clean clone, copy and paste in order. `DB` names the database; change it to use a separate one.

```sh
# 0. Prerequisites: Python 3.12, PostgreSQL 16 (running), Node.js 20.9 or newer
brew install python@3.12 postgresql@16 node
brew services start postgresql@16

# 1. Backend: virtual environment and dependencies
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -c constraints.txt -e '.[dev]'   # exact tested versions

# 2. Configuration and database. DATABASE_URL is the only database setting.
DB=dectovar
createdb "$DB"
cp ../.env.example ../.env
sed -i.bak "s|^DATABASE_URL=.*|DATABASE_URL=postgresql+asyncpg://127.0.0.1:5432/$DB|; s|^DEMO_MODE=.*|DEMO_MODE=true|" ../.env
rm ../.env.bak

# 3. Schema
.venv/bin/python -m dectovar.cli migrate

# 4. Users: an admin, and the demo analyst with three demo runs (DEMO_MODE=true above enables POST /auth/demo)
DECTOVAR_ADMIN_PASSWORD='choose-12-or-more-chars' .venv/bin/python -m dectovar.cli create-admin --email admin@example.test --name "Admin"
.venv/bin/python -m dectovar.cli seed-demo

# 5. Start the API (127.0.0.1:8000; set HOST and PORT in ../.env to change it). Leave it running.
.venv/bin/python -m dectovar.serve
```

In a second terminal, the web app:

```sh
cd frontend
cp .env.example .env.local     # API at 127.0.0.1:8000; edit both lines if you changed PORT
npm ci
npm run dev                    # http://127.0.0.1:3000
```

The anomaly model (PHANTOM) is optional and off until it is trained on the official UNSW-NB15 files; see
`docs/ML.md`. Put `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` in `backend/data/raw/unsw/`, run
`.venv/bin/python -m dectovar.phantom.train`, and restart the API.

Tests, from `backend/` (each run uses its own schema in `dectovar_test`, created and dropped automatically):

```sh
createdb dectovar_test
.venv/bin/pytest -q
```

If the API runs on another port or the web app on another origin, set `PORT` and `ALLOWED_ORIGINS` in `../.env`
(the WebSocket refuses other origins), and point `frontend/.env.local` at the same port.

`python -m dectovar.cli check` checks the connection and migrations without changing anything.

## Sending real traffic: the sensor

The sensor turns packets or Zeek logs into flows and sends them to `/ingest`. It is its own process, so the API
never runs as root. Create a key under Settings → Sensors (admin); it is shown once. From `backend/`:

```sh
export DECTOVAR_SENSOR_KEY='<the key>'      # read from the environment, never from the command line

# A capture file: no privileges needed. Tested end to end (pcap → flows → /ingest → alerts).
# Imports are recordings: their own replay run (origin "replay"), never live data; delete them like any run.
.venv/bin/python -m dectovar.sensor pcap capture.pcap --rebase   # --rebase: the capture ends "now"

# A Zeek conn.log, TSV or JSON lines. UNTESTED on real Zeek output: tested only on hand-written log lines.
.venv/bin/python -m dectovar.sensor zeek conn.log --rebase

# Look at the flows without sending anything
.venv/bin/python -m dectovar.sensor --dry-run pcap capture.pcap | head

# Live capture on an interface. UNTESTED: it needs root, which the build machine does not have. Run it yourself:
sudo --preserve-env=DECTOVAR_SENSOR_KEY .venv/bin/python -m dectovar.sensor live --interface en0
```

`--api http://127.0.0.1:8000` (or `DECTOVAR_API`) points at another API. Only capture traffic you are allowed to
capture. Without root, `sudo tcpdump -i en0 -w capture.pcap` and then the `pcap` command gives the same result.

**Files cut short.** A file that ends in the middle of a record (a copy that stopped early, a capture that was
killed) is still imported: every complete record goes in, the recording's name gets " (partial)" so the app and
reports show it, one line says `warning: <file> is cut short after N packets; imported as a partial recording`,
and the exit status is 2. `--dry-run` does the same without sending. What is detected:

- pcap and pcapng: always, from the record lengths. The incomplete last packet is skipped.
- Zeek TSV: a log with `#open` but no `#close` (Zeek writes `#close` when it closes a log), or a last row with
  fields missing. That row is skipped. Not detected: a log without the `#open` header that stops exactly at a line
  end, or a last row cut inside its final field.
- Zeek JSON: a last line that is not complete JSON. That line is skipped. Not detected: a log that stops exactly at
  a line end, because JSON logs have no closing line.

**Exit status** of `python -m dectovar.sensor`:

| Status | Meaning |
|---|---|
| 0 | Imported (or, with `--dry-run`, printed) the whole file |
| 1 | Nothing was imported or something failed: unreadable or empty file, no IP traffic in it, API refused the key or could not be reached (flows already sent are reported) |
| 2 | A file cut short, imported as a partial recording; **or** nothing was done because of a usage mistake: file not found, `DECTOVAR_SENSOR_KEY` not set, `--dry-run live`. The message says which |
| 3 | `live` without root |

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

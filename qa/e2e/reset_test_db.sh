#!/bin/sh
# A6 set-up: empty the public schema of dectovar_test (never any other database), migrate, create the QA admin
# and the demo analyst (no demo runs). Stop the 8001 API first: its engine keeps windows in memory.
#   DECTOVAR_ADMIN_PASSWORD=... qa/e2e/reset_test_db.sh
set -eu
DB=dectovar_test
[ -n "${DECTOVAR_ADMIN_PASSWORD:-}" ] || { echo "DECTOVAR_ADMIN_PASSWORD not set" >&2; exit 2; }
if lsof -nP -iTCP:8001 -sTCP:LISTEN >/dev/null 2>&1; then echo "stop the 8001 API first" >&2; exit 2; fi
cd "$(dirname "$0")/../../backend"
psql -h 127.0.0.1 -d "$DB" -v ON_ERROR_STOP=1 -qc "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
export DATABASE_URL="postgresql+asyncpg://127.0.0.1:5432/$DB" DEMO_MODE=true
.venv/bin/python -m dectovar.cli migrate >/dev/null
.venv/bin/python -m dectovar.cli create-admin --email armin-admin@qa.test --name "ARMIN QA admin"
.venv/bin/python -m dectovar.cli seed-demo --no-runs
echo "dectovar_test reset"

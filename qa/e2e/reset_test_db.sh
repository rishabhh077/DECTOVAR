#!/bin/sh
# A6 set-up: empty the public schema of dectovar_test (never any other database), migrate, create the QA admin
# and the demo analyst (no demo runs). Stop the 8001 API first: its engine keeps windows in memory.
#   DECTOVAR_ADMIN_PASSWORD=... qa/e2e/reset_test_db.sh [backend-dir]
# backend-dir: a clean export (git archive <commit> backend) so uncommitted migrations never reach the database.
set -eu
DB=dectovar_test
[ -n "${DECTOVAR_ADMIN_PASSWORD:-}" ] || { echo "DECTOVAR_ADMIN_PASSWORD not set" >&2; exit 2; }
if lsof -nP -iTCP:8001 -sTCP:LISTEN >/dev/null 2>&1; then echo "stop the 8001 API first" >&2; exit 2; fi
REPO_BACKEND="$(cd "$(dirname "$0")/../../backend" && pwd)"
SRC="${1:-$REPO_BACKEND}"
PY="$REPO_BACKEND/.venv/bin/python"
cd "$SRC"
run() { PYTHONPATH="$SRC" "$PY" -c "import sys; sys.meta_path[:] = [f for f in sys.meta_path if 'editable' not in repr(f).lower()]; sys.path.insert(0, '$SRC'); import dectovar; assert dectovar.__file__.startswith('$SRC'), dectovar.__file__; sys.argv = ['dectovar.cli'] + sys.argv[1:]; import runpy; runpy.run_module('dectovar.cli', run_name='__main__')" "$@"; }
psql -h 127.0.0.1 -d "$DB" -v ON_ERROR_STOP=1 -qc "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
export DATABASE_URL="postgresql+asyncpg://127.0.0.1:5432/$DB" DEMO_MODE=true
run migrate >/dev/null
run create-admin --email armin-admin@qa.test --name "ARMIN QA admin"
run seed-demo --no-runs
echo "dectovar_test reset from $SRC"

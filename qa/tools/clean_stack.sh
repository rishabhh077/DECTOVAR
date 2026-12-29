#!/bin/sh
# Run ARMIN's QA stack from committed code only: export <commit>, reset dectovar_test from that export,
# serve the API on 127.0.0.1:8001 and (unless --api-only) the web app on 127.0.0.1:3001.
#   DECTOVAR_ADMIN_PASSWORD=... qa/tools/clean_stack.sh <commit> <workdir> [--api-only] [--no-reset]
#   qa/tools/clean_stack.sh stop <workdir>
# Only processes this script started (their PIDs are kept in <workdir>/stack.pids) are ever stopped. If anything
# else holds 8001 or 3001, the script stops with an error and touches nothing.
set -eu
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
PY="$REPO/backend/.venv/bin/python"
stop() {  # $1 = workdir
  f="$1/stack.pids"; [ -f "$f" ] || return 0
  while read -r pid; do
    # npm start leaves next-server as a child: stop the children we started too
    for c in $(pgrep -P "$pid" 2>/dev/null || true); do kill "$c" 2>/dev/null || true; done
    kill "$pid" 2>/dev/null || true
  done <"$f"
  rm -f "$f"; sleep 2
}
check_free() {
  for port in "$@"; do
    if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
      echo "port $port is in use by a process this script did not start:" >&2
      lsof -nP -iTCP:$port -sTCP:LISTEN >&2; exit 3
    fi
  done
}
if [ "${1:-}" = stop ]; then stop "${2:?workdir}"; exit 0; fi
C="$1"; W="$2"; shift 2
API_ONLY=0; RESET=1
for a in "$@"; do case "$a" in --api-only) API_ONLY=1;; --no-reset) RESET=0;; esac; done
SHA=$(git -C "$REPO" rev-parse --short "$C")
D="$W/stack-$SHA"
stop "$W"
if [ "$API_ONLY" = 0 ]; then check_free 8001 3001; else check_free 8001; fi
if [ ! -d "$D/backend" ]; then
  mkdir -p "$D" && git -C "$REPO" archive "$SHA" backend frontend | tar -x -C "$D"
fi
if [ "$API_ONLY" = 0 ] && [ ! -d "$D/frontend/.next-qa" ]; then
  (cd "$D/frontend" && npm ci --prefer-offline --no-audit --no-fund >/dev/null 2>&1 &&
   NEXT_DIST_DIR=.next-qa NEXT_PUBLIC_WS_URL=ws://127.0.0.1:8001/api/v1/ws npm run build >"$W/build-$SHA.log" 2>&1) ||
   { echo "web build failed: $W/build-$SHA.log" >&2; exit 1; }
fi
[ "$RESET" = 1 ] && sh "$REPO/qa/e2e/reset_test_db.sh" "$D/backend" >/dev/null
cd "$D/backend"
DATABASE_URL=postgresql+asyncpg://127.0.0.1:5432/dectovar_test PORT=8001 DEMO_MODE=true \
  ALLOWED_ORIGINS=http://127.0.0.1:3001,http://localhost:3001 nohup "$PY" "$REPO/qa/tools/serve_export.py" "$D/backend" \
  </dev/null >"$W/api8001.log" 2>&1 &
echo $! >>"$W/stack.pids"
cd "$REPO"
if [ "$API_ONLY" = 0 ]; then
  cd "$D/frontend"
  NEXT_DIST_DIR=.next-qa PORT=3001 DECTOVAR_API_ORIGIN=http://127.0.0.1:8001 \
    NEXT_PUBLIC_WS_URL=ws://127.0.0.1:8001/api/v1/ws nohup npm run start </dev/null >"$W/web3001.log" 2>&1 &
  echo $! >>"$W/stack.pids"
  cd "$REPO"
fi
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:8001/api/v1/health && break; sleep 0.5; done
head -1 "$W/api8001.log" | grep -q "$D/backend" || { echo "API not serving the export" >&2; exit 1; }
if [ "$API_ONLY" = 0 ]; then for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:3001/login && break; sleep 0.5; done; fi
echo "stack $SHA up (api 8001$([ "$API_ONLY" = 0 ] && echo ', web 3001'))"

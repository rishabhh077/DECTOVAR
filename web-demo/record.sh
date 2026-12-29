#!/bin/sh
# Record the browser demo from a real run. Needs Docker, the backend image (docker compose build backend) and .env.
set -eu
cd "$(dirname "$0")/.."
compose() { docker compose -p dectovar-demorec -f docker-compose.yml -f web-demo/compose.record.yml "$@"; }
trap 'compose down >/dev/null 2>&1' EXIT
compose up -d --wait db backend
compose exec -T backend python -m dectovar.cli seed-demo
PW=$(openssl rand -hex 16)
compose exec -T -e DECTOVAR_ADMIN_PASSWORD="$PW" backend python -m dectovar.cli create-admin --email admin@example.test --name "Demo Admin"
DEMO_ADMIN_PASSWORD="$PW" "${PYTHON:-backend/.venv/bin/python}" web-demo/record.py --base http://localhost:8100

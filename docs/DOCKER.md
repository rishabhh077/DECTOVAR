# Docker deployment and testing guide

> **Status: not tested in Docker.** No image has been built and no container has been run, because Docker is not
> installed on the build machine. Use the [native setup](../backend/README.md) until the checklist below has passed.
> This guide will be reviewed once more against the release commit.

## What you get

| Container | What it runs | Reachable from |
|---|---|---|
| `db` | PostgreSQL 16, data in the `pgdata` volume | The other containers only |
| `backend` | The API, one worker; runs the migrations at start; files in the `dectovar_data` volume | `localhost:8000` |
| `frontend` | The web app; forwards `/api/*` to `backend` | `localhost:3000` |

The live capture sensor is not included. It needs root and the host's network interfaces, so run it natively.

## What has and has not been checked

Checked **without Docker** on 29 December 2026 (commit 53a524f, macOS, Apple M2). I laid the files out as the images
do and ran them with production settings:

- the web app's standalone build, started with `node server.js`;
- the API with `ENV=production`, Secure cookies and a random secret, on a new database;
- the ten-step journey through that web app, over the API and in the Brave browser, with no console errors.

**Only Docker can check** the image builds on Linux, the installs from npm and PyPI inside them, file ownership in the
volumes, start-up order and health checks, the container network, and data surviving a restart.

## 1. Install Docker (macOS)

This project uses Colima, which has no desktop app and needs less memory than Docker Desktop:

```bash
brew install colima docker docker-compose docker-buildx
colima start --cpu 2 --memory 3 --disk 40      # suits a Mac with 8 GB
docker context show                            # should print: colima
docker compose version && docker buildx version
docker run --rm hello-world
```

If `docker compose` is not found, follow the note Homebrew prints about `cliPluginsExtraDirs`. With 8 GB of memory,
close other heavy programs before building, and stop Colima (`colima stop`) when you are not using it. Images and build cache need several GB of disk.

## 2. Configure

Stop the native web app and API first: they use the same ports, 3000 and 8000. PostgreSQL can keep running.

From the repository root, copy the example only if you have no `.env` yet, because the command replaces the file:

```bash
cp -n .env.example .env
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('POSTGRES_PASSWORD=' + secrets.token_hex(24))"
```

Put both printed values in `.env`, and set `DEMO_MODE=true` if you want the demo account. Git ignores `.env`; never commit it.
`docker-compose.yml` sets the database address, `ENV=production` and the other container settings itself.

## 3. Build and start

```bash
docker compose config --quiet          # reports a missing setting
docker compose build
docker compose up -d
docker compose ps                      # wait until all three are healthy
docker compose exec backend python -m dectovar.cli create-admin --email admin@example.test --name Admin
docker compose exec backend python -m dectovar.cli seed-demo      # optional: demo account and three demo runs
```

Open **http://localhost:3000** in Chrome, Brave or Edge. Safari does not keep the sign-in cookies over plain http.

## 4. Test checklist

Docker deployment counts as tested only when every row has passed. Record the commit, date and machine.

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | `git clone` into a new folder, then steps 2 and 3 | Both images build | |
| 2 | "transferring context" in the frontend build output | A few MB; hundreds of MB means `node_modules` was copied | |
| 3 | `docker compose ps` | Three healthy containers | |
| 4 | `curl http://localhost:3000/api/v1/health` | `"status":"ok","database":true` | |
| 5 | `docker compose exec backend id -u` and the same for `frontend` | `10001`, not `0` | |
| 6 | `python3 scripts/checkpoint.py --base http://localhost:3000` (needs the demo account) | Ten steps and clean-up pass | |
| 7 | The ten steps in [DEMO.md](DEMO.md), in the browser | "Live feed" is connected; no console errors | |
| 8 | AI Analysis page | Rule results and detection limits are shown | |
| 9 | `docker compose restart`, then sign in again | Earlier alerts and reports are still there | |
| 10 | `docker compose down`, then `docker compose up -d` | The same data is still there | |
| 11 | `docker compose port db 5432` | No published port | |
| 12 | From another device on your network, open port 3000 and port 8000 of this computer | Both refused | |
| 13 | `docker compose logs backend` | No tracebacks, passwords or keys | |

## 5. Everyday use

| Task | Command |
|---|---|
| Follow the logs | `docker compose logs -f backend frontend` |
| Update after pulling new code | `docker compose up -d --build` |
| Back up the database | `docker compose exec -T db pg_dump -U dectovar dectovar > dectovar-backup.sql` |
| Download the threat lists | `docker compose exec backend python -m dectovar.cli sync-intel` |
| Stop, keep the data | `docker compose down`, then `colima stop` |
| Start again | `colima start`, then `docker compose up -d` |

**Never add `-v` to `docker compose down`.** It deletes the database and every report in it.

## 6. If something goes wrong

| What you see | Likely cause |
|---|---|
| `set SECRET_KEY in .env` | `.env` is missing or the value is empty |
| `port is already allocated` | The native web app or API is still running |
| `password authentication failed` | `POSTGRES_PASSWORD` changed after the first start. The database keeps the first one; restore the old value |
| `Pool overlaps with other one` | Another Docker network uses 172.28.0.0/24. Change the subnet, both fixed addresses and `TRUSTED_PROXIES` together |
| Sign-in works, then you are signed out at once | Safari over http, or an address other than localhost |
| "Live feed" never connects | `NEXT_PUBLIC_WS_URL` differs between the build argument and the runtime setting, or the page's address is not in `ALLOWED_ORIGINS` |
| AI Analysis shows no measurements | `.env` sets `RULE_EVALUATION_PATH`, `DETECTION_LIMITS_PATH` or `MODEL_EVALUATION_PATH` to a folder on your computer, which the container cannot see. Comment those lines out |
| The web app build stops while fetching fonts | The build downloads the fonts from Google Fonts and needs internet access |

## 7. Before putting it on a server

This setup is for one computer. A shared server also needs HTTPS in front, a `wss://` address (rebuild the web app),
the public address in `ALLOWED_ORIGINS`, `DEMO_MODE=false`, and regular backups. None of that has been tested.

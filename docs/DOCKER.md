# Docker deployment and testing guide

> **Status: tested on 30 December 2026** on an Apple M2 Mac with 8 GB of memory: Colima 0.10.3, Docker 29.10.2 (engine
> 29.5.2), Compose 5.8.1, Buildx 0.39.1. The [checklist](#4-test-checklist) has the result of every check. ARMIN
> repeated the deployment from a clean clone and also tested admin creation, capture import, approvals and connection security. Docker is
> optional: the [native setup](../backend/README.md) works without it.

## What you get

| Container | What it runs | Reachable from |
|---|---|---|
| `db` | PostgreSQL 16, data in the `pgdata` volume | The other containers only |
| `backend` | The API, one worker; runs the migrations at start; files in the `dectovar_data` volume | `localhost:8000` |
| `frontend` | The web app; forwards `/api/*` to `backend` | `localhost:3000` |

The live capture sensor is not included. It needs root and the host's network interfaces, so run it natively.

## What has not been tested

Linux and Windows hosts, Docker Desktop, Intel Macs, HTTPS, more than one user at a time, threat list downloads from inside
the container, and training the model in the container.

## 1. Install Docker (macOS)

This project uses Colima, which has no desktop app and needs less memory than Docker Desktop:

```bash
brew install colima docker docker-compose docker-buildx

# Lets Docker find Compose and Buildx. If ~/.docker/config.json already exists, add the setting to it by hand instead.
mkdir -p ~/.docker
[ -e ~/.docker/config.json ] || echo '{ "cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins"] }' > ~/.docker/config.json
```

From the repository root, start Colima. These limits suit a Mac with 8 GB. The virtual machine can read this folder and
nothing else on your Mac, and your SSH settings are left alone:

```bash
colima start --cpus 2 --memory 3 --disk 40 --mount "$PWD" --ssh-config=false
docker context show                            # should print: colima
docker compose version && docker buildx version
docker run --rm hello-world
```

Colima remembers these settings, so later a plain `colima start` is enough.

**Recommended: close port 53.** Colima forwards its DNS helper to port 53 of the Mac, on every network interface. It
refused connections from other addresses in our test, but nothing here needs it. Save this as
`~/.colima/_lima/_config/override.yaml`, then run `colima stop` and `colima start`:

```yaml
portForwards:
- { guestIP: "127.0.0.1", guestPort: 53, proto: any, ignore: true }
- { guestIP: "::1", guestPort: 53, proto: any, ignore: true }
- { guestIP: "0.0.0.0", guestIPMustBeZero: false, guestPort: 53, proto: any, ignore: true }
```

If `docker compose` is not found, check `~/.docker/config.json`. With 8 GB of memory,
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

Results from 30 December 2026. After changing the Docker files, run the list again.

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | `git clone` into a new folder, then steps 2 and 3 | Both images build | Pass: 59 s without cache |
| 2 | "transferring context" in the frontend build output | A few MB; hundreds of MB means `node_modules` was copied | Pass: 2.5 MB |
| 3 | `docker compose ps` | Three healthy containers | Pass, 35 s to healthy |
| 4 | `curl http://localhost:3000/api/v1/health` | `"status":"ok","database":true` | Pass |
| 5 | `docker compose exec backend id -u` and the same for `frontend` | `10001`, not `0` | Pass, both 10001 |
| 6 | `python3 scripts/checkpoint.py --base http://localhost:3000` (needs the demo account) | Ten steps and clean-up pass | Pass |
| 7 | The ten steps in [DEMO.md](DEMO.md), in the browser | "Live feed" is connected; no console errors | Pass in Brave, no console errors; about 800 live messages in one run |
| 8 | AI Analysis page | Rule results and detection limits are shown | Pass |
| 9 | `docker compose restart`, then sign in again | Earlier alerts and reports are still there | Pass: same number of users, runs, events, alerts, incidents and reports |
| 10 | `docker compose down`, then `docker compose up -d` | The same data is still there | Pass; also after `colima stop` and `colima start` |
| 11 | `docker compose port db 5432` | No published port | Pass: none |
| 12 | From another device on your network, open port 3000 and port 8000 of this computer | Both refused | Pass in part: refused on this Mac's network address; not tried from a second device |
| 13 | `docker compose logs backend` | No tracebacks, passwords or keys | Pass |

## 5. Everyday use

| Task | Command |
|---|---|
| Follow the logs | `docker compose logs -f backend frontend` |
| Update after pulling new code | `docker compose up -d --build` |
| Back up the database | `docker compose exec -T db pg_dump -U dectovar dectovar > dectovar-backup.sql` |
| Download the threat lists | `docker compose exec backend python -m dectovar.cli sync-intel` |
| Stop, keep the data | `docker compose down`, then `colima stop` |
| Start again | `colima start`, then `docker compose up -d`. After a plain `colima stop` the containers come back by themselves |

**Never add `-v` to `docker compose down`.** It deletes the database and every report in it.

### Put a trained model into the containers

Train it natively first ([ML.md](ML.md)), then copy the three files into the data volume and restart the API:

```bash
docker compose exec -T backend mkdir -p /app/data/models
for f in phantom.joblib evaluation.json training.json; do
  docker compose exec -T backend sh -c "cat > /app/data/models/$f" < backend/data/models/$f
done
docker compose restart backend
```

## 6. If something goes wrong

| What you see | Likely cause |
|---|---|
| `set SECRET_KEY in .env` | `.env` is missing or the value is empty |
| AI Analysis shows no measurements, on Colima | The repository is outside the folder given to `--mount`, so the container sees empty folders |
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

The sign-in limit also needs attention there. The API sees every browser as the web container, so about 20 failed sign-ins by
anyone block sign-in through the web app for everyone, for up to 15 minutes. That is acceptable on one computer, but not on
a shared server ([decision 11](DECISIONS.md)).

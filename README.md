# DECTOVAR

**Turning network activity into actionable cyber intelligence.**

DECTOVAR is a defensive security platform. It takes in network flows and sign-in events, detects attacks in them,
groups related alerts into incidents, and guides an analyst from the first alert to a finished report.

Three ideas shape it:

- **Every alert shows its evidence.** You see what was measured, the threshold that applied, and how the risk score adds up.
- **Simulated data is never passed off as real.** Every event, alert, incident and report carries its origin
  (`live`, `replay` or `simulation`), on screen and in every download.
- **People act, DECTOVAR records.** It recommends and tracks response actions. It contains no code that changes a network.

**[Try the recorded demo in your browser](https://rishabhh077.github.io/DECTOVAR/demo/)**: nothing to install. It plays back one real run on
simulated traffic. To run the real engine, use the [Quick start](#quick-start).

> **Status: ready to demonstrate on one computer.** See [Status](#status) and [Known limitations](#known-limitations).

![The Command Centre during a simulated attack: posture score, open alerts and the simulation stamp](docs/images/command-centre.jpg)

## What it does

| Module | Job |
|---|---|
| **GHOST** | Takes in flows and sign-in events, tracks hosts, draws the network map |
| **ARES** | Detects scans, password guessing, account compromise, large uploads and suspicious ports with explainable rules |
| **PHANTOM** | Scores unusual flows with an Isolation Forest (you train it yourself, see below) |
| **CIPHER** | Checks addresses against public threat lists, and says "unavailable" when it cannot check |
| **TITAN** | Incidents, investigation timeline, response actions with approval |
| **ORACLE** | Dashboard figures, rule performance, reports as PDF, CSV and JSON |
| **LEVI** | Removes duplicate alerts, scores risk and links related alerts into one incident |

## See it

All screenshots show a built-in simulated attack, which is why each one carries the "Simulation" stamp.

| | |
|---|---|
| ![Alert page with observed values against thresholds and the risk factors](docs/images/evidence.jpg) | ![Incident page with six alerts grouped into one incident](docs/images/investigation.jpg) |
| **Evidence:** what was measured, against which threshold | **Investigation:** six alerts, one incident, and the reason they belong together |

![Network map with the attacker's links drawn in the colour of their severity](docs/images/topology.jpg)

**Network map:** the links that raised alerts stand out by severity.

## Quick start

Just want to look? Open the [recorded demo](https://rishabhh077.github.io/DECTOVAR/demo/). It needs no installation, and the
[demo notes](web-demo/README.md) say what is recorded and what is not.

The steps below run the full DECTOVAR on your own computer with Docker. The first start takes a few minutes.

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and [Git](https://git-scm.com/downloads), and start
   Docker.
2. Download the project. On Windows, use Git Bash, which comes with Git.

   ```sh
   git clone https://github.com/rishabhh077/DECTOVAR.git
   cd DECTOVAR
   ```

3. Create the settings file with random passwords. An existing file is left alone.

   ```sh
   [ -f .env ] || printf "SECRET_KEY=%s\nPOSTGRES_PASSWORD=%s\nDEMO_MODE=true\n" "$(openssl rand -hex 32)" "$(openssl rand -hex 24)" > .env
   ```

4. Start the app and load the demo.

   ```sh
   docker compose up -d --build --wait
   docker compose exec backend python -m dectovar.cli seed-demo
   ```

5. Open <http://localhost:3000> in Chrome, Edge or Brave (not Safari), choose **Open the interactive demo**, and choose it again
   on the sign-in page. Then follow the [ten-step demo](docs/DEMO.md), which takes about five minutes.

Stop it with `docker compose down` and start it again with `docker compose up -d`. Your data is kept; adding `-v` to `down` would
delete it. Ports 3000 and 8000 must be free.

These steps were tested from a fresh clone on an Apple M2 Mac, with Colima instead of Docker Desktop. Windows and Linux have not
been tested. [docs/DOCKER.md](docs/DOCKER.md) covers Colima, admin accounts, backups and common errors.

### Without Docker

You need macOS or Linux, Python 3.12, PostgreSQL 16 and Node.js 20.9 or newer. These steps were followed literally from a fresh
clone on macOS. Linux has not been tested.

```sh
# API
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -c constraints.txt -e '.[dev]'   # the exact versions we tested
createdb dectovar
cp -n ../.env.example ../.env       # then set DEMO_MODE=true in ../.env for the demo account
.venv/bin/python -m dectovar.cli migrate
.venv/bin/python -m dectovar.cli seed-demo
.venv/bin/python -m dectovar.serve  # http://127.0.0.1:8000, leave it running
```

```sh
# Web app, in a second terminal
cd frontend
cp .env.example .env.local
npm ci
npm run dev                         # http://127.0.0.1:3000
```

Open <http://127.0.0.1:3000> and continue as in step 5 above.

`npm ci` may print a warning about `fsevents` install scripts; it is harmless. Changing the ports takes four settings in two
files. [backend/README.md](backend/README.md) lists them, along with admin accounts and what each error message means.

## How well does it detect?

Measured on **synthetic traffic**, end to end through the API, on data the rules were not tuned on
(30 attacks and 46 harmless cases):

| Precision | Recall | F1 | False positive rate | False negative rate |
|---|---|---|---|---|
| 0.909 | 1.000 | 0.952 | 0.065 | 0.000 |

All 30 attacks were found. The 3 false alarms were large but harmless backups reported as data theft.

**Read these figures with care.** The tuning and test data come from the same generator, so they show that detection is
consistent, not that it catches attacks nobody planned for. Real networks are harder. What the default rules miss:

| Attack | Not reliably detected | Detected from |
|---|---|---|
| SSH password guessing | 1 guess per minute | 2 per minute |
| Port scan of one host (100 ports) | 1 port every 2 minutes | 1 port per minute |
| Sweep across many hosts | 5 hosts per minute | 10 hosts per minute |
| Data theft within 30 minutes | 100 MB | 250 MB |
| 2 GB of data theft, spread out | over 8 hours | over 4 hours |

The full table is in [docs/qa/DETECTION_LIMITS.md](docs/qa/DETECTION_LIMITS.md), and the raw results are in `qa/eval/results/rules.json`.

**Speed.** In that test, half of the alerts reached the client within 105 ms and 95% within 226 ms. This was
measured by a client during a full-speed replay on a shared laptop, so it varies from run to run. In a separate load test on
the same laptop (Apple M2, 8 GB), the API took in about 6,700 network flows a second, and half of the alerts arrived within
246 ms while that load was running. That is the middle one of three runs. All these
figures are without the model installed. With it, every flow is also scored: half of the alerts arrived within 134 ms and 95%
within 234 ms.

**Machine learning.** PHANTOM was trained and tested on UNSW-NB15, a public research dataset. On its 82,332 test records it
caught 21.5% of the attacks and wrongly flagged 1.8% of the normal traffic. It did well on DoS (73%), Backdoor (90%) and
Analysis (91%) attacks, and badly on most others.

- **It does not carry over to DECTOVAR's own traffic.** On our synthetic test traffic it flagged 80% of the harmless flows
  and only 41% of the attack flows. So the app shows its scores, but its alert rule is **off by default**. The rules above
  do the detecting, and their results are the same with or without the model.
- **The files were unofficial copies,** because the official site was offline. They are identical in several independent places
  and have the published record counts, but have not been compared with the originals yet.
- **The model is not in this repository,** and neither is the dataset. Until you train it, a fresh copy says "not trained".

[docs/ML.md](docs/ML.md) has the method, the full results and the training steps.

## Security

- Passwords are hashed with Argon2id. Sessions use short-lived httpOnly cookies, and refresh tokens change on every use.
- There are three roles: viewer, analyst and admin. The API enforces them, not just the screens.
- Disruptive actions need approval from an admin other than the person who asked.
- Sign-in attempts are limited, inputs are validated, and important changes go to an audit log.
- Internal addresses are never sent to outside services.
- Spreadsheet formulas are neutralised in CSV downloads.

Only monitor networks you are authorised to monitor.

## Known limitations

- **One API process.** Detection keeps its recent history in memory, so the API runs as a single worker. More would need a message broker.
- **Restarting loses recent detection history.** An attack in progress during a restart may need to cross its threshold again.
- **Late events can shift details.** When events arrive out of order, the same alerts are raised, but the start time or event
  count of a few can differ slightly (3 of 43 in our test).
- **Old data is not removed automatically.** Events and alerts stay until you delete them; there is no retention setting yet.
- **Shared sign-in limit.** Without a reverse proxy, all browsers count as one address: 20 failed sign-ins within
  15 minutes block web sign-in for everyone until the window passes. A real deployment needs a proxy that passes on the client's address.
- **Live capture is untested.** It needs root. Importing a capture file is tested from end to end.
- **Zeek logs** were tested on hand-written samples only, not on output from Zeek itself.
- **Docker is tested on one Mac only.** It ran with Colima on an Apple M2; Linux, Windows and Docker Desktop are untested.
- **One known library issue.** Pillow 13.0.0, which the PDF library needs, has CVE-2026-137940 and no fixed version yet.
  DECTOVAR never uses the affected function and accepts no images.
- **Encrypted traffic is not inspected.** Detection uses flow details (who, when, how much), not packet contents.

## Future improvements

In the order we would do them:

1. Compare the PHANTOM dataset with the official files, and teach the model what is normal on the network it watches.
2. Test on recorded traffic from a real, authorised lab network, not only on generated traffic.
3. Test the Docker setup on Linux and behind HTTPS.
4. Test live capture, and import output from Zeek itself.
5. Delete old events automatically after a period you choose.
6. Reduce false alarms on large backups, for example by learning each host's usual upload volume.
7. Keep detection history outside the API process, so it survives a restart and more than one worker can run.
8. Merge late events into an alert that has already fired.

## Status

| Area | State |
|---|---|
| All ten app pages and the landing page | Working and tested |
| Sign-in, roles, ingest, rule detection, incidents, approvals, live updates, reports | Working and tested |
| Threat lists (Spamhaus DROP, Feodo Tracker) | Working with real downloads |
| AbuseIPDB lookups | Built, but never tried with a real key |
| Capture file import | Working and tested |
| PHANTOM machine learning model | Trained and measured; scores only, alerts off by default |
| Live capture | Built, untested (needs root) |
| Docker deployment | Working and tested on one Mac with Colima |

The full test record, including everything that was **not** tested, is in
[docs/qa/RELEASE_READINESS.md](docs/qa/RELEASE_READINESS.md).

## Tests

Run each block from the repository root. The last one needs the app to be running with the demo account.

```sh
createdb dectovar_test                    # once; "already exists" is fine
(cd backend && .venv/bin/pytest -q)       # engine and API
```

```sh
(cd frontend && npm test && npm run typecheck && npm run lint)    # web app
```

```sh
python3 scripts/checkpoint.py --base http://127.0.0.1:3000        # the ten-step journey
```

`qa/` holds an independent test suite: role checks on every route, the detection evaluation and browser tests.
See [docs/qa/TEST_STRATEGY.md](docs/qa/TEST_STRATEGY.md).

## Documentation

| Document | What is in it |
|---|---|
| [docs/DEMO.md](docs/DEMO.md) | A guided walk through the product |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the parts fit together |
| [docs/CONTRACT.md](docs/CONTRACT.md) | The API and WebSocket interface |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Why it was built this way |
| [docs/API.md](docs/API.md) | Using the API, retries and command-line tools |
| [docs/DATABASE.md](docs/DATABASE.md) | Tables, migrations and what deleting a run removes |
| [docs/DETECTION.md](docs/DETECTION.md) | Every rule, its threshold, risk scoring and threat lists |
| [docs/ML.md](docs/ML.md) | How PHANTOM is trained and how to read its results |
| [docs/DOCKER.md](docs/DOCKER.md) | Docker setup, test results and everyday commands |
| [backend/README.md](backend/README.md) | Setup, sensor and troubleshooting |
| [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) | The final acceptance list, with what is still open |
| [docs/qa/RELEASE_READINESS.md](docs/qa/RELEASE_READINESS.md) | Final test report |
| [docs/qa/SECURITY.md](docs/qa/SECURITY.md) | Security assessment: what was tested, found and not tested |
| [docs/qa/](https://github.com/rishabhh077/DECTOVAR/tree/main/docs/qa) | Test strategy, results and detection limits |

**Built with:** Next.js, React, TypeScript, Tailwind CSS, Motion, Recharts, React Flow, FastAPI, SQLAlchemy, PostgreSQL,
scikit-learn, Scapy.

**Data credits:** the Spamhaus DROP list is © The Spamhaus Project. The Feodo Tracker list comes from abuse.ch (CC0).
Neither is included here; each installation downloads its own copy when an admin asks for it.

## Licence

DECTOVAR's own code is under the [MIT licence](LICENSE). The threat lists and the UNSW-NB15 dataset are not part of this
repository and have their own terms.

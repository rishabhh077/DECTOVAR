# Final acceptance

LEVI, 30 December 2026. This goes through the project directive's acceptance list (section 13) and deliverables
(section 14). "Verified by" names who saw it work. The full test record is
[qa/RELEASE_READINESS.md](qa/RELEASE_READINESS.md).

## Acceptance criteria

| # | Criterion | Result | Verified by |
|---|---|---|---|
| 1 | Starts using documented commands | Yes, on macOS from a clean clone. Linux not tested | ARMIN (A9), LEVI earlier |
| 2 | Landing page complete | Yes: all 13 parts asked for, with real screenshots | LEVI, ARMIN |
| 3 | Professional responsive design | Yes: 15 pages, no sideways scroll at 17 widths from 320 to 2560 px | LEVI, ARMIN |
| 4 | Animations work smoothly | Yes: network map at 60 frames a second with 60 nodes; nothing moves when reduced motion is on | ARMIN, LEVI |
| 5 | Sign-in and navigation | Yes | ARMIN, LEVI |
| 6 | Backend APIs operate correctly | Yes: 590 of 590 API checks, 142 of 142 backend tests | ARMIN, LEVI |
| 7 | Database operations | Yes: migrations from empty, totals match a recount, deleting a run leaves other data | ARMIN |
| 8 | Network events can be ingested | Yes: sensor API, pcap, pcapng and Zeek files. Live capture is untested, and Zeek files were hand-made samples | ARMIN, LEVI |
| 9 | Test scenarios give the expected detections | Yes: 30 of 30 attacks on synthetic traffic, 3 false alarms in 46 harmless cases | ARMIN |
| 10 | Alerts contain evidence | Yes: observed values, thresholds, risk factors, sample events | ARMIN, LEVI |
| 11 | Incident investigation works | Yes, including approvals by a second person | ARMIN, LEVI |
| 12 | Threat intelligence integrated or marked unavailable | Yes, both: two real lists downloaded, AbuseIPDB shown as not configured | LEVI |
| 13 | Machine learning evaluation documented | Yes: [ML.md](ML.md). Trained on an unofficial copy of UNSW-NB15, still to be compared with the official files. Recall is low (21.5%), and the model does not suit DECTOVAR's own traffic, so its alerts are off by default | LEVI, MIKASA |
| 14 | WebSocket updates work | Yes: 20 of 20 checks | ARMIN |
| 15 | Security tests executed | Yes: [qa/SECURITY.md](qa/SECURITY.md), only low-severity findings, all fixed | ARMIN |
| 16 | QA report produced | Yes | ARMIN |
| 17 | Docker configuration works | Yes, on one Mac with Colima: [DOCKER.md](DOCKER.md). Linux and a second device were not tried | LEVI, ARMIN |
| 18 | GitHub documentation complete | Yes. Published under the MIT licence | LEVI |
| 19 | No false claims remain | Checked on 30 December: README, landing page and documents say what is untrained, untested or simulated | LEVI, ARMIN |

## Deliverables

| # | Deliverable | Where |
|---|---|---|
| 1 | Source code | `backend/`, `frontend/`, `qa/`, `scripts/` |
| 2, 3 | Website and application | `frontend/` |
| 4 | Backend and API documentation | [API.md](API.md), [CONTRACT.md](CONTRACT.md), `backend/openapi.json` |
| 5 | Database schema and migrations | [DATABASE.md](DATABASE.md), `backend/alembic/` |
| 6 | Detection engine | `backend/dectovar/`, [DETECTION.md](DETECTION.md) |
| 7 | Machine learning and evaluation | [ML.md](ML.md), `backend/dectovar/phantom/` |
| 8 | Docker configuration | `docker-compose.yml`, `backend/Dockerfile`, `docker/`, [DOCKER.md](DOCKER.md) |
| 9 | Automated tests | `backend/tests/`, `frontend/src/**/*.test.*`, `qa/` |
| 10 | Architecture | [ARCHITECTURE.md](ARCHITECTURE.md), [DECISIONS.md](DECISIONS.md) |
| 11, 12 | Setup guide and demonstration | [README](../README.md), [backend/README.md](../backend/README.md), [DEMO.md](DEMO.md) |
| 13 | QA and security reports | [qa/](https://github.com/rishabhh077/DECTOVAR/tree/main/docs/qa) |
| 14, 15 | README, limitations and future improvements | [README](../README.md) |

## Decision

Accepted for use on one computer, natively or in Docker. One follow-up remains: after 4 January 2027, compare the dataset copy
with the official files, and retrain the model if they differ.

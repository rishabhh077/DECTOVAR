# MIKASA: Engine and API

Read `docs/TEAM.md`, `docs/ARCHITECTURE.md`, `docs/CONTRACT.md`, `docs/DECISIONS.md`, then take M1–M15 on the board.

**Order matters.** M1 then M2 first: EREN and ARMIN are blocked on the schema. Message both when
`/api/v1/openapi.json` is complete. Then M3, M5, M4, M7, M6, M8, M9, M10, and after that the P2 rows.

Stack: Python 3.12 in `backend/.venv`, FastAPI, Pydantic v2, SQLAlchemy 2 async with asyncpg, Alembic,
scikit-learn, Scapy, pytest, ruff. PostgreSQL 16 already runs on 127.0.0.1:5432 and the local OS user can create
databases: create `dectovar` and `dectovar_test`. Do not touch `jarvis`.

Points that are easy to get wrong:
- Rules use event time with bounded memory: evict idle keys and cap tracked sources, or a spoofed-source flood exhausts memory.
- A vertical scan counts distinct ports per source and destination pair. A busy client reusing one port must not trigger it.
- `brute_force.success` means a success from a source that already crossed the failure threshold. It should outrank the plain rule.
- Allowlists apply per rule. Thresholds are copied into the evidence when the alert fires.
- Ingest must not wait on WebSocket clients or on external intelligence.
- Passwords use Argon2id. Refresh and sensor keys are stored hashed. Startup must refuse a default secret outside development.
- Keyless feeds: check each feed's current URL and terms before using it. AbuseIPDB is optional and off without a key.
- UNSW-NB15: use only features our flows have. Fit on normal rows of the training split, choose the threshold on a validation part
  of that split, and touch the test split once. Record the source URL and checksum. If you cannot get the dataset, say so and leave
  `evaluation` null. The dataset stays out of git.
- The API serves ARMIN's rule evaluation from `qa/eval/results/rules.json` (path configurable) and returns null if it is absent.
- Live capture needs root. Build it, document the command for the user, test the pcap path, and mark live capture as untested.

Also provide: `python -m dectovar.cli create-admin`, `seed-demo`, `sync-intel`; `.env.example`; `docs/{API,DATABASE,DETECTION,ML}.md`.
Report to LEVI after M2, after M7, after M10, and at the end.

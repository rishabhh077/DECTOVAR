"""A5 end-to-end detection evaluation: labelled events → /ingest → /alerts → Evaluation.

    cd qa && .venv/bin/python -m eval.e2e --data scenarios/out/tuning --split tuning
    cd qa && .venv/bin/python -m eval.e2e --data scenarios/out/heldout --split heldout --publish

- A fresh sensor per run, so engine context (contract C1: sensor_id when live) starts empty.
- Timestamps are shifted so the last event is 60 s before the run starts (the past is accepted).
- Batches of at most 1000, split only where `ts` changes, so the server's in-batch order (ts, flows
  before auth) equals the global order the offline engine uses.
- Alerts are those created after the run started; the run refuses to start if another QA run's
  alerts could be mixed in (any alert created in the last 5 minutes).
- `--publish` is allowed only for the held-out seed and writes results/rules.json (contract
  RULE_EVALUATION_PATH). Every other run writes results/e2e-<split>.json.
Writes results/e2e-<split>-alerts.json with every alert, for the C6 equivalence check.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

QA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(QA))

from scenarios.generate import HELDOUT_SEED  # noqa: E402
from scenarios.matching import evaluation, parse_ts, score  # noqa: E402
from scenarios.model import iso  # noqa: E402

API = os.environ.get("DECTOVAR_QA_API", "http://127.0.0.1:8001/api/v1")
if not API.startswith(("http://127.0.0.1:8001/", "http://127.0.0.1:3001/")):
    sys.exit(f"refusing {API}: ARMIN evaluates only on 127.0.0.1:8001 or :3001")
RESULTS = QA / "eval" / "results"


def batches(rows: list[dict[str, Any]], size: int = 1000) -> list[list[dict[str, Any]]]:
    out: list[list[dict[str, Any]]] = []
    cur: list[dict[str, Any]] = []
    for i, r in enumerate(rows):
        cur.append(r)
        nxt = rows[i + 1]["event"]["ts"] if i + 1 < len(rows) else None
        if len(cur) >= size - 50 and nxt != r["event"]["ts"]:
            out.append(cur)
            cur = []
        if len(cur) >= size:
            raise RuntimeError("more than 1000 events share one timestamp run; cannot batch safely")
    if cur:
        out.append(cur)
    return out


def admin_client() -> httpx.Client:
    email, pw = os.environ["DECTOVAR_QA_ADMIN_EMAIL"], os.environ["DECTOVAR_QA_ADMIN_PASSWORD"]
    r = httpx.post(f"{API}/auth/token", data={"username": email, "password": pw}, timeout=30)
    r.raise_for_status()
    return httpx.Client(base_url=API, headers={"Authorization": f"Bearer {r.json()['access_token']}"}, timeout=60)


def all_alerts(c: httpx.Client, since: datetime) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    while True:
        r = c.get("/alerts", params={"origin": "live", "sort": "created_at", "order": "asc",
                                     "limit": 200, "offset": len(out)})
        if r.status_code == 501:
            sys.exit("GET /alerts is not built yet (501); nothing to score")
        r.raise_for_status()
        page = r.json()
        out += page["items"]
        if not page["items"] or len(out) >= page["total"]:
            break
    return [a for a in out if parse_ts(a["created_at"]) >= since]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--split", required=True)
    p.add_argument("--publish", action="store_true")
    a = p.parse_args()
    labels = json.loads((a.data / "labels.json").read_text())
    seed = labels["meta"]["seed"]
    if a.publish and seed != HELDOUT_SEED:
        sys.exit("refusing to publish: only the held-out seed is published")
    rows = [json.loads(line) for line in (a.data / "events.jsonl").read_text().splitlines()]

    c = admin_client()
    started = datetime.now(UTC)
    recent = all_alerts(c, started - timedelta(minutes=5))
    if recent:
        sys.exit(f"refusing: {len(recent)} alerts created in the last 5 minutes could mix into this run")
    shift = (started - timedelta(seconds=60)) - parse_ts(labels["meta"]["end"])
    shift = timedelta(seconds=round(shift.total_seconds()))  # whole seconds keep ms timestamps exact
    sensor = c.post("/sensors", json={"name": f"qa-eval-{a.split}-{uuid.uuid4().hex[:6]}"}).json()
    key = sensor["key"]

    t0, accepted, rejected = time.perf_counter(), 0, 0
    for b in batches(rows):
        body: dict[str, list[dict[str, Any]]] = {"flows": [], "auth_events": []}
        for r in b:
            ev = dict(r["event"])
            ev["ts"] = iso(parse_ts(ev["ts"]) + shift)
            body["flows" if r["kind"] == "flow" else "auth_events"].append(ev)
        resp = httpx.post(f"{API}/ingest", json=body, headers={"X-Sensor-Key": key}, timeout=120)
        resp.raise_for_status()
        accepted += resp.json()["accepted"]
        rejected += len(resp.json()["rejected"])
    ingest_s = time.perf_counter() - t0
    if rejected:
        sys.exit(f"{rejected} events rejected by /ingest; the dataset or the API is wrong")

    prev, stable = -1, 0  # alerts are created in the pipeline; wait until the count is stable
    while stable < 3:
        time.sleep(1)
        n = len(all_alerts(c, started))
        stable = stable + 1 if n == prev else 0
        prev = n
    alerts = all_alerts(c, started)
    c.delete(f"/sensors/{sensor['id']}")

    s = score(labels, alerts, shift=shift)
    ev = evaluation(labels, s, split=a.split + (" (end to end)" if not a.publish else ""),
                    evaluated_at=datetime.now(UTC))
    ev["limitations"].append(
        f"End to end through /ingest on this machine: {accepted} events in {ingest_s:.1f} s, "
        f"one API worker, database dectovar_test."
    )
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / ("rules.json" if a.publish else f"e2e-{a.split}.json")
    out.write_text(json.dumps(ev, indent=2) + "\n")
    shifted = [{**x, "_shift_s": shift.total_seconds()} for x in alerts]
    (RESULTS / f"e2e-{a.split}-alerts.json").write_text(json.dumps(shifted, indent=1) + "\n")
    print(json.dumps({k: ev[k] for k in ("precision", "recall", "f1", "false_positive_rate", "confusion",
                                         "latency_ms")}))
    print(f"wrote {out.relative_to(QA)}; {len(alerts)} alerts; ingest {accepted} events in {ingest_s:.1f} s")


if __name__ == "__main__":
    main()

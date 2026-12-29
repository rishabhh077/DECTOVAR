"""A5 end-to-end detection evaluation: labelled events → /ingest → /alerts → Evaluation.

    cd qa && .venv/bin/python -m eval.e2e --data scenarios/out/tuning --split tuning
    cd qa && .venv/bin/python -m eval.e2e --data scenarios/out/heldout --split heldout --publish

- A fresh sensor per run, so engine context (contract C1: sensor_id when live) starts empty.
- Timestamps are shifted so the last event is 60 s before the run starts (the past is accepted).
- Batches of at most 1000, split only where `ts` changes, so the server's in-batch order (ts, flows
  before auth) equals the global order the offline engine uses.
- Alerts are those created after the run started. Earlier runs cannot absorb new events, since the
  fresh sensor gives a fresh engine context (C1); the run refuses to start only while live alerts are
  still being created (any in the last 30 s), i.e. while another ingest is in progress.
- `--publish` is allowed only for the held-out seed and writes results/rules.json (contract
  RULE_EVALUATION_PATH). Every other run writes results/e2e-<split>.json.
Writes results/e2e-<split>-alerts.json with every alert, for the C6 equivalence check.

Detection latency (contract v1.3) is measured here, by the client: a WebSocket listener records when
each `alert.created` arrives; the alert's `last_seen` at creation is the triggering event's time, which
identifies the batch that carried it; latency = arrival − that batch's send time.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from websockets.sync.client import connect as ws_connect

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


class AlertListener(threading.Thread):
    """Reads the socket continuously (a slow reader is closed with 4408), answers pings, and records the
    arrival time of every alert.created."""

    def __init__(self, c: httpx.Client) -> None:
        super().__init__(daemon=True)
        ticket = c.post("/auth/ws-ticket").json()["ticket"]
        self._cm = ws_connect(API.replace("http://", "ws://") + f"/ws?ticket={ticket}", open_timeout=10)
        self.ws = self._cm.__enter__()
        self.created: dict[str, tuple[str, float]] = {}  # alert id -> (last_seen, arrival epoch s)
        self.last_seq = 0
        self.gaps = 0
        self.stop = threading.Event()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                msg = json.loads(self.ws.recv(timeout=1))
            except TimeoutError:
                continue
            except Exception:
                return
            now = time.time()
            if msg["seq"] != self.last_seq + 1:
                self.gaps += 1
            self.last_seq = msg["seq"]
            if msg["type"] == "ping":
                self.ws.send(json.dumps({"type": "pong"}))
            elif msg["type"] == "alert.created":
                self.created.setdefault(msg["data"]["id"], (msg["data"]["last_seen"], now))

    def close(self) -> None:
        self.stop.set()
        self._cm.__exit__(None, None, None)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--split", required=True)
    p.add_argument("--publish", action="store_true")
    p.add_argument("--backend-commit", required=True,
                   help="commit the API process was started from (the API reports only its version)")
    a = p.parse_args()
    labels = json.loads((a.data / "labels.json").read_text())
    seed = labels["meta"]["seed"]
    if a.publish and seed != HELDOUT_SEED:
        sys.exit("refusing to publish: only the held-out seed is published")
    rows = [json.loads(line) for line in (a.data / "events.jsonl").read_text().splitlines()]

    c = admin_client()
    started = datetime.now(UTC)
    recent = all_alerts(c, started - timedelta(seconds=30))
    if recent:
        sys.exit(f"refusing: {len(recent)} live alerts created in the last 30 s; another ingest is running")
    shift = (started - timedelta(seconds=60)) - parse_ts(labels["meta"]["end"])
    shift = timedelta(seconds=round(shift.total_seconds()))  # whole seconds keep ms timestamps exact
    sensor = c.post("/sensors", json={"name": f"qa-eval-{a.split}-{uuid.uuid4().hex[:6]}"}).json()
    key = sensor["key"]

    listener = AlertListener(c)
    listener.start()
    sent: list[tuple[datetime, datetime, float]] = []  # (first ts, last ts, send epoch s), shifted times
    t0, accepted, rejected = time.perf_counter(), 0, 0
    for b in batches(rows):
        body: dict[str, list[dict[str, Any]]] = {"flows": [], "auth_events": []}
        for r in b:
            ev = dict(r["event"])
            ev["ts"] = iso(parse_ts(ev["ts"]) + shift)
            body["flows" if r["kind"] == "flow" else "auth_events"].append(ev)
        first = parse_ts(b[0]["event"]["ts"]) + shift
        last = parse_ts(b[-1]["event"]["ts"]) + shift
        sent.append((first, last, time.time()))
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
    time.sleep(2)
    listener.close()
    c.delete(f"/sensors/{sensor['id']}")

    latency: dict[str, float] = {}
    for aid, (last_seen, arrived) in listener.created.items():
        t = parse_ts(last_seen)
        batch = next((x for x in sent if x[0] <= t <= x[1]), None)
        if batch is not None:
            latency[aid] = (arrived - batch[2]) * 1000
    missing_ws = [x["id"] for x in alerts if x["id"] not in listener.created]

    s = score(labels, alerts, shift=shift, client_latency_ms=latency)
    ev = evaluation(labels, s, split=a.split + (" (end to end)" if not a.publish else ""),
                    evaluated_at=datetime.now(UTC))
    ev["limitations"].append(
        f"End to end through /ingest on this machine: {accepted} events in {ingest_s:.1f} s, "
        f"one API worker, database dectovar_test, backend commit {a.backend_commit}."
    )
    if missing_ws or listener.gaps:
        ev["limitations"].append(
            f"WebSocket: {len(missing_ws)} of {len(alerts)} alerts had no alert.created message; "
            f"{listener.gaps} sequence gaps. Those alerts have no latency."
        )
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / ("rules.json" if a.publish else f"e2e-{a.split}.json")
    out.write_text(json.dumps(ev, indent=2) + "\n")
    shifted = [{**x, "_shift_s": shift.total_seconds()} for x in alerts]
    (RESULTS / f"e2e-{a.split}-alerts.json").write_text(json.dumps(shifted, indent=1) + "\n")
    print(json.dumps({k: ev[k] for k in ("precision", "recall", "f1", "false_positive_rate", "confusion",
                                         "latency_ms")}))
    print(f"wrote {out.relative_to(QA)}; {len(alerts)} alerts; ingest {accepted} events in {ingest_s:.1f} s; "
          f"alert.created received for {len(listener.created)}, latency measured for {len(latency)}, "
          f"seq gaps {listener.gaps}")


if __name__ == "__main__":
    main()

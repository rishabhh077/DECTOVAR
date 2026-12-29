"""P-1: rule windows use event time. The same labelled set ingested in time order and shuffled within 30 s
must give the same alerts (rule, addresses, port, first/last seen, event count, severity, risk score).

    cd qa && .venv/bin/python -m eval.event_time --data scenarios/out/tuning

Tuning seed only (101): this is a property check, not a detection score, and it never touches the held-out
seed. Two fresh sensors (fresh engine contexts, contract C1). The in-order pass is batched as eval.e2e
batches it; the shuffled pass shuffles events inside each 30 s bucket of event time and sends batches of
250, cut without regard to time, so events reach the API out of order within and across batches.
The passes are shifted to two separate time ranges in the past, so their alerts can be told apart by time.
Writes results/event-time.json. Exit 1 on any difference.
`--no-shuffle` is P-2 (deterministic engine): the same events in the same batches, twice;
writes results/determinism.json.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from eval.compare import key
from eval.e2e import API, RESULTS, admin_client, all_alerts, batches
from scenarios.generate import HELDOUT_SEED
from scenarios.matching import parse_ts
from scenarios.model import iso


def send(c: httpx.Client, groups: list[list[dict[str, Any]]], shift: timedelta) -> int:
    sensor = c.post("/sensors", json={"name": f"qa-p1-{uuid.uuid4().hex[:6]}"}).json()
    try:
        accepted = 0
        for g in groups:
            body: dict[str, list[dict[str, Any]]] = {"flows": [], "auth_events": []}
            for r in g:
                ev = dict(r["event"])
                ev["ts"] = iso(parse_ts(ev["ts"]) + shift)
                body["flows" if r["kind"] == "flow" else "auth_events"].append(ev)
            resp = httpx.post(f"{API}/ingest", json=body, headers={"X-Sensor-Key": sensor["key"]}, timeout=120)
            resp.raise_for_status()
            j = resp.json()
            if j["rejected"]:
                sys.exit(f"rejected rows: {j['rejected'][:3]}")
            accepted += j["accepted"]
        return accepted
    finally:
        c.delete(f"/sensors/{sensor['id']}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--bucket-s", type=float, default=30.0)
    p.add_argument("--no-shuffle", action="store_true", help="P-2: the same events in the same order, twice")
    a = p.parse_args()
    labels = json.loads((a.data / "labels.json").read_text())
    if labels["meta"].get("seed") == HELDOUT_SEED:
        sys.exit("refusing the held-out seed: P-1 runs on the tuning seed")
    rows = [json.loads(line) for line in (a.data / "events.jsonl").read_text().splitlines()]
    start, end = parse_ts(labels["meta"]["start"]), parse_ts(labels["meta"]["end"])
    span = end - start
    c = admin_client()
    began = datetime.now(UTC)
    # pass A ends 2 spans + 2 h ago, pass B ends 1 h ago: disjoint ranges
    shift_a = timedelta(seconds=round(((began - 2 * span - timedelta(hours=2)) - end).total_seconds()))
    shift_b = timedelta(seconds=round(((began - timedelta(hours=1)) - end).total_seconds()))
    t0 = time.time()
    n_a = send(c, batches(rows), shift_a)
    rng = random.Random(7)
    buckets: dict[int, list[dict[str, Any]]] = {}
    for r in rows:
        buckets.setdefault(int((parse_ts(r["event"]["ts"]) - start).total_seconds() // a.bucket_s), []).append(r)
    shuffled: list[dict[str, Any]] = []
    for b in sorted(buckets):
        grp = buckets[b][:]
        if not a.no_shuffle:
            rng.shuffle(grp)
        shuffled += grp
    out_of_order = sum(
        1
        for x, y in zip(shuffled, shuffled[1:], strict=False)
        if parse_ts(y["event"]["ts"]) < parse_ts(x["event"]["ts"])
    )
    n_b = send(
        c, batches(rows) if a.no_shuffle else [shuffled[i : i + 250] for i in range(0, len(shuffled), 250)], shift_b
    )
    prev, stable = -1, 0
    while stable < 3:  # alerts are created in the pipeline; wait until the count is stable
        time.sleep(2)
        n = len(all_alerts(c, began))
        stable = stable + 1 if n == prev else 0
        prev = n
    alerts = [x for x in all_alerts(c, began) if x["rule_id"].startswith("ares.")]
    mid = began - span - timedelta(hours=1, minutes=30)
    in_a = [x for x in alerts if parse_ts(x["first_seen"]) < mid]
    in_b = [x for x in alerts if parse_ts(x["first_seen"]) >= mid]
    ka, kb = Counter(key(x, shift_a) for x in in_a), Counter(key(x, shift_b) for x in in_b)
    only_a, only_b = list((ka - kb).elements()), list((kb - ka).elements())
    out = {
        "data": str(a.data),
        "seed": labels["meta"].get("seed"),
        "events": len(rows),
        "accepted": [n_a, n_b],
        "bucket_s": a.bucket_s,
        "out_of_order_pairs": out_of_order,
        "alerts_in_order": len(in_a),
        "alerts_shuffled": len(in_b),
        "only_in_order": [json.loads(k) for k in only_a],
        "only_shuffled": [json.loads(k) for k in only_b],
        "equal": not only_a and not only_b,
        "seconds": round(time.time() - t0, 1),
        "ran_at": iso(began),
    }
    RESULTS.mkdir(exist_ok=True)
    out["check"] = "P-2 same order twice" if a.no_shuffle else "P-1 shuffled within bucket_s"
    (RESULTS / ("determinism.json" if a.no_shuffle else "event-time.json")).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: v for k, v in out.items() if not k.startswith("only_")}))
    for k in only_a[:5]:
        print("only in order:", k)
    for k in only_b[:5]:
        print("only shuffled:", k)
    sys.exit(0 if out["equal"] else 1)


if __name__ == "__main__":
    main()

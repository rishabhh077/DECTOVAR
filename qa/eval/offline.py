"""Score a labelled dataset through MIKASA's offline engine (tuning only; never published).

    cd backend && .venv/bin/python ../qa/eval/offline.py --data ../qa/scenarios/out/tuning --split tuning

Refuses the held-out seed: held-out numbers come only from the end-to-end /ingest run (contract C6).
Writes qa/eval/results/offline-<split>.json, never rules.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

QA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(QA))

from scenarios.generate import HELDOUT_SEED  # noqa: E402
from scenarios.matching import evaluation, score  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--split", default="tuning")
    a = p.parse_args()
    labels = json.loads((a.data / "labels.json").read_text())
    if labels["meta"]["seed"] == HELDOUT_SEED:
        sys.exit("refusing: the held-out seed is scored only end to end through /ingest")
    flows, auths = [], []
    for line in (a.data / "events.jsonl").read_text().splitlines():
        row = json.loads(line)
        (flows if row["kind"] == "flow" else auths).append(row["event"])

    from dectovar.orchestrator.offline import evaluate

    alerts = evaluate(flows, auths, rules=None)
    s = score(labels, alerts)
    ev = evaluation(labels, s, split=f"{a.split} (offline engine, not published)", evaluated_at=datetime.now(UTC))
    ev["limitations"].append("Offline path: no ingest, no correlation, latency is this process's wall clock.")
    out = QA / "eval" / "results" / f"offline-{a.split}.json"
    out.write_text(json.dumps(ev, indent=2) + "\n")
    dump = QA / "eval" / "results" / f"offline-{a.split}-alerts.json"
    dump.write_text(json.dumps(alerts, indent=1, default=str) + "\n")
    fp_detail = [{"alert": aid, "rule": rule} for aid, rule in s.charged.items()]
    by_ep = {r.label["id"]: (r.label["category"], len(r.attributed)) for r in s.episodes if r.attributed}
    print(json.dumps({k: ev[k] for k in ("precision", "recall", "f1", "false_positive_rate", "confusion")}))
    print("alerts:", s.alerts_total, "| charged FP alerts:", len(fp_detail), "| wrong-rule:", len(s.wrong_rule),
          "| unattributed:", len(s.unattributed))
    print("benign episodes charged:", by_ep)
    print("undetected:", [r.label["id"] for r in s.episodes if r.label["attack"] and not r.matched])
    print("per_category:", {c["category"]: c["recall"] for c in ev["per_category"]})


if __name__ == "__main__":
    main()

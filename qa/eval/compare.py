"""C6 equivalence: the offline engine and the end-to-end pipeline give the same alerts.

    cd qa && .venv/bin/python -m eval.compare --split tuning

Compares results/offline-<split>-alerts.json with results/e2e-<split>-alerts.json after removing the
end-to-end time shift. Key: rule, source, destination, port, first/last seen, event count, severity,
risk score. Exit 1 on any difference.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

QA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(QA))

from scenarios.matching import parse_ts  # noqa: E402
from scenarios.model import iso  # noqa: E402

FIELDS = ("rule_id", "src_ip", "dst_ip", "dst_port", "first_seen", "last_seen", "event_count", "severity", "risk_score")


def key(a: dict[str, Any], shift: timedelta) -> str:
    k = {f: a.get(f) for f in FIELDS}
    for f in ("first_seen", "last_seen"):
        k[f] = iso(parse_ts(a[f]) - shift)
    return json.dumps(k, sort_keys=True)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--split", default="tuning")
    a = p.parse_args()
    res = QA / "eval" / "results"
    off = json.loads((res / f"offline-{a.split}-alerts.json").read_text())
    e2e = json.loads((res / f"e2e-{a.split}-alerts.json").read_text())
    shift = timedelta(seconds=e2e[0]["_shift_s"]) if e2e else timedelta(0)
    o, e = Counter(key(x, timedelta(0)) for x in off), Counter(key(x, shift) for x in e2e)
    only_off, only_e2e = o - e, e - o
    print(f"offline {sum(o.values())} alerts, end to end {sum(e.values())}; "
          f"only offline {sum(only_off.values())}, only end to end {sum(only_e2e.values())}")
    for k in list(only_off)[:10]:
        print("  offline only:", k)
    for k in list(only_e2e)[:10]:
        print("  e2e only:    ", k)
    sys.exit(1 if only_off or only_e2e else 0)


if __name__ == "__main__":
    main()

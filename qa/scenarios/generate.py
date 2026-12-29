"""Build a labelled, synthetic dataset.

    qa/.venv/bin/python -m scenarios.generate --seed 101 --out scenarios/out/tuning      (from qa/)
    qa/.venv/bin/python -m scenarios.generate --seed 202 --out scenarios/out/heldout

Writes:
  events.jsonl  one line per event, sorted by ts: {"kind": "flow"|"auth", "episode": id, "event": FlowIn|AuthIn}
  labels.json   {"meta": {...}, "episodes": [Episode.label(), ...]}

The same seed always gives byte-identical output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .episodes import ATTACKS, BENIGN, Context, background
from .model import Episode, FlowEvent, iso

TUNING_SEED = 101
HELDOUT_SEED = 202
DEFAULT_T0 = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)


def build(seed: int, rounds: int = 3, round_hours: float = 2.0, workstations: int = 30,
          t0: datetime = DEFAULT_T0) -> list[Episode]:
    rng = random.Random(seed)
    ws = [f"10.20.1.{i}" for i in range(10, 10 + workstations)]
    block = timedelta(hours=round_hours)
    episodes = background(Context(rng, t0, block * rounds, ws))
    for r in range(rounds):
        ctx = Context(rng, t0 + block * r, block, ws)
        for make in ATTACKS + BENIGN:
            ep = make(ctx)
            ep.id = f"{ep.id}-r{r + 1}"
            episodes.append(ep)
    return episodes


def write(episodes: list[Episode], out: Path, seed: int) -> dict[str, object]:
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for ep in episodes:
        for e in ep.events:
            kind = "flow" if isinstance(e, FlowEvent) else "auth"
            rows.append((e.ts, ep.id, kind, e.to_contract()))
    rows.sort(key=lambda r: (r[0], r[1], json.dumps(r[3], sort_keys=True)))
    lines = [json.dumps({"kind": k, "episode": eid, "event": ev}, sort_keys=True) for _, eid, k, ev in rows]
    data = ("\n".join(lines) + "\n").encode()
    (out / "events.jsonl").write_bytes(data)

    attacks = [e for e in episodes if e.attack]
    meta: dict[str, object] = {
        "generator": "qa/scenarios (ARMIN)",
        "synthetic": True,
        "note": "Synthetic traffic generated from docs/CONTRACT.md and general attack knowledge. "
                "Not captured from any real network.",
        "seed": seed,
        "start": iso(min(r[0] for r in rows)),
        "end": iso(max(r[0] for r in rows)),
        "events": len(rows),
        "episodes": len(episodes),
        "attack_episodes": len(attacks),
        "benign_episodes": len(episodes) - len(attacks),
        "events_sha256": hashlib.sha256(data).hexdigest(),
    }
    labels = {"meta": meta, "episodes": [e.label() for e in episodes]}
    (out / "labels.json").write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n")
    return meta


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--round-hours", type=float, default=2.0)
    p.add_argument("--workstations", type=int, default=30)
    a = p.parse_args()
    meta = write(build(a.seed, a.rounds, a.round_hours, a.workstations), a.out, a.seed)
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()

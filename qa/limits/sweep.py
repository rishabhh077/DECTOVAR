"""A11 detection limits: recall as each attack's intensity goes from well below to above detection.

    cd backend && .venv/bin/python ../qa/limits/sweep.py <backend-commit>
    # writes qa/limits/results/limits.json and docs/qa/DETECTION_LIMITS.md

Each trial is one synthetic attack (no background, so a miss is the rule's, not noise), run through the
offline engine with default rules and scored with qa/scenarios/matching.py (expected rule, source, time).
5 seeds per step vary addresses, ports and timing jitter. MIKASA must not tune thresholds from this:
it describes where detection fails, it is not a training set. Synthetic traffic.
"""

from __future__ import annotations

import json
import random
import statistics
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

QA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(QA))

from scenarios.episodes import ATTACKER_POOL, DISTRIBUTED_POOL, SPRAY_NAMES, eph, flow, probe  # noqa: E402
from scenarios.matching import score  # noqa: E402
from scenarios.model import AuthEvent, Episode, Event, FlowEvent, ms  # noqa: E402

T0 = datetime(2026, 2, 2, 8, 0, tzinfo=UTC)
SEEDS = [1, 2, 3, 4, 5]
TARGET, WS = "10.20.0.10", "10.20.1.77"


def ep(rid: str, cat: str, src: list[str], dst: list[str], events: list[Event]) -> Episode:
    return Episode(f"lim-{cat}", cat, True, "normal", cat, src, dst, [rid], [], {}, events)


# ---- generators: (rng, value) -> Episode


def vertical_rate(rng: random.Random, per_min: float) -> Episode:
    """100 distinct ports at `per_min` ports per minute."""
    src, n, gap = rng.choice(ATTACKER_POOL), 100, 60 / per_min
    ports = rng.sample(range(1, 10_000), n)
    ev: list[Event] = [
        probe(rng, T0 + ms(i * gap * rng.uniform(0.9, 1.1)), src, TARGET, p, set()) for i, p in enumerate(ports)
    ]
    return ep("ares.port_scan.vertical", "port_scan_vertical", [src], [TARGET], ev)


def vertical_count(rng: random.Random, n: float) -> Episode:
    """`n` distinct ports in 30 s."""
    src = rng.choice(ATTACKER_POOL)
    ev: list[Event] = [
        probe(rng, T0 + ms(30 * i / n), src, TARGET, p, set())
        for i, p in enumerate(rng.sample(range(1, 10_000), int(n)))
    ]
    return ep("ares.port_scan.vertical", "port_scan_vertical", [src], [TARGET], ev)


def horizontal_count(rng: random.Random, n: float) -> Episode:
    """`n` internal hosts on one port in 60 s."""
    hosts = [f"10.20.3.{i}" for i in rng.sample(range(1, 255), int(n))]
    port = rng.choice([445, 3389, 22])
    ev: list[Event] = [probe(rng, T0 + ms(60 * i / n), WS, h, port, set()) for i, h in enumerate(hosts)]
    return ep("ares.port_scan.horizontal", "port_scan_horizontal", [WS], hosts, ev)


def horizontal_rate(rng: random.Random, per_min: float) -> Episode:
    """100 hosts at `per_min` hosts per minute."""
    hosts = [f"10.20.3.{i}" for i in rng.sample(range(1, 255), 100)]
    gap = 60 / per_min
    ev: list[Event] = [
        probe(rng, T0 + ms(i * gap * rng.uniform(0.9, 1.1)), WS, h, 445, set()) for i, h in enumerate(hosts)
    ]
    return ep("ares.port_scan.horizontal", "port_scan_horizontal", [WS], hosts, ev)


def _guess(rng: random.Random, t: datetime, src: str, dst: str, user: str) -> list[Event]:
    return [
        flow(t, src, dst, eph(rng), 22, "tcp", "ssh", 1.2, 2400, 3100, 12, 12, "SF"),
        AuthEvent(t + ms(0.3), src, dst, 22, "ssh", user, "failure"),
    ]


def brute_rate(rng: random.Random, per_min: float) -> Episode:
    """60 failed SSH logins from one source at `per_min` per minute."""
    src, gap = rng.choice(ATTACKER_POOL), 60 / per_min
    ev: list[Event] = []
    for i in range(60):
        ev += _guess(rng, T0 + ms(i * gap * rng.uniform(0.9, 1.1)), src, TARGET, rng.choice(SPRAY_NAMES))
    return ep("ares.brute_force.auth", "brute_force_auth", [src], [TARGET], ev)


def brute_count(rng: random.Random, n: float) -> Episode:
    """`n` failed SSH logins from one source within 60 s."""
    src = rng.choice(ATTACKER_POOL)
    ev: list[Event] = []
    for i in range(int(n)):
        ev += _guess(rng, T0 + ms(60 * i / n), src, TARGET, rng.choice(SPRAY_NAMES))
    return ep("ares.brute_force.auth", "brute_force_auth", [src], [TARGET], ev)


def distributed_sources(rng: random.Random, n: float) -> Episode:
    """`n` sources x 3 failures against one server, spread over 30 min."""
    sources = rng.sample(DISTRIBUTED_POOL, int(n))
    ev: list[Event] = []
    for s in sources:
        for _ in range(3):
            ev += _guess(rng, T0 + ms(rng.uniform(0, 1800)), s, TARGET, "alice")
    return ep("ares.brute_force.auth", "brute_force_distributed", sources, [TARGET], ev)


def distributed_span(rng: random.Random, minutes: float) -> Episode:
    """40 sources x 3 failures spread over `minutes`."""
    sources = rng.sample(DISTRIBUTED_POOL, 40)
    ev: list[Event] = []
    for s in sources:
        for _ in range(3):
            ev += _guess(rng, T0 + ms(rng.uniform(0, minutes * 60)), s, TARGET, "alice")
    return ep("ares.brute_force.auth", "brute_force_distributed", sources, [TARGET], ev)


def compromise_failures(rng: random.Random, n: float) -> Episode:
    """`n` failures in 2 min, then a success from the same source."""
    src = rng.choice(ATTACKER_POOL)
    ev: list[Event] = []
    for i in range(int(n)):
        ev += _guess(rng, T0 + ms(120 * i / max(n, 1)), src, TARGET, "alice")
    t = T0 + ms(125)
    ev += [
        AuthEvent(t, src, TARGET, 22, "ssh", "alice", "success"),
        flow(t, src, TARGET, eph(rng), 22, "tcp", "ssh", 600, 90_000, 4_000_000, 800, 3000, "SF"),
    ]
    return ep("ares.brute_force.success", "credential_compromise", [src], [TARGET], ev)


def exfil_volume(rng: random.Random, mb: float) -> Episode:
    """`mb` MB uploaded to one external host over 30 min in 20 flows."""
    dst, total, n = rng.choice(ATTACKER_POOL), int(mb * 1_000_000), 20
    ev: list[Event] = [
        flow(
            T0 + ms(90 * i),
            WS,
            dst,
            eph(rng),
            443,
            "tcp",
            "ssl",
            85,
            total // n,
            40_000,
            max(1, total // n // 1400),
            900,
            "SF",
        )
        for i in range(n)
    ]
    return ep("ares.data_exfiltration", "data_exfiltration", [WS], [dst], ev)


def exfil_span(rng: random.Random, hours: float) -> Episode:
    """2 GB to one external host, spread evenly over `hours` (one flow per 5 min, at least 6)."""
    dst = rng.choice(ATTACKER_POOL)
    n = max(6, int(hours * 12))
    total = 2_000_000_000
    gap = hours * 3600 / n
    ev: list[Event] = [
        flow(
            T0 + ms(gap * i),
            WS,
            dst,
            eph(rng),
            443,
            "tcp",
            "ssl",
            min(gap, 280),
            total // n,
            40_000,
            total // n // 1400,
            900,
            "SF",
        )
        for i in range(n)
    ]
    return ep("ares.data_exfiltration", "data_exfiltration", [WS], [dst], ev)


def beacon_count(rng: random.Random, n: float) -> Episode:
    """`n` connections to an external host on port 4444, one a minute."""
    dst = rng.choice(ATTACKER_POOL)
    ev: list[Event] = [
        flow(T0 + ms(60 * i + rng.uniform(-2, 2)), WS, dst, eph(rng), 4444, "tcp", None, 0.3, 300, 200, 4, 3, "SF")
        for i in range(int(n))
    ]
    return ep("ares.suspicious_port", "suspicious_port", [WS], [dst], ev)


def conn_rate(rng: random.Random, per_min: float) -> Episode:
    """Connection attempts to random internal addresses at `per_min` per minute, for 2 min."""
    n = int(per_min * 2)
    ev: list[Event] = [
        probe(
            rng,
            T0 + ms(120 * i / n),
            WS,
            f"10.20.{rng.randint(4, 8)}.{rng.randint(1, 254)}",
            rng.choice([80, 445, 8080]),
            set(),
        )
        for i in range(n)
    ]
    return ep("ares.connection_rate", "connection_rate", [WS], [], ev)


def flow_brute_rate(rng: random.Random, per_min: float) -> Episode:
    """60 short RDP sessions (no auth log) at `per_min` per minute."""
    src, gap = rng.choice(ATTACKER_POOL), 60 / per_min
    ev: list[Event] = [
        flow(T0 + ms(i * gap), src, "10.20.0.12", eph(rng), 3389, "tcp", "rdp", 2, 3000, 6000, 15, 15, "SF")
        for i in range(60)
    ]
    return ep("ares.brute_force.flow", "brute_force_flow", [src], ["10.20.0.12"], ev)


AXES: list[tuple[str, str, Callable[[random.Random, float], Episode], list[float]]] = [
    ("Vertical scan, 100 ports", "ports per minute", vertical_rate, [0.5, 1, 2, 4, 8, 15, 30, 60, 300]),
    ("Vertical scan, in 30 s", "distinct ports", vertical_count, [5, 10, 15, 20, 25, 30, 50, 100]),
    ("Horizontal sweep, in 60 s", "hosts", horizontal_count, [5, 10, 15, 20, 25, 30, 50, 100]),
    ("Horizontal sweep, 100 hosts", "hosts per minute", horizontal_rate, [0.5, 1, 2, 5, 10, 20, 50, 200]),
    ("SSH brute force, 60 guesses", "guesses per minute", brute_rate, [0.5, 1, 2, 3, 5, 10, 20, 60]),
    ("SSH brute force, in 60 s", "failed guesses", brute_count, [3, 4, 5, 6, 8, 10, 15, 20, 30]),
    ("Distributed brute force, 3 each, 30 min", "sources", distributed_sources, [3, 5, 10, 15, 20, 30, 40, 80]),
    (
        "Distributed brute force, 40 sources x 3",
        "spread over minutes",
        distributed_span,
        [5, 15, 30, 60, 120, 240, 480],
    ),
    ("Credential compromise", "failures before success", compromise_failures, [1, 2, 3, 5, 8, 10, 20, 40]),
    ("Exfiltration, 30 min", "MB uploaded", exfil_volume, [10, 50, 100, 250, 500, 1000, 2000, 5000]),
    ("Exfiltration, 2 GB", "spread over hours", exfil_span, [0.5, 1, 2, 4, 8, 12, 24]),
    ("Suspicious port 4444", "connections", beacon_count, [1, 2, 3, 5, 10]),
    ("Connection rate, 2 min", "connections per minute", conn_rate, [30, 60, 100, 200, 400, 800, 1600]),
    ("RDP guessing, flows only, 60 sessions", "sessions per minute", flow_brute_rate, [0.5, 1, 2, 5, 10, 20, 60]),
]


def trial(evaluate: Callable[..., list[dict[str, Any]]], e: Episode) -> tuple[bool, set[str]]:
    flows = [x.to_contract() for x in sorted(e.events, key=lambda x: x.ts) if isinstance(x, FlowEvent)]
    auths = [x.to_contract() for x in sorted(e.events, key=lambda x: x.ts) if not isinstance(x, FlowEvent)]
    labels = {"meta": {"seed": 0}, "episodes": [e.label()]}
    alerts = evaluate(flows, auths, rules=None)
    return score(labels, alerts).confusion["tp"] == 1, {a["rule_id"] for a in alerts}


def main() -> None:
    from dectovar.orchestrator.offline import evaluate

    rows = []
    for name, unit, make, steps in AXES:
        rule = make(random.Random(0), steps[-1]).expected_rules[0]
        for v in steps:
            res = [trial(evaluate, make(random.Random(f"{name}|{v}|{s}"), v)) for s in SEEDS]
            hits = [h for h, _ in res]
            other = sorted({r for h, rules in res if not h for r in rules})
            rows.append(
                {
                    "attack": name,
                    "rule": rule,
                    "unit": unit,
                    "value": v,
                    "trials": len(hits),
                    "detected": sum(hits),
                    "recall": round(statistics.mean(hits), 2),
                    "other_rules_on_misses": other,
                }
            )
            print(f"{name:42} {unit:24} {v:>8} recall {rows[-1]['recall']:.2f} {other or ''}")
    out = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seeds": SEEDS,
        "note": "Synthetic, single attack per trial, offline engine, default rules. Not for tuning.",
        "rows": rows,
    }
    (QA / "limits" / "results" / "limits.json").write_text(json.dumps(out, indent=1) + "\n")
    (QA.parent / "docs" / "qa" / "DETECTION_LIMITS.md").write_text(
        render(out, commit=sys.argv[1] if len(sys.argv) > 1 else "?")
    )


def fmt(v: float) -> str:
    return f"{v:g}"


def render(out: dict[str, Any], commit: str) -> str:
    """Markdown written by this script from limits.json; no number in it is typed by hand."""
    lines = [
        "# Detection limits (A11)",
        "",
        f"Generated by `qa/limits/sweep.py` at {out['generated_at']}, backend commit {commit}, offline engine,",
        f"default rules, {len(out['seeds'])} seeds per step. {out['note']}",
        "",
        "Each trial is one attack with no background traffic, scored with `qa/scenarios/matching.py`",
        "(expected rule, attacking source, time overlap). *Detected from* is the first step where recall",
        "reaches 1.0, with the last step below it; detection fails at or below that step. These describe the default",
        "thresholds; they are **not** a target to tune towards.",
        "",
        "| Attack | Varied | Not reliably detected at | Detected from | Other rules on misses |",
        "|---|---|---|---|---|",
    ]
    by: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in out["rows"]:
        by.setdefault((r["attack"], r["unit"]), []).append(r)
    for (attack, unit), rows in by.items():
        rule = rows[0]["rule"]
        up = rows if rows[-1]["recall"] >= rows[0]["recall"] else rows[::-1]  # "more intense" first or last
        miss = [r for r in up if r["recall"] < 1.0]
        hit = [r for r in up if r["recall"] == 1.0]
        under = ", ".join(f"{fmt(r['value'])} ({r['recall']:.1f})" for r in miss) or "none tested"
        frm = fmt(hit[0]["value"]) if hit else "never"
        other = sorted({x for r in miss for x in r["other_rules_on_misses"]})
        lines.append(f"| {attack} (`{rule}`) | {unit} | {under} | {frm} | {', '.join(other) or 'none'} |")
    lines += [
        "",
        "Values in brackets are recall at that step. Full rows: `qa/limits/results/limits.json`.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    main()

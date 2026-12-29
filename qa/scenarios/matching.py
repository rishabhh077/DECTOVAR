"""Match alerts to labelled episodes and compute the contract's `Evaluation`.

The definitions are fixed here before any run and documented in docs/qa/TEST_STRATEGY.md §4.

An alert *matches* an episode when all three hold:
  1. rule: `alert.rule_id` is in the episode's `expected_rules`;
  2. source: `alert.src_ip` is one of the episode's `src_ips`, or `alert.src_ip` is null and
     `alert.dst_ip` is one of its `dst_ips` (allows a per-target alert for a distributed attack);
  3. time: [alert.first_seen, alert.last_seen] overlaps [episode.start - tol, episode.end + tol].

Episode-level confusion (the numbers in `Evaluation.confusion`):
  tp  attack episode with at least one matching alert
  fn  attack episode with none
  fp  benign episode with at least one attributed alert, plus one per unattributed alert
  tn  benign episode with no attributed alert
An alert that is not a match is *attributed* to every episode whose source and time conditions
(2 and 3) hold. If it is attributed to an attack episode and its rule is in `tolerated_rules`, it is
neither a TP nor an FP. If it is attributed to an attack episode with a rule that is neither
expected nor tolerated, it is a wrong-rule alert and is counted as an FP of that episode's round.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

TOLERANCE = timedelta(seconds=120)


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)


@dataclass
class EpisodeResult:
    label: dict[str, Any]
    matched: list[str] = field(default_factory=list)
    attributed: list[str] = field(default_factory=list)
    tolerated: list[str] = field(default_factory=list)
    wrong_rule: list[str] = field(default_factory=list)


@dataclass
class Scored:
    episodes: list[EpisodeResult]
    unattributed: list[str]
    alerts_total: int
    latencies_ms: list[float]
    confusion: dict[str, int]


def _source_ok(alert: dict[str, Any], ep: dict[str, Any]) -> bool:
    src = alert.get("src_ip")
    if src is not None:
        return src in ep["src_ips"]
    return alert.get("dst_ip") is not None and alert["dst_ip"] in ep["dst_ips"]


def _time_ok(alert: dict[str, Any], ep: dict[str, Any], shift: timedelta, tol: timedelta) -> bool:
    a0, a1 = parse_ts(alert["first_seen"]), parse_ts(alert["last_seen"])
    e0 = parse_ts(ep["start"]) + shift - tol
    e1 = parse_ts(ep["end"]) + shift + tol
    return a0 <= e1 and a1 >= e0


def score(labels: dict[str, Any], alerts: list[dict[str, Any]], *, shift: timedelta = timedelta(0),
          tol: timedelta = TOLERANCE, rule_prefix: str = "ares.") -> Scored:
    """`shift` is how far the dataset's timestamps were moved when it was ingested."""
    results = [EpisodeResult(ep) for ep in labels["episodes"]]
    unattributed: list[str] = []
    latencies: list[float] = []
    alerts = [a for a in alerts if a["rule_id"].startswith(rule_prefix)]

    for a in alerts:
        near = [r for r in results if _source_ok(a, r.label) and _time_ok(a, r.label, shift, tol)]
        hits = [r for r in near if r.label["attack"] and a["rule_id"] in r.label["expected_rules"]]
        if hits:
            for r in hits:
                r.matched.append(a["id"])
            latencies.append(float(a["detection_latency_ms"]))
            continue
        if not near:
            unattributed.append(a["id"])
            continue
        for r in near:
            if r.label["attack"]:
                if a["rule_id"] in r.label["tolerated_rules"]:
                    r.tolerated.append(a["id"])
                else:
                    r.wrong_rule.append(a["id"])
            else:
                r.attributed.append(a["id"])

    attacks = [r for r in results if r.label["attack"]]
    benign = [r for r in results if not r.label["attack"]]
    tp = sum(1 for r in attacks if r.matched)
    fn = len(attacks) - tp
    fp_ep = sum(1 for r in benign if r.attributed)
    wrong = sum(1 for r in attacks if r.wrong_rule)
    fp = fp_ep + wrong + len(unattributed)
    tn = len(benign) - fp_ep
    return Scored(results, unattributed, len(alerts), latencies, {"tp": tp, "fp": fp, "tn": tn, "fn": fn})


def _ratio(n: float, d: float) -> float:
    return round(n / d, 4) if d else 0.0


def evaluation(labels: dict[str, Any], scored: Scored, *, split: str, evaluated_at: datetime) -> dict[str, Any]:
    """Return a dict in the contract's `Evaluation` shape."""
    c = scored.confusion
    precision = _ratio(c["tp"], c["tp"] + c["fp"])
    recall = _ratio(c["tp"], c["tp"] + c["fn"])
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    cats: dict[str, list[EpisodeResult]] = {}
    for r in scored.episodes:
        if r.label["attack"]:
            cats.setdefault(r.label["category"], []).append(r)
    meta = labels["meta"]
    limitations = [
        f"Synthetic traffic from ARMIN's generator (qa/scenarios), seed {meta['seed']}. "
        "Not captured from any real network.",
        "Counts are per labelled episode, not per event. Benign units are one per background host and "
        "one per hard benign case, so the false positive rate depends on that unit choice.",
        f"A true positive needs the expected rule, the attacking source and time overlap within "
        f"{int(TOLERANCE.total_seconds())} s; see docs/qa/TEST_STRATEGY.md section 4.",
    ]
    if scored.latencies_ms:
        lat = sorted(scored.latencies_ms)
        p95 = lat[min(len(lat) - 1, round(0.95 * (len(lat) - 1)))]
        limitations.append(
            f"Detection latency of matched alerts: median {statistics.median(lat):.0f} ms, "
            f"p95 {p95:.0f} ms (n={len(lat)}), wall-clock on this machine."
        )
    return {
        "dataset": f"armin-synthetic-seed{meta['seed']}",
        "split": split,
        "rows": len(scored.episodes),
        "positives": c["tp"] + c["fn"],
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(c["fp"], c["fp"] + c["tn"]),
        "false_negative_rate": _ratio(c["fn"], c["fn"] + c["tp"]),
        "roc_auc": None,
        "confusion": c,
        "per_category": [
            {"category": k, "rows": len(v), "recall": _ratio(sum(1 for r in v if r.matched), len(v))}
            for k, v in sorted(cats.items())
        ],
        "evaluated_at": evaluated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limitations": limitations,
    }

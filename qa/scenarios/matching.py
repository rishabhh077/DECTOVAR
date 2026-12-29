"""Match alerts to labelled episodes and compute the contract's `Evaluation`.

The definitions are fixed here before any run and documented in docs/qa/TEST_STRATEGY.md §4.

An alert *matches* an episode when all three hold:
  1. rule: `alert.rule_id` is in the episode's `expected_rules`;
  2. source: `alert.src_ip` is one of the episode's `src_ips`, or `alert.src_ip` is null and
     `alert.dst_ip` is one of its `dst_ips` (allows a per-target alert for a distributed attack);
  3. time: [alert.first_seen, alert.last_seen] overlaps [episode.start - tol, episode.end + tol].

Each alert is charged at most once, in this order:
  1. it matches one or more attack episodes                 -> TP alert (its episodes are detected)
  2. it is near (source + time) an attack episode, rule tolerated there -> neutral
  3. it is near an attack episode, rule neither expected nor tolerated   -> one wrong-rule FP
  4. it is near benign episodes only -> charged to the shortest of them (the most specific unit)
  5. it is near nothing             -> one unattributed FP
An attack episode takes the alert before a benign episode from the same source and time
(an infected workstation also has background traffic).

Episode-level confusion (the numbers in `Evaluation.confusion`):
  tp  attack episodes with at least one matching alert
  fn  attack episodes with none
  fp  benign episodes charged with an alert + wrong-rule alerts + unattributed alerts
  tn  benign episodes charged with none
precision = tp / (tp + fp), using that wider fp (contract v1.1).
false_positive_rate = benign episodes charged / all benign episodes (contract v1.1).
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
    benign_alerted: int
    benign_total: int
    wrong_rule: list[str]
    charged: dict[str, str]  # alert id -> rule id, for every alert counted in fp
    rule_of: dict[str, str]  # alert id -> rule id, every scored alert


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
          tol: timedelta = TOLERANCE, rule_prefix: str = "ares.",
          client_latency_ms: dict[str, float] | None = None) -> Scored:
    """`shift` is how far the dataset's timestamps were moved when it was ingested.

    `client_latency_ms` maps alert id to detection latency measured by the client: from sending the
    triggering event to receiving `alert.created` (contract v1.3). `detection_latency_ms` on the alert is
    the engine's decision time only and is never used as detection latency."""
    results = [EpisodeResult(ep) for ep in labels["episodes"]]
    unattributed: list[str] = []
    wrong: list[str] = []
    charged: dict[str, str] = {}
    latencies: list[float] = []
    alerts = [a for a in alerts if a["rule_id"].startswith(rule_prefix)]

    def span(r: EpisodeResult) -> timedelta:
        return parse_ts(r.label["end"]) - parse_ts(r.label["start"])

    for a in alerts:
        near = [r for r in results if _source_ok(a, r.label) and _time_ok(a, r.label, shift, tol)]
        near_attack = [r for r in near if r.label["attack"]]
        hits = [r for r in near_attack if a["rule_id"] in r.label["expected_rules"]]
        if hits:
            for r in hits:
                r.matched.append(a["id"])
            if client_latency_ms is not None and a["id"] in client_latency_ms:
                latencies.append(float(client_latency_ms[a["id"]]))
        elif near_attack:
            tolerated = [r for r in near_attack if a["rule_id"] in r.label["tolerated_rules"]]
            if tolerated:
                for r in tolerated:
                    r.tolerated.append(a["id"])
            else:
                near_attack[0].wrong_rule.append(a["id"])
                wrong.append(a["id"])
                charged[a["id"]] = a["rule_id"]
        elif near:
            min(near, key=lambda r: (span(r), r.label["id"])).attributed.append(a["id"])
            charged[a["id"]] = a["rule_id"]
        else:
            unattributed.append(a["id"])
            charged[a["id"]] = a["rule_id"]

    attacks = [r for r in results if r.label["attack"]]
    benign = [r for r in results if not r.label["attack"]]
    tp = sum(1 for r in attacks if r.matched)
    fn = len(attacks) - tp
    benign_alerted = sum(1 for r in benign if r.attributed)
    fp = benign_alerted + len(wrong) + len(unattributed)
    tn = len(benign) - benign_alerted
    return Scored(results, unattributed, len(alerts), latencies, {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
                  benign_alerted, len(benign), wrong, charged, {a["id"]: a["rule_id"] for a in alerts})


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
        "Tuning and held-out seeds come from the same generator, with the same attack kinds and parameter "
        "ranges. Equal results show consistency across random draws, not performance on attacks the rules "
        "were never tuned near; see the detection-limits table (A11) for where detection fails.",
        f"A true positive needs the expected rule, the attacking source and time overlap within "
        f"{int(TOLERANCE.total_seconds())} s; see docs/qa/TEST_STRATEGY.md section 4.",
    ]
    latency: dict[str, float | int] | None = None
    if scored.latencies_ms:
        lat = sorted(scored.latencies_ms)
        p95 = lat[min(len(lat) - 1, round(0.95 * (len(lat) - 1)))]
        latency = {"p50": round(statistics.median(lat), 1), "p95": round(p95, 1), "n": len(lat)}
        limitations.append(
            "Detection latency was measured during a flat-out replay with batches of up to 1000 events, on a "
            "shared laptop: client wall clock from sending the batch that held the triggering event to receiving "
            "alert.created on the WebSocket, over matched alerts only. It includes upload, queueing and the other "
            "events in the batch, varies between runs, and is not the latency of a steady live feed."
        )
    else:
        limitations.append("Detection latency not measured in this run (no alert.created timings).")
    limitations.append(
        "per_rule: tp = attack episodes matched by an alert of that rule; fn = undetected attack episodes whose "
        "first expected rule is that rule; fp = alerts of that rule charged as false positives."
    )
    return {
        "dataset": f"armin-synthetic-seed{meta['seed']}",
        "split": split,
        "rows": len(scored.episodes),
        "positives": c["tp"] + c["fn"],
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(scored.benign_alerted, scored.benign_total),
        "false_negative_rate": _ratio(c["fn"], c["fn"] + c["tp"]),
        "roc_auc": None,
        "confusion": c,
        "per_category": [
            {"category": k, "rows": len(v), "recall": _ratio(sum(1 for r in v if r.matched), len(v))}
            for k, v in sorted(cats.items())
        ],
        "evaluated_at": evaluated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limitations": limitations,
        "latency_ms": latency,
        "per_rule": _per_rule(scored),
    }


def _per_rule(scored: Scored) -> list[dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}

    def row(rule: str) -> dict[str, Any]:
        return rules.setdefault(rule, {"rule_id": rule, "tp": 0, "fp": 0, "fn": 0})

    by_id: dict[str, EpisodeResult] = {}
    for r in scored.episodes:
        if not r.label["attack"]:
            continue
        for rule in r.label["expected_rules"]:
            row(rule)
        if not r.matched:
            row(r.label["expected_rules"][0])["fn"] += 1
        by_id[r.label["id"]] = r
    for r in by_id.values():
        for rule in {scored.rule_of[a] for a in r.matched}:
            row(rule)["tp"] += 1
    for rule in scored.charged.values():
        row(rule)["fp"] += 1
    return sorted(rules.values(), key=lambda x: x["rule_id"])

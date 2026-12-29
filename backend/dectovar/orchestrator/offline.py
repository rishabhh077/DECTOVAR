"""Offline engine for tuning: `evaluate(flows, auth_events, rules=None) -> list[alert dict]`.

No database. Runs the same rules and the same deduplication as the live pipeline, over contract-shaped
FlowIn/AuthIn (or Flow/AuthEvent) dicts. Events are processed in time order; on equal times flows come
before authentication events, which is also the order the live pipeline uses inside a batch.

Each returned dict has the contract's `Alert` fields plus `evidence` and `recommendations`. `incident_id`
is null (correlation is not part of the offline path). `detection_latency_ms` is this process's wall
clock from feeding the triggering event to creating the alert.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from dectovar.ares.engine import Engine
from dectovar.ares.events import Event, from_dict
from dectovar.ares.rules import merge_settings
from dectovar.orchestrator.core import AlertState, Deduper


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def alert_dict(a: AlertState) -> dict[str, Any]:
    return {
        "id": a.id,
        "rule_id": a.rule_id,
        "module": a.module,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "risk_score": a.risk_score,
        "confidence": a.confidence,
        "status": a.status,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "dst_port": a.dst_port,
        "first_seen": iso(a.first_seen),
        "last_seen": iso(a.last_seen),
        "created_at": iso(a.created_at),
        "event_count": a.event_count,
        "detection_latency_ms": a.detection_latency_ms,
        "mitre": a.mitre,
        "incident_id": a.incident_id,
        "origin": a.origin,
        "run_id": a.run_id,
        "evidence": a.evidence,
        "recommendations": a.recommendations,
    }


def ordered_events(flows: list[dict[str, Any]], auth_events: list[dict[str, Any]], **meta: Any) -> list[Event]:
    evs = [from_dict("flow", f, **meta) for f in flows] + [from_dict("auth", a, **meta) for a in auth_events]
    order = {"flow": 0, "auth": 1}
    evs.sort(key=lambda e: (e.ts, order[e.kind]))  # stable: input order breaks remaining ties
    return evs


def evaluate(
    flows: list[dict[str, Any]],
    auth_events: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]] | None = None,
    *,
    origin: str = "live",
    run_id: str | None = None,
    sensor_id: str | None = None,
) -> list[dict[str, Any]]:
    """`rules` overrides defaults per rule id: `{rule_id: {enabled?, severity?, params?, allowlist?}}`."""
    engine = Engine(merge_settings(rules))
    dedupe = Deduper()
    alerts: dict[str, AlertState] = {}
    for ev in ordered_events(flows, auth_events, origin=origin, run_id=run_id, sensor_id=sensor_id):
        ev.received_at = time.time()
        for cand in engine.process(ev):
            res = dedupe.apply(cand)
            if res is not None:
                alerts[res[1].id] = res[1]
    return [alert_dict(a) for a in sorted(alerts.values(), key=lambda a: (a.first_seen, a.rule_id, a.id))]

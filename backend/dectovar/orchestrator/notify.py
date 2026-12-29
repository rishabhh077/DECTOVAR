"""Turns committed pipeline results into WebSocket messages, and provides the `stats` message."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select

from dectovar import models
from dectovar.core.db import sessionmaker
from dectovar.core.ws import hub
from dectovar.orchestrator.pipeline import BatchResult, pipeline
from dectovar.schemas import Flow
from dectovar.views import alert_from_state


def on_batch(result: BatchResult, incidents: list[Any]) -> None:
    if not hub.clients:
        return
    if result.flow_rows:
        hub.publish_flows(
            [Flow.model_validate(r).model_dump(mode="json") for r in result.flow_rows[-25:]],
            total=len(result.flow_rows),
        )
    for a in result.created:
        hub.publish("alert.created", alert_from_state(a).model_dump(mode="json"))
    for a in result.updated:
        hub.publish("alert.updated", alert_from_state(a).model_dump(mode="json"))
    for kind, inc in incidents:
        hub.publish(kind, inc)


async def stats() -> dict[str, Any]:
    eps, bps = pipeline.rate.rate()
    async with sessionmaker()() as db:
        sev = dict(
            (
                await db.execute(
                    select(models.Alert.severity, func.count())
                    .where(models.Alert.status.in_(("open", "acknowledged", "escalated")))
                    .group_by(models.Alert.severity)
                )
            ).all()
        )
        open_inc = (
            await db.execute(
                select(func.count()).where(models.Incident.status.in_(("open", "investigating", "contained")))
            )
        ).scalar_one()
    origins = {"live": 0, "replay": 0, "simulation": 0}
    for _, counts, _b in pipeline.rate.buckets:
        for o, n in counts.items():
            origins[o] = origins.get(o, 0) + n
    return {
        "events_per_second": round(eps, 2),
        "bytes_per_second": round(bps, 1),
        "open_alerts": {s: int(sev.get(s, 0)) for s in ("info", "low", "medium", "high", "critical")},
        "open_incidents": int(open_inc),
        "origins": origins,
    }


def publish_run(row: models.Run) -> None:
    from dectovar.runs.service import run_out

    if hub.clients:
        hub.publish("run.updated", run_out(row).model_dump(mode="json"))


def install() -> None:
    from dectovar.runs.engine import manager

    pipeline.notifier = on_batch
    hub.stats_provider = stats
    manager.publish = publish_run

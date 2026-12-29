"""ORM rows and engine state → contract schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from dectovar import models
from dectovar.orchestrator.core import AlertState
from dectovar.schemas import Alert, Flow, UserRef


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


def user_ref(u: models.User | None) -> UserRef | None:
    return UserRef(id=str(u.id), name=u.name) if u is not None else None


def flow_out(r: models.Flow | dict[str, Any]) -> Flow:
    return Flow.model_validate(r)


def alert_out(a: models.Alert) -> Alert:
    return Alert.model_validate(a)


def alert_from_state(a: AlertState) -> Alert:
    return Alert(
        id=a.id,
        rule_id=a.rule_id,
        module=a.module,
        title=a.title,
        description=a.description,  # type: ignore[arg-type]
        severity=a.severity,
        risk_score=a.risk_score,
        confidence=a.confidence,
        status=a.status,  # type: ignore[arg-type]
        src_ip=a.src_ip,
        dst_ip=a.dst_ip,
        dst_port=a.dst_port,
        first_seen=_dt(a.first_seen),
        last_seen=_dt(a.last_seen),
        created_at=_dt(a.created_at),
        event_count=a.event_count,
        detection_latency_ms=a.detection_latency_ms,
        mitre=a.mitre,
        incident_id=a.incident_id,  # type: ignore[arg-type]
        origin=a.origin,
        run_id=a.run_id,  # type: ignore[arg-type]
    )

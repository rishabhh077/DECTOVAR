"""Overview and analytics.

`open_alerts`, `open_incidents`, posture and `top_incidents` count open work of any age (open work is never
hidden by the window); the other figures are for the window.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import BUCKET_SECONDS, WINDOW_SECONDS, window_start
from dectovar.ares.rules import RULES
from dectovar.core.config import get_settings
from dectovar.ghost.queries import bucket_expr, series_points, series_slot
from dectovar.orchestrator.pipeline import pipeline
from dectovar.schemas import (
    SEVERITY_ORDER,
    Alert,
    ByOrigin,
    BySeverity,
    DetectionLimits,
    Detections,
    Evaluation,
    EvaluationSummary,
    ModuleState,
    Overview,
    Posture,
    RuleDetectionStat,
    Throughput,
    TrendPoint,
    Trends,
)
from dectovar.titan.views import OPEN_ALERT, OPEN_INCIDENT, counts, incident_out

log = logging.getLogger("dectovar.analytics")

WEIGHT = {"info": 0, "low": 2, "medium": 5, "high": 12, "critical": 25}
SENSOR_ONLINE_S = 300


def _o(stmt: Any, col: Any, origin: str | None) -> Any:
    return stmt.where(col == origin) if origin else stmt


def posture(open_alerts: dict[str, int], open_incidents: int, crit_incidents: int) -> Posture:
    score = sum(WEIGHT[s] * n for s, n in open_alerts.items()) + 5 * open_incidents + 10 * crit_incidents
    score = min(100, score)
    level = (
        "info"
        if score < 10
        else "low"
        if score < 30
        else "medium"
        if score < 55
        else "high"
        if score < 80
        else "critical"
    )
    drivers: list[str] = []
    for sev in ("critical", "high", "medium"):
        n = open_alerts.get(sev, 0)
        if n:
            drivers.append(f"{n} open {sev} alert{'s' if n != 1 else ''}")
    if open_incidents:
        drivers.append(f"{open_incidents} open incident{'s' if open_incidents != 1 else ''}")
    if not drivers:
        drivers.append("No open alerts or incidents")
    return Posture(score=score, level=level, drivers=drivers)  # type: ignore[arg-type]


async def _events_by_origin(db: AsyncSession, since: datetime, origin: str | None) -> dict[str, int]:
    F, A = models.Flow, models.AuthEvent
    u = union_all(
        _o(select(F.origin.label("o")).where(F.ts >= since), F.origin, origin),
        _o(select(A.origin.label("o")).where(A.ts >= since), A.origin, origin),
    ).subquery()
    return dict((await db.execute(select(u.c.o, func.count()).group_by(u.c.o))).all())


def _oracle_detail() -> str:
    from dectovar.oracle import reports

    return (
        "overview, analytics and reports available"
        if getattr(reports, "AVAILABLE", False)
        else ("overview and analytics available")
    )


async def _modules(db: AsyncSession, open_incidents: int) -> list[ModuleState]:
    now = datetime.now(UTC)
    online = (
        await db.execute(
            select(func.count())
            .select_from(models.Sensor)
            .where(
                models.Sensor.deleted_at.is_(None),
                models.Sensor.last_seen_at >= now - timedelta(seconds=SENSOR_ONLINE_S),
            )
        )
    ).scalar_one()
    eps, _ = pipeline.rate.rate()
    enabled = sum(1 for s in pipeline.engine.settings.values() if s.enabled)
    synced = (
        await db.execute(
            select(func.count())
            .select_from(models.IntelProvider)
            .where(models.IntelProvider.last_success_at.is_not(None))
        )
    ).scalar_one()
    out = [
        ModuleState(
            module="ghost",
            state="operational" if online or eps > 0 else "idle",
            detail=f"{online} sensor{'s' if online != 1 else ''} online, {eps:.1f} events/s",
        ),
        ModuleState(
            module="ares",
            state="operational" if enabled else "degraded",
            detail=f"{enabled} of {len(RULES)} rules enabled",
        ),
        ModuleState(
            module="phantom",
            state="operational" if pipeline.scorer is not None else "idle",
            detail="anomaly model loaded" if pipeline.scorer is not None else "no anomaly model loaded",
        ),
        ModuleState(
            module="cipher",
            state="operational" if synced else "idle",
            detail=f"{synced} intelligence source{'s' if synced != 1 else ''} synced"
            if synced
            else "no intelligence feed synced yet",
        ),
        ModuleState(
            module="titan",
            state="operational",
            detail=f"{open_incidents} open incident{'s' if open_incidents != 1 else ''}",
        ),
        ModuleState(module="oracle", state="operational", detail=_oracle_detail()),
    ]
    return out


async def overview(session: AsyncSession, window: str, origin: str | None) -> Overview:
    A, Inc = models.Alert, models.Incident
    now = datetime.now(UTC)
    start = window_start(window, now)
    prev = start - timedelta(seconds=WINDOW_SECONDS[window])

    sev = dict(
        (
            await session.execute(
                _o(select(A.severity, func.count()).where(A.status.in_(OPEN_ALERT)), A.origin, origin).group_by(
                    A.severity
                )
            )
        ).all()
    )
    inc_rows = (
        (await session.execute(_o(select(Inc).where(Inc.status.in_(OPEN_INCIDENT)), Inc.origin, origin)))
        .scalars()
        .all()
    )
    top = sorted(inc_rows, key=lambda i: (-i.risk_score, -SEVERITY_ORDER[i.severity], -i.updated_at.timestamp()))[:5]
    n = await counts(session, [i.id for i in top])
    crit = sum(1 for i in inc_rows if i.severity == "critical")

    win = (
        await session.execute(_o(select(func.count()).select_from(A).where(A.created_at >= start), A.origin, origin))
    ).scalar_one()
    prev_n = (
        await session.execute(
            _o(select(func.count()).select_from(A).where(A.created_at >= prev, A.created_at < start), A.origin, origin)
        )
    ).scalar_one()
    mtta = (
        await session.execute(
            _o(
                select(func.avg(func.extract("epoch", A.acknowledged_at - A.created_at))).where(
                    A.created_at >= start, A.acknowledged_at.is_not(None)
                ),
                A.origin,
                origin,
            )
        )
    ).scalar_one()
    recent = (
        (
            await session.execute(
                _o(select(A).where(A.created_at >= start), A.origin, origin)
                .order_by(A.created_at.desc(), A.id.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    by_origin = await _events_by_origin(session, start, origin)
    eps, _ = pipeline.rate.rate()
    return Overview(
        window=window,
        posture=posture(sev, len(inc_rows), crit),
        open_alerts=BySeverity(**{k: int(v) for k, v in sev.items()}),
        open_incidents=len(inc_rows),
        events=sum(by_origin.values()),
        events_per_second=round(eps, 2),
        mean_time_to_acknowledge_s=round(float(mtta), 1) if mtta is not None else None,
        alerts_previous_window=int(prev_n),
        alerts_window=int(win),
        top_incidents=[incident_out(i, n[i.id]) for i in top],
        recent_alerts=[Alert.model_validate(a) for a in recent],
        modules=await _modules(session, len(inc_rows)),
        origins=ByOrigin(**{k: int(v) for k, v in by_origin.items()}),
    )


async def trends(session: AsyncSession, window: str, origin: str | None, now: datetime | None = None) -> Trends:
    A = models.Alert
    now = now or datetime.now(UTC)  # D35: one clock reading for the filter and the series
    b = BUCKET_SECONDS[window]
    bk = bucket_expr(A.created_at, b).label("bk")
    rows = (
        await session.execute(
            _o(
                select(bk, A.severity, func.count()).where(A.created_at >= window_start(window, now)), A.origin, origin
            ).group_by(bk, A.severity)
        )
    ).all()
    points = series_points(window, now)
    by: dict[datetime, dict[str, int]] = {t: {} for t in points}
    for t, s, c in rows:
        slot = by[series_slot(t, points)]  # D32: anything after the last point counts in it
        slot[s] = slot.get(s, 0) + int(c)
    series = [TrendPoint(ts=t, **{s: by[t].get(s, 0) for s in WEIGHT}) for t in points]
    return Trends(series=series)


async def detections(session: AsyncSession, window: str, origin: str | None) -> Detections:
    A = models.Alert
    rows = (
        await session.execute(
            _o(
                select(
                    A.rule_id,
                    func.count(),
                    func.count().filter(A.status == "resolved"),
                    func.count().filter(A.status == "false_positive"),
                    func.percentile_cont(0.5).within_group(A.detection_latency_ms),
                ).where(A.created_at >= window_start(window)),
                A.origin,
                origin,
            ).group_by(A.rule_id)
        )
    ).all()
    got = {r[0]: r for r in rows}
    out = []
    for rid in [*RULES, *sorted(set(got) - set(RULES))]:
        r = got.get(rid)
        alerts, resolved, fp, med = (int(r[1]), int(r[2]), int(r[3]), r[4]) if r else (0, 0, 0, None)
        triaged = resolved + fp
        out.append(
            RuleDetectionStat(
                rule_id=rid,
                name=RULES[rid].name if rid in RULES else rid,
                alerts=alerts,
                resolved=resolved,
                false_positives=fp,
                false_positive_rate=round(fp / triaged, 4) if triaged else None,
                median_latency_ms=round(float(med), 3) if med is not None else None,
            )
        )
    return Detections(rules=out)


def _read(path: Path, model: Any) -> Any:
    if not path.is_file():
        log.info("evaluation file absent: %s (serving null)", path)
        return None
    try:
        return model.model_validate(json.loads(path.read_text()))
    except (OSError, ValueError, ValidationError) as e:
        log.warning("evaluation file unreadable: %s: %s (serving null)", path, e)
        return None


async def evaluation() -> EvaluationSummary:
    s = get_settings()
    return EvaluationSummary(
        rules=_read(Path(s.rule_evaluation_path), Evaluation),
        model=_read(Path(s.model_evaluation_path), Evaluation),
        throughput=_read(Path(s.bench_results_path), Throughput),
        detection_limits=_read(Path(s.detection_limits_path), DetectionLimits),
    )

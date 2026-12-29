"""PHANTOM API service: model information, anomalous flows, score distribution."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import window_start
from dectovar.core.config import get_settings
from dectovar.core.paging import paginate
from dectovar.phantom.model import FEATURES, MODEL_NAME, MODEL_VERSION, current, flow_vector
from dectovar.schemas import (
    Anomaly,
    AnomalyPage,
    Evaluation,
    FeatureAttribution,
    Flow,
    ModelFeature,
    ModelInfo,
    ScoreBin,
    ScoreDistribution,
)

BINS = 20
TRAIN_COMMAND = "cd backend && .venv/bin/python -m dectovar.phantom.train"


def not_trained_reason() -> str:
    from dectovar.phantom.train import default_paths

    tr, te = default_paths()
    if not (tr.is_file() and te.is_file()):
        return (
            f"No training dataset installed. Put the official UNSW-NB15 files {tr.name} and {te.name} in "
            "backend/data/raw/unsw/, then run the training command and restart the API."
        )
    return "The dataset is installed but no model has been trained. Run the training command, then restart the API."


def _evaluation() -> Evaluation | None:
    from dectovar.oracle.analytics import _read

    return _read(Path(get_settings().model_evaluation_path), Evaluation)


async def model_info() -> ModelInfo:
    m = current()
    feats = [ModelFeature(name=n, description=d) for n, d in FEATURES]
    if m is None:
        return ModelInfo(
            status="not_trained",
            name=MODEL_NAME,
            version=MODEL_VERSION,
            trained_at=None,
            training_rows=None,
            dataset=None,
            features=feats,
            threshold=None,
            evaluation=None,
            reason=not_trained_reason(),
            train_command=TRAIN_COMMAND,
        )
    meta = m.meta
    return ModelInfo(
        status="ready",
        name=meta.get("name", MODEL_NAME),
        version=meta.get("version", MODEL_VERSION),
        trained_at=datetime.fromisoformat(meta["trained_at"]) if meta.get("trained_at") else None,
        training_rows=meta.get("training_rows"),
        dataset=meta.get("dataset"),
        features=feats,
        threshold=round(m.threshold, 6),
        evaluation=_evaluation(),
    )


def _features(flow: models.Flow) -> list[FeatureAttribution] | None:
    m = current()
    if m is None:
        return None
    row = flow_vector(
        {c: getattr(flow, c) for c in ("duration_ms", "bytes_out", "bytes_in", "packets_out", "packets_in", "protocol")}
    )
    return [
        FeatureAttribution(**{k: f[k] for k in ("name", "value", "baseline_median", "contribution")})
        for f in m.attribution(row)
    ]


async def anomalies(session: AsyncSession, *, window: str, origin: str | None, limit: int, offset: int) -> AnomalyPage:
    m = current()
    if m is None:
        return AnomalyPage(items=[], total=0, limit=limit, offset=offset)
    F = models.Flow
    stmt = select(F).where(F.ts >= window_start(window), F.anomaly_score >= m.threshold)
    if origin:
        stmt = stmt.where(F.origin == origin)
    stmt = stmt.order_by(F.anomaly_score.desc(), F.ts.desc(), F.id)
    rows, total = await paginate(session, stmt, limit, offset)
    alert_of: dict[str, str] = {}
    if rows:
        A = models.Alert
        for r in rows:
            aid = (
                await session.execute(
                    select(A.id)
                    .where(A.rule_id == "phantom.flow_anomaly", A.evidence["sample_flow_ids"].contains([str(r.id)]))
                    .limit(1)
                )
            ).scalar_one_or_none()
            if aid:
                alert_of[str(r.id)] = str(aid)
    items = [
        Anomaly(
            flow=Flow.model_validate(r),
            score=float(r.anomaly_score),
            threshold=m.threshold,
            features=_features(r),
            alert_id=alert_of.get(str(r.id)),
        )
        for r in rows
    ]
    return AnomalyPage(items=items, total=total, limit=limit, offset=offset)


async def score_distribution(session: AsyncSession, *, window: str, origin: str | None) -> ScoreDistribution:
    F = models.Flow
    m = current()
    width = 1.0 / BINS
    bucket = func.least(func.floor(F.anomaly_score / width), BINS - 1).label("b")
    stmt: Any = select(bucket, func.count()).where(F.ts >= window_start(window), F.anomaly_score.is_not(None))
    if origin:
        stmt = stmt.where(F.origin == origin)
    got = dict((await session.execute(stmt.group_by(bucket))).all())
    bins = [
        ScoreBin(**{"from": round(i * width, 4), "to": round((i + 1) * width, 4), "count": int(got.get(i, 0))})
        for i in range(BINS)
    ]
    return ScoreDistribution(bins=bins, threshold=round(m.threshold, 6) if m else None)

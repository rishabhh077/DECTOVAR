"""PHANTOM: model information, anomalies, score distribution."""

from __future__ import annotations

from fastapi import APIRouter

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, WindowQ
from dectovar.core.deps import Session, Viewer
from dectovar.phantom import service as svc
from dectovar.schemas import AnomalyPage, ModelInfo, ScoreDistribution

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.get("/model", response_model=ModelInfo, responses=AUTHED)
async def model_info(user: Viewer) -> ModelInfo:
    """`status: not_trained` until the training command has run. Evaluation numbers come from the evaluation file."""
    return await svc.model_info()


@router.get("/anomalies", response_model=AnomalyPage, responses=AUTHED)
async def anomalies(
    session: Session,
    user: Viewer,
    window: WindowQ = "1h",
    origin: OriginQ = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> AnomalyPage:
    """Flows scoring at or above the model threshold, highest score first."""
    return await svc.anomalies(session, window=window, origin=origin, limit=limit, offset=offset)


@router.get("/score-distribution", response_model=ScoreDistribution, responses=AUTHED)
async def score_distribution(
    session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None
) -> ScoreDistribution:
    return await svc.score_distribution(session, window=window, origin=origin)

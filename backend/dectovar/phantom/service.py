"""PHANTOM API service."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar.core.errors import not_implemented
from dectovar.schemas import AnomalyPage, ModelInfo, ScoreDistribution


async def model_info() -> ModelInfo:
    raise not_implemented("model info")


async def anomalies(session: AsyncSession, **f: Any) -> AnomalyPage:
    raise not_implemented("anomalies")


async def score_distribution(session: AsyncSession, **f: Any) -> ScoreDistribution:
    raise not_implemented("score distribution")

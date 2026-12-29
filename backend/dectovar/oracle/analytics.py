"""Overview and analytics."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar.core.errors import not_implemented
from dectovar.schemas import Detections, EvaluationSummary, Overview, Trends


async def overview(session: AsyncSession, window: str, origin: str | None) -> Overview:
    raise not_implemented("overview")


async def trends(session: AsyncSession, window: str, origin: str | None) -> Trends:
    raise not_implemented("trends")


async def detections(session: AsyncSession, window: str, origin: str | None) -> Detections:
    raise not_implemented("detections")


async def evaluation() -> EvaluationSummary:
    raise not_implemented("evaluation")

"""Sensor ingest endpoint logic."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar.core.errors import not_implemented
from dectovar.schemas import IngestResult


async def handle_ingest(request: Request, session: AsyncSession, sensor_key: str | None) -> IngestResult:
    raise not_implemented("ingest")

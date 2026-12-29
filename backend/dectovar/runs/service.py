"""Run engine API service."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import Run, RunCreate, RunPage, ScenarioPage


def list_scenarios() -> ScenarioPage:
    raise not_implemented("scenarios")


async def start_run(session: AsyncSession, user: models.User, body: RunCreate) -> Run:
    raise not_implemented("runs")


async def list_runs(session: AsyncSession, **f: Any) -> RunPage:
    raise not_implemented("runs")


async def get_run(session: AsyncSession, run_id: uuid.UUID) -> Run:
    raise not_implemented("runs")


async def stop_run(session: AsyncSession, user: models.User, run_id: uuid.UUID) -> Run:
    raise not_implemented("runs")


async def delete_run(session: AsyncSession, user: models.User, run_id: uuid.UUID) -> None:
    raise not_implemented("runs")

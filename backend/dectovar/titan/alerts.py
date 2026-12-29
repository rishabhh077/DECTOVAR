"""Alert triage."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import AlertDetail, AlertPage, AlertPatch, EscalateIn, Incident, Note, NoteIn


async def list_alerts(session: AsyncSession, **f: Any) -> AlertPage:
    raise not_implemented("alerts")


async def get_alert_detail(session: AsyncSession, alert_id: uuid.UUID) -> AlertDetail:
    raise not_implemented("alerts")


async def patch_alert(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: AlertPatch) -> AlertDetail:
    raise not_implemented("alerts")


async def add_note(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: NoteIn) -> Note:
    raise not_implemented("alerts")


async def escalate(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: EscalateIn) -> Incident:
    raise not_implemented("alerts")

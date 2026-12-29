"""Incidents and response actions."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import (
    ActionComplete,
    ActionCreate,
    ActionDecision,
    ActionPage,
    IncidentCreate,
    IncidentDetail,
    IncidentPage,
    IncidentPatch,
    NoteIn,
    RelatedIncidents,
    ResponseAction,
    TimelineEntry,
    UserRefList,
)


async def list_incidents(session: AsyncSession, **f: Any) -> IncidentPage:
    raise not_implemented("incidents")


async def create_incident(session: AsyncSession, user: models.User, body: IncidentCreate) -> IncidentDetail:
    raise not_implemented("incidents")


async def get_incident_detail(session: AsyncSession, incident_id: uuid.UUID) -> IncidentDetail:
    raise not_implemented("incidents")


async def patch_incident(
    session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: IncidentPatch
) -> IncidentDetail:
    raise not_implemented("incidents")


async def add_note(session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: NoteIn) -> TimelineEntry:
    raise not_implemented("incidents")


async def related(session: AsyncSession, incident_id: uuid.UUID) -> RelatedIncidents:
    raise not_implemented("incidents")


async def propose_action(
    session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: ActionCreate
) -> ResponseAction:
    raise not_implemented("actions")


async def list_actions(session: AsyncSession, **f: Any) -> ActionPage:
    raise not_implemented("actions")


async def decide_action(
    session: AsyncSession, user: models.User, action_id: uuid.UUID, body: ActionDecision
) -> ResponseAction:
    raise not_implemented("actions")


async def complete_action(
    session: AsyncSession, user: models.User, action_id: uuid.UUID, body: ActionComplete
) -> ResponseAction:
    raise not_implemented("actions")


async def assignable(session: AsyncSession) -> UserRefList:
    raise not_implemented("assignable users")

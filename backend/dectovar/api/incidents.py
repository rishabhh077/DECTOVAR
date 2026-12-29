"""TITAN: incidents, timeline, response actions (recorded and approved; DECTOVAR executes nothing)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, responses
from dectovar.core.deps import Admin, Analyst, Session, Viewer
from dectovar.schemas import (
    ActionComplete,
    ActionCreate,
    ActionDecision,
    ActionPage,
    ActionStatus,
    IncidentCreate,
    IncidentDetail,
    IncidentPage,
    IncidentPatch,
    IncidentStatus,
    NoteIn,
    RelatedIncidents,
    ResponseAction,
    Severity,
    TimelineEntry,
    UserRefList,
    Window,
)
from dectovar.titan import incidents as svc

router = APIRouter(tags=["incidents"])


@router.get("/incidents", response_model=IncidentPage, responses=AUTHED)
async def list_incidents(
    session: Session,
    user: Viewer,
    status: Annotated[list[IncidentStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    assignee_id: uuid.UUID | None = None,
    origin: OriginQ = None,
    run_id: uuid.UUID | None = None,
    window: Annotated[Window | None, Query(description="Omitted means all time")] = None,
    q: Annotated[str | None, Query(max_length=200, description="Searches ref, title and source addresses")] = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> IncidentPage:
    """Newest first."""
    return await svc.list_incidents(
        session,
        status=status,
        severity=severity,
        assignee_id=assignee_id,
        origin=origin,
        run_id=run_id,
        window=window,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.post("/incidents", status_code=201, response_model=IncidentDetail, responses=responses(401, 403, 404, 409, 422))
async def create_incident(body: IncidentCreate, session: Session, user: Analyst) -> IncidentDetail:
    """Creates an incident from alerts. All alerts must share one origin and run (409 otherwise)."""
    return await svc.create_incident(session, user, body)


@router.get("/incidents/{incident_id}", response_model=IncidentDetail, responses=responses(401, 404))
async def get_incident(incident_id: uuid.UUID, session: Session, user: Viewer) -> IncidentDetail:
    return await svc.get_incident_detail(session, incident_id)


@router.patch("/incidents/{incident_id}", response_model=IncidentDetail, responses=responses(401, 403, 404, 409, 422))
async def patch_incident(
    incident_id: uuid.UUID, body: IncidentPatch, session: Session, user: Analyst
) -> IncidentDetail:
    """Status moves forward (open→investigating→contained→resolved→closed, skipping allowed);
    resolved or closed → investigating reopens. Anything else is 409. Same status is a no-op."""
    return await svc.patch_incident(session, user, incident_id, body)


@router.post(
    "/incidents/{incident_id}/notes",
    status_code=201,
    response_model=TimelineEntry,
    responses=responses(401, 403, 404, 422),
)
async def add_incident_note(incident_id: uuid.UUID, body: NoteIn, session: Session, user: Analyst) -> TimelineEntry:
    return await svc.add_note(session, user, incident_id, body)


@router.get("/incidents/{incident_id}/related", response_model=RelatedIncidents, responses=responses(401, 404))
async def related_incidents(incident_id: uuid.UUID, session: Session, user: Viewer) -> RelatedIncidents:
    return await svc.related(session, incident_id)


@router.post(
    "/incidents/{incident_id}/actions",
    status_code=201,
    response_model=ResponseAction,
    responses=responses(401, 403, 404, 422),
)
async def propose_action(incident_id: uuid.UUID, body: ActionCreate, session: Session, user: Analyst) -> ResponseAction:
    """Records a proposed response action. DECTOVAR never executes it."""
    return await svc.propose_action(session, user, incident_id, body)


@router.get("/actions", response_model=ActionPage, responses=AUTHED)
async def list_actions(
    session: Session,
    user: Viewer,
    status: Annotated[list[ActionStatus] | None, Query()] = None,
    incident_id: uuid.UUID | None = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> ActionPage:
    return await svc.list_actions(session, status=status, incident_id=incident_id, limit=limit, offset=offset)


@router.post(
    "/actions/{action_id}/decision", response_model=ResponseAction, responses=responses(401, 403, 404, 409, 422)
)
async def decide_action(action_id: uuid.UUID, body: ActionDecision, session: Session, user: Admin) -> ResponseAction:
    """Only from `proposed` (409 otherwise). A disruptive action cannot be approved by its requester (403)."""
    return await svc.decide_action(session, user, action_id, body)


@router.post(
    "/actions/{action_id}/complete", response_model=ResponseAction, responses=responses(401, 403, 404, 409, 422)
)
async def complete_action(
    action_id: uuid.UUID, body: ActionComplete, session: Session, user: Analyst
) -> ResponseAction:
    """Records that a person carried the action out. Only from `approved`."""
    return await svc.complete_action(session, user, action_id, body)


@router.get("/users/assignable", response_model=UserRefList, responses=AUTHED)
async def assignable_users(session: Session, user: Analyst) -> UserRefList:
    """Active analysts and admins."""
    return await svc.assignable(session)

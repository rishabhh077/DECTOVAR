"""Administration: users, sensors, audit log. Plus the public health and config endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse

from dectovar import __version__
from dectovar.api.common import AUTHED, LimitQ, OffsetQ, responses
from dectovar.core import admin_service as svc
from dectovar.core.config import get_settings
from dectovar.core.deps import Admin, Session
from dectovar.schemas import (
    AuditPage,
    Health,
    PublicConfig,
    Role,
    SensorCreate,
    SensorCreated,
    SensorPage,
    User,
    UserCreate,
    UserPage,
    UserPatch,
    Window,
)

router = APIRouter(tags=["admin"])
public = APIRouter(tags=["public"])


@router.get("/users", response_model=UserPage, responses=AUTHED)
async def list_users(
    session: Session,
    user: Admin,
    role: Role | None = None,
    is_active: bool | None = None,
    q: Annotated[str | None, Query(max_length=200, description="Searches email and name")] = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> UserPage:
    return await svc.list_users(session, role=role, is_active=is_active, q=q, limit=limit, offset=offset)


@router.post("/users", status_code=201, response_model=User, responses=responses(401, 403, 409, 422))
async def create_user(body: UserCreate, request: Request, session: Session, user: Admin) -> User:
    """Password: 12 to 128 characters, not the email. 409 if the email is taken."""
    return await svc.create_user(session, request, user, body)


@router.patch("/users/{user_id}", response_model=User, responses=responses(401, 403, 404, 409, 422))
async def patch_user(user_id: uuid.UUID, body: UserPatch, request: Request, session: Session, user: Admin) -> User:
    """A role change or deactivation ends all of that user's sessions. 409 if no active admin would remain."""
    return await svc.patch_user(session, request, user, user_id, body)


@router.get("/sensors", response_model=SensorPage, responses=AUTHED)
async def list_sensors(session: Session, user: Admin, limit: LimitQ = 50, offset: OffsetQ = 0) -> SensorPage:
    return await svc.list_sensors(session, limit=limit, offset=offset)


@router.post("/sensors", status_code=201, response_model=SensorCreated, responses=responses(401, 403, 422))
async def create_sensor(body: SensorCreate, request: Request, session: Session, user: Admin) -> SensorCreated:
    """The response holds the sensor key. It is shown only this once; only its hash is stored."""
    return await svc.create_sensor(session, request, user, body)


@router.delete("/sensors/{sensor_id}", status_code=204, responses=responses(401, 403, 404))
async def delete_sensor(sensor_id: uuid.UUID, request: Request, session: Session, user: Admin) -> Response:
    """Revokes the key. Events the sensor already sent are kept."""
    await svc.delete_sensor(session, request, user, sensor_id)
    return Response(status_code=204)


@router.get("/audit", response_model=AuditPage, responses=AUTHED)
async def list_audit(
    session: Session,
    user: Admin,
    action: Annotated[str | None, Query(max_length=64, description="Exact action, or a prefix ending in '.'")] = None,
    actor_id: uuid.UUID | None = None,
    target_type: Annotated[str | None, Query(max_length=32)] = None,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
    window: Window | None = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> AuditPage:
    """Newest first."""
    return await svc.list_audit(
        session,
        action=action,
        actor_id=actor_id,
        target_type=target_type,
        target_id=target_id,
        window=window,
        limit=limit,
        offset=offset,
    )


@public.get("/health", response_model=Health, responses={503: {"model": Health, "description": "Degraded"}})
async def health() -> JSONResponse:
    ok = await svc.database_ok()
    body = Health(status="ok" if ok else "degraded", database=ok, version=__version__)
    return JSONResponse(body.model_dump(mode="json"), status_code=200 if ok else 503)


@public.get("/config", response_model=PublicConfig)
async def public_config() -> PublicConfig:
    return PublicConfig(demo_mode=get_settings().demo_mode, version=__version__)

"""Users, sensors and the audit log."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import func, or_, select, text, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import window_start
from dectovar.core import audit, sessions
from dectovar.core.auth_service import validate_password
from dectovar.core.db import sessionmaker
from dectovar.core.errors import conflict, not_found
from dectovar.core.paging import paginate
from dectovar.core.security import ahash_password, new_sensor_key
from dectovar.schemas import (
    AuditEntry,
    AuditPage,
    Sensor,
    SensorCreate,
    SensorCreated,
    SensorPage,
    User,
    UserCreate,
    UserPage,
    UserPatch,
    UserRef,
)

SENSOR_ONLINE_S = 300


def user_ref(u: models.User | None) -> UserRef | None:
    return UserRef(id=str(u.id), name=u.name) if u is not None else None


async def database_ok() -> bool:
    try:
        async with sessionmaker()() as s:
            await s.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001 - any failure means degraded
        return False


# ---------------------------------------------------------------- users


async def list_users(
    db: AsyncSession, *, role: str | None, is_active: bool | None, q: str | None, limit: int, offset: int
) -> UserPage:
    stmt = select(models.User).order_by(models.User.created_at.asc(), models.User.id)
    if role:
        stmt = stmt.where(models.User.role == role)
    if is_active is not None:
        stmt = stmt.where(models.User.is_active.is_(is_active))
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(models.User.email).like(like), func.lower(models.User.name).like(like)))
    rows, total = await paginate(db, stmt, limit, offset)
    return UserPage(items=[User.model_validate(u) for u in rows], total=total, limit=limit, offset=offset)


async def create_user(db: AsyncSession, request: Request, actor: models.User, body: UserCreate) -> User:
    email = body.email.strip().lower()
    validate_password(body.password, email)
    exists = (await db.execute(select(models.User.id).where(models.User.email == email))).first()
    if exists:
        raise conflict("a user with this email already exists")
    user = models.User(
        email=email, name=body.name.strip(), role=body.role, password_hash=await ahash_password(body.password)
    )
    db.add(user)
    await db.flush()
    audit.record(
        db,
        "user.create",
        actor=actor,
        target_type="user",
        target_id=user.id,
        request=request,
        detail={"email": email, "role": body.role},
    )
    await db.commit()
    return User.model_validate(user)


async def _active_admins(db: AsyncSession) -> int:
    return int(
        (
            await db.execute(select(func.count()).where(models.User.role == "admin", models.User.is_active.is_(True)))
        ).scalar_one()
    )


async def patch_user(
    db: AsyncSession, request: Request, actor: models.User, user_id: uuid.UUID, body: UserPatch
) -> User:
    user = (
        await db.execute(select(models.User).where(models.User.id == user_id).with_for_update())
    ).scalar_one_or_none()
    if user is None:
        raise not_found("user")
    changes: dict[str, Any] = {}
    end_sessions = False
    if body.name is not None and body.name.strip() != user.name:
        changes["name"] = {"from": user.name, "to": body.name.strip()}
        user.name = body.name.strip()
    if body.role is not None and body.role != user.role:
        if user.role == "admin" and user.is_active and await _active_admins(db) <= 1:
            raise conflict("this would leave no active admin")
        changes["role"] = {"from": user.role, "to": body.role}
        user.role = body.role
        end_sessions = True
    if body.is_active is not None and body.is_active != user.is_active:
        if not body.is_active and user.role == "admin" and await _active_admins(db) <= 1:
            raise conflict("this would leave no active admin")
        changes["is_active"] = {"from": user.is_active, "to": body.is_active}
        user.is_active = body.is_active
        end_sessions = end_sessions or not body.is_active
    ids: set[uuid.UUID] = set()
    if end_sessions:
        ids = await sessions.revoke(db, reason="role_change" if "role" in changes else "deactivated", user_id=user.id)
    if changes:
        audit.record(
            db,
            "user.update",
            actor=actor,
            target_type="user",
            target_id=user.id,
            request=request,
            detail={**changes, "sessions_ended": len(ids)},
        )
    await db.commit()
    sessions.notify_revoked(ids)
    return User.model_validate(user)


# ---------------------------------------------------------------- sensors


async def _sensor_counts(db: AsyncSession, ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not ids:
        return {}
    since = datetime.now(UTC) - timedelta(hours=24)
    q = union_all(
        select(models.Flow.sensor_id.label("sid")).where(
            models.Flow.sensor_id.in_(ids), models.Flow.received_at >= since
        ),
        select(models.AuthEvent.sensor_id.label("sid")).where(
            models.AuthEvent.sensor_id.in_(ids), models.AuthEvent.received_at >= since
        ),
    ).subquery()
    rows = (await db.execute(select(q.c.sid, func.count()).group_by(q.c.sid))).all()
    return {r[0]: int(r[1]) for r in rows}


def _sensor_out(s: models.Sensor, events: int) -> dict[str, Any]:
    now = datetime.now(UTC)
    if s.last_seen_at is None:
        state = "never_seen"
    elif (now - s.last_seen_at).total_seconds() <= SENSOR_ONLINE_S:
        state = "online"
    else:
        state = "offline"
    return {
        "id": str(s.id),
        "name": s.name,
        "created_at": s.created_at,
        "last_seen_at": s.last_seen_at,
        "events_24h": events,
        "state": state,
    }


async def list_sensors(db: AsyncSession, *, limit: int, offset: int) -> SensorPage:
    stmt = select(models.Sensor).where(models.Sensor.deleted_at.is_(None)).order_by(models.Sensor.created_at)
    rows, total = await paginate(db, stmt, limit, offset)
    counts = await _sensor_counts(db, [s.id for s in rows])
    return SensorPage(
        items=[Sensor(**_sensor_out(s, counts.get(s.id, 0))) for s in rows], total=total, limit=limit, offset=offset
    )


async def create_sensor(db: AsyncSession, request: Request, actor: models.User, body: SensorCreate) -> SensorCreated:
    key, key_hash, prefix = new_sensor_key()
    sensor = models.Sensor(name=body.name.strip(), key_hash=key_hash, key_prefix=prefix, created_by_id=actor.id)
    db.add(sensor)
    await db.flush()
    audit.record(
        db,
        "sensor.create",
        actor=actor,
        target_type="sensor",
        target_id=sensor.id,
        request=request,
        detail={"name": sensor.name, "key_prefix": prefix},
    )
    await db.commit()
    return SensorCreated(**_sensor_out(sensor, 0), key=key)


async def delete_sensor(db: AsyncSession, request: Request, actor: models.User, sensor_id: uuid.UUID) -> None:
    sensor = await db.get(models.Sensor, sensor_id)
    if sensor is None or sensor.deleted_at is not None:
        raise not_found("sensor")
    sensor.deleted_at = datetime.now(UTC)
    audit.record(
        db,
        "sensor.delete",
        actor=actor,
        target_type="sensor",
        target_id=sensor.id,
        request=request,
        detail={"name": sensor.name},
    )
    await db.commit()


# ---------------------------------------------------------------- audit


async def list_audit(
    db: AsyncSession,
    *,
    action: str | None,
    actor_id: uuid.UUID | None,
    target_type: str | None,
    target_id: str | None,
    window: str | None,
    limit: int,
    offset: int,
) -> AuditPage:
    stmt = select(models.AuditLog).order_by(models.AuditLog.ts.desc(), models.AuditLog.id)
    if action:
        if action.endswith("."):
            stmt = stmt.where(models.AuditLog.action.startswith(action, autoescape=True))
        else:
            stmt = stmt.where(models.AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(models.AuditLog.actor_id == actor_id)
    if target_type:
        stmt = stmt.where(models.AuditLog.target_type == target_type)
    if target_id:
        stmt = stmt.where(models.AuditLog.target_id == target_id)
    if window:
        stmt = stmt.where(models.AuditLog.ts >= window_start(window))
    rows, total = await paginate(db, stmt, limit, offset)
    items = [
        AuditEntry(
            id=str(a.id),
            ts=a.ts,
            actor=user_ref(a.actor),
            action=a.action,
            target_type=a.target_type,
            target_id=a.target_id,
            ip=a.ip,
            detail=a.detail,
        )
        for a in rows
    ]
    return AuditPage(items=items, total=total, limit=limit, offset=offset)

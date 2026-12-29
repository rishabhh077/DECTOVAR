"""Audit log writer. The caller commits; an audit row is part of the same transaction as the change."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.deps import client_ip


def record(
    session: AsyncSession,
    action: str,
    *,
    actor: models.User | None = None,
    actor_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | uuid.UUID | None = None,
    request: Request | None = None,
    ip: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    session.add(
        models.AuditLog(
            actor_id=actor.id if actor is not None else actor_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            ip=ip if ip is not None else (client_ip(request) if request is not None else None),
            detail=detail,
        )
    )

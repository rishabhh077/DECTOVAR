"""Session revocation. Revoked sessions get 401 on their next request and their WebSockets close with 4401."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models

# The WebSocket hub registers itself here, so this module does not import it.
_on_revoke: list[Callable[[set[uuid.UUID]], None]] = []


def on_revoke(callback: Callable[[set[uuid.UUID]], None]) -> None:
    _on_revoke.append(callback)


def notify_revoked(ids: set[uuid.UUID]) -> None:
    if not ids:
        return
    for cb in _on_revoke:
        cb(ids)


async def revoke(
    db: AsyncSession,
    *,
    reason: str,
    session_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    except_session: uuid.UUID | None = None,
) -> set[uuid.UUID]:
    """Marks sessions revoked and returns their ids. Call `notify_revoked` after the commit."""
    q = select(models.AuthSession.id).where(models.AuthSession.revoked_at.is_(None))
    if session_id is not None:
        q = q.where(models.AuthSession.id == session_id)
    if user_id is not None:
        q = q.where(models.AuthSession.user_id == user_id)
    if except_session is not None:
        q = q.where(models.AuthSession.id != except_session)
    ids = set((await db.execute(q)).scalars().all())
    if ids:
        await db.execute(
            update(models.AuthSession)
            .where(models.AuthSession.id.in_(ids))
            .values(revoked_at=datetime.now(UTC), revoked_reason=reason[:32])
        )
    return ids

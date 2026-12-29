"""WebSocket endpoint: /api/v1/ws?ticket=… (see docs/CONTRACT.md, WebSocket)."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, WebSocket

from dectovar import __version__, models
from dectovar.core.config import get_settings
from dectovar.core.db import sessionmaker
from dectovar.core.security import tickets
from dectovar.core.ws import CLOSE_BAD_ORIGIN, CLOSE_BAD_TICKET, hub
from dectovar.schemas import User

router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, ticket: str | None = None) -> None:
    origin = websocket.headers.get("origin")
    # Accept first so the client can read the close code.
    await websocket.accept()
    if origin is not None and origin not in get_settings().allowed_origins:
        await websocket.close(code=CLOSE_BAD_ORIGIN, reason="origin not allowed")
        return
    redeemed = tickets.redeem(ticket) if ticket else None
    if redeemed is None:
        await websocket.close(code=CLOSE_BAD_TICKET, reason="invalid or expired ticket")
        return
    user_id, session_id = redeemed
    async with sessionmaker()() as db:
        auth = await db.get(models.AuthSession, session_id)
        user = await db.get(models.User, user_id)
        valid = (
            auth is not None
            and user is not None
            and user.is_active
            and auth.revoked_at is None
            and auth.expires_at > datetime.now(UTC)
        )
    if not valid:
        await websocket.close(code=CLOSE_BAD_TICKET, reason="session has ended")
        return
    hello = {"user": User.model_validate(user).model_dump(mode="json"), "server_version": __version__}
    await hub.serve(websocket, user_id, session_id, hello)

"""WebSocket endpoint: /api/v1/ws?ticket=…"""

from __future__ import annotations

from fastapi import APIRouter, WebSocket

router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, ticket: str | None = None) -> None:
    await websocket.close(code=1013, reason="not implemented yet")

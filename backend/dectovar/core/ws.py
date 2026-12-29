"""WebSocket hub. Publishing never blocks: each client has a bounded queue, and a client with more than
`ws_queue_size` messages waiting is closed with 4408. Flows are batched (at most 4 messages a second,
25 flows each); stats go out every second while there is activity, otherwise every 5 seconds."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import WebSocket

from dectovar.core import sessions
from dectovar.core.config import get_settings

log = logging.getLogger("dectovar.ws")

CLOSE_BAD_TICKET = 4401
CLOSE_BAD_ORIGIN = 4403
CLOSE_TOO_SLOW = 4408
FLOW_INTERVAL_S = 0.25
FLOWS_PER_MESSAGE = 25
PING_INTERVAL_S = 20.0


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(eq=False)
class Client:
    ws: WebSocket
    user_id: uuid.UUID
    session_id: uuid.UUID
    queue: asyncio.Queue[str | None]
    seq: int = 0
    closed: bool = False
    close_code: int | None = None
    tasks: list[asyncio.Task[Any]] = field(default_factory=list)

    def envelope(self, type_: str, data: Any) -> str:
        self.seq += 1
        return json.dumps({"type": type_, "seq": self.seq, "ts": _now_iso(), "data": data}, separators=(",", ":"))


class Hub:
    def __init__(self) -> None:
        self.clients: set[Client] = set()
        self._flows: deque[dict[str, Any]] = deque(maxlen=FLOWS_PER_MESSAGE)
        self._flows_pending = 0
        self._last_activity = 0.0
        self._tasks: list[asyncio.Task[Any]] = []
        self._closing: set[asyncio.Task[Any]] = set()
        self.stats_provider: Callable[[], Awaitable[dict[str, Any]]] | None = None
        sessions.on_revoke(self.close_sessions)

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        self._tasks = [
            asyncio.create_task(self._flow_loop()),
            asyncio.create_task(self._stats_loop()),
            asyncio.create_task(self._ping_loop()),
        ]

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        self._tasks = []
        for c in list(self.clients):
            self._close(c, 1001)

    # ------------------------------------------------------------------ publishing (never blocks)

    def publish(self, type_: str, data: Any) -> None:
        self._last_activity = time.monotonic()
        for c in list(self.clients):
            self._offer(c, type_, data)

    def publish_flows(self, flows: list[dict[str, Any]], total: int | None = None) -> None:
        """`flows`: the most recent flows of a batch; `total`: how many the batch had (for `dropped`)."""
        if not flows:
            return
        self._last_activity = time.monotonic()
        self._flows_pending += max(total or 0, len(flows))
        self._flows.extend(flows[-FLOWS_PER_MESSAGE:])

    def _offer(self, c: Client, type_: str, data: Any) -> None:
        if c.closed:
            return
        if c.queue.qsize() >= get_settings().ws_queue_size:
            self._close(c, CLOSE_TOO_SLOW)
            return
        c.queue.put_nowait(c.envelope(type_, data))

    def _close(self, c: Client, code: int) -> None:
        if c.closed:
            return
        c.closed = True
        c.close_code = code
        self.clients.discard(c)
        # Wake the sender, which closes the socket. Drop queued messages first: a slow client gets nothing more.
        while not c.queue.empty():
            c.queue.get_nowait()
        c.queue.put_nowait(None)
        # A sender stuck writing to a client that does not read would never see the None: cancel it, and close
        # the socket here, because a sender cancelled before it ever ran never reaches its own close.
        if code in (CLOSE_TOO_SLOW, CLOSE_BAD_TICKET):
            for t in c.tasks:
                t.cancel()
            with contextlib.suppress(RuntimeError):  # no running loop: nothing to close
                t = asyncio.get_running_loop().create_task(self._force_close(c))
                self._closing.add(t)
                t.add_done_callback(self._closing.discard)

    async def _force_close(self, c: Client) -> None:
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(c.ws.close(code=c.close_code or 1000), timeout=2.0)

    def close_sessions(self, ids: set[uuid.UUID]) -> None:
        for c in list(self.clients):
            if c.session_id in ids:
                self._close(c, CLOSE_BAD_TICKET)

    # ------------------------------------------------------------------ periodic messages

    async def _flow_loop(self) -> None:
        while True:
            await asyncio.sleep(FLOW_INTERVAL_S)
            if not self._flows_pending:
                continue
            flows = list(self._flows)
            dropped = max(0, self._flows_pending - len(flows))
            self._flows.clear()
            self._flows_pending = 0
            for c in list(self.clients):
                self._offer(c, "flows", {"flows": flows, "dropped": dropped})

    async def _stats_loop(self) -> None:
        last_sent = 0.0
        while True:
            await asyncio.sleep(1.0)
            if not self.clients or self.stats_provider is None:
                continue
            now = time.monotonic()
            active = now - self._last_activity < 2.0
            if not active and now - last_sent < 5.0:
                continue
            try:
                stats = await self.stats_provider()
            except Exception:  # noqa: BLE001 - stats are best effort
                log.exception("stats provider failed")
                continue
            last_sent = now
            for c in list(self.clients):
                self._offer(c, "stats", stats)

    async def _ping_loop(self) -> None:
        while True:
            await asyncio.sleep(PING_INTERVAL_S)
            for c in list(self.clients):
                self._offer(c, "ping", {})

    # ------------------------------------------------------------------ one connection

    async def serve(self, ws: WebSocket, user_id: uuid.UUID, session_id: uuid.UUID, hello: dict[str, Any]) -> None:
        c = Client(ws, user_id, session_id, asyncio.Queue())
        c.queue.put_nowait(c.envelope("hello", hello))  # hello is seq 1
        self.clients.add(c)
        sender = asyncio.create_task(self._sender(c))
        c.tasks.append(sender)
        try:
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    break
                # The only client message is {"type": "pong"}; anything else is ignored.
        except Exception:  # noqa: BLE001, S110 - a broken socket ends the connection
            pass
        finally:
            if not c.closed:
                self._close(c, 1000)
            with contextlib.suppress(BaseException):
                await sender

    async def _sender(self, c: Client) -> None:
        try:
            while True:
                item = await c.queue.get()
                if item is None:
                    break
                await c.ws.send_text(item)
        except (Exception, asyncio.CancelledError):  # noqa: BLE001, S110
            pass
        finally:
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(c.ws.close(code=c.close_code or 1000), timeout=2.0)


hub = Hub()

"""WebSocket: hello and seq, ticket and origin checks, live messages, revocation, slow clients (M8)."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import Api, H
from tests.test_ingest import flow

WS = "/api/v1/ws"


def ticket(c: Any) -> str:
    r = c.post("/api/v1/auth/ws-ticket", headers=H)
    assert r.status_code == 200, r.text
    return str(r.json()["ticket"])


def until(ws: Any, kind: str, limit: int = 200) -> list[dict[str, Any]]:
    """Messages up to and including the first of `kind`."""
    seen = []
    for _ in range(limit):
        m = ws.receive_json()
        seen.append(m)
        if m["type"] == kind:
            return seen
    raise AssertionError(f"no {kind} in {[m['type'] for m in seen]}")


def test_hello_seq_and_single_use_ticket(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    t = ticket(c)
    with api.client.websocket_connect(f"{WS}?ticket={t}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello" and hello["seq"] == 1 and hello["ts"].endswith("Z")
        assert hello["data"]["user"]["email"] == "a@x.test" and hello["data"]["server_version"]
    with api.client.websocket_connect(f"{WS}?ticket={t}") as ws, pytest.raises(WebSocketDisconnect) as e:
        ws.receive_json()
    assert e.value.code == 4401
    for url in (WS, f"{WS}?ticket=nope"):
        with api.client.websocket_connect(url) as ws, pytest.raises(WebSocketDisconnect) as e:
            ws.receive_json()
        assert e.value.code == 4401


def test_origin_checked(api: Api) -> None:
    from dectovar.core.config import get_settings

    api.make_user("a@x.test")
    c = api.login("a@x.test")
    with (
        api.client.websocket_connect(f"{WS}?ticket={ticket(c)}", headers={"origin": "https://evil.example"}) as ws,
        pytest.raises(WebSocketDisconnect) as e,
    ):
        ws.receive_json()
    assert e.value.code == 4403
    good = get_settings().allowed_origins[0]
    with api.client.websocket_connect(f"{WS}?ticket={ticket(c)}", headers={"origin": good}) as ws:
        assert ws.receive_json()["type"] == "hello"


def test_live_alert_flows_and_stats(api: Api) -> None:
    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    with api.client.websocket_connect(f"{WS}?ticket={ticket(admin)}") as ws:
        assert ws.receive_json()["type"] == "hello"
        t0 = datetime.now(UTC) - timedelta(seconds=30)
        r = admin.post(
            "/api/v1/ingest", json={"flows": [flow(i, t0) for i in range(40)]}, headers={"X-Sensor-Key": key}
        )
        assert r.status_code == 202
        msgs = until(ws, "alert.created")
        alert = msgs[-1]["data"]
        assert alert["rule_id"] == "ares.port_scan.vertical" and alert["origin"] == "live"
        more = until(ws, "flows")
        f = more[-1]["data"]
        assert 0 < len(f["flows"]) <= 25 and f["dropped"] == 40 - len(f["flows"])
        stats = until(ws, "stats", 50)[-1]["data"]
        assert stats["open_alerts"]["medium"] == 1 and stats["open_incidents"] == 0
        seqs = [m["seq"] for m in msgs + more]
        assert seqs == list(range(2, 2 + len(seqs)))  # strictly consecutive after hello
        # a triage change is published too
        admin.patch(f"/api/v1/alerts/{alert['id']}", json={"status": "acknowledged"}, headers=H)
        upd = until(ws, "alert.updated")[-1]["data"]
        assert upd["id"] == alert["id"] and upd["status"] == "acknowledged"


def test_logout_closes_socket_4401(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    with api.client.websocket_connect(f"{WS}?ticket={ticket(c)}") as ws:
        assert ws.receive_json()["type"] == "hello"
        assert c.post("/api/v1/auth/logout", headers=H).status_code == 204
        with pytest.raises(WebSocketDisconnect) as e:
            for _ in range(20):
                ws.receive_json()
        assert e.value.code == 4401


def test_ticket_of_ended_session_is_refused(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    t = ticket(c)
    c.post("/api/v1/auth/logout", headers=H)
    with api.client.websocket_connect(f"{WS}?ticket={t}") as ws, pytest.raises(WebSocketDisconnect) as e:
        ws.receive_json()
    assert e.value.code == 4401


class StuckSocket:
    """A client that never reads: every send blocks forever."""

    def __init__(self) -> None:
        self.closed_with: int | None = None

    async def send_text(self, _: str) -> None:
        await asyncio.Event().wait()

    async def close(self, code: int = 1000) -> None:
        self.closed_with = code


def test_slow_client_cannot_stall_publishing(api: Api, monkeypatch: Any) -> None:
    from dectovar.core.config import get_settings
    from dectovar.core.ws import CLOSE_TOO_SLOW, Client, Hub

    monkeypatch.setattr(get_settings(), "ws_queue_size", 8)

    async def go() -> tuple[float, bool, int | None, int | None, int]:
        hub = Hub()
        sock = StuckSocket()
        c = Client(sock, uuid.uuid4(), uuid.uuid4(), asyncio.Queue())  # type: ignore[arg-type]
        hub.clients.add(c)
        c.tasks.append(asyncio.create_task(hub._sender(c)))
        fast = Client(StuckSocket(), uuid.uuid4(), uuid.uuid4(), asyncio.Queue())  # type: ignore[arg-type]
        hub.clients.add(fast)
        t = time.perf_counter()
        for i in range(500):
            hub.publish("alert.created", {"i": i})
            if i % 5 == 0:  # the other client keeps up
                while not fast.queue.empty():
                    fast.queue.get_nowait()
        elapsed = time.perf_counter() - t
        await asyncio.sleep(0.05)
        return elapsed, c.closed, c.close_code, sock.closed_with, len(hub.clients)

    elapsed, closed, code, sock_code, remaining = api.run(go)
    assert elapsed < 0.5  # publishing never waited for the stuck client
    assert closed and code == CLOSE_TOO_SLOW == 4408 and sock_code == 4408
    assert remaining == 1  # the client that keeps up stays connected

"""A4: the WebSocket (M8, contract § WebSocket). Live on ws://127.0.0.1:8001/api/v1/ws.

Tickets (missing, wrong, reused, expired), Origin checks, `hello` and `seq`, one event per change for alerts,
incidents, actions and runs (each equal to REST), flow throttling with an honest `dropped`, stats, ping/pong,
sessions that end (logout, deactivation, role change, password change) closing with 4401, and a slow client
closing with 4408.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import ClientConnection, connect

from api.conftest import BASE, Api, fresh_ip, token_for
from api.test_ingest_live import ingest
from api.test_m6_live import attacker, scan_flows
from api.test_runs_live import start, wait

WS = BASE.replace("http://", "ws://") + "/ws"
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


def tok(api: Api) -> str:
    return str(api.c.headers["Authorization"].split(" ", 1)[1])


def ticket(token: str) -> str:
    r = httpx.post(
        BASE + "/auth/ws-ticket", headers={"Authorization": f"Bearer {token}", "X-Requested-With": "dectovar"}
    )
    assert r.status_code in (200, 201), r.text
    body = r.json()
    assert body["expires_in"] == 30 and body["ticket"]
    return str(body["ticket"])


class Listener:
    """A connected socket read on a thread; answers pings, records every message and the close code."""

    def __init__(self, token: str, origin: str | None = "http://127.0.0.1:3001", reply_pong: bool = True) -> None:
        hdrs = {"Origin": origin} if origin else {}
        self.ws: ClientConnection = connect(
            f"{WS}?ticket={ticket(token)}", additional_headers=hdrs, open_timeout=5, origin=None
        )
        self.msgs: list[dict[str, Any]] = []
        self.arrived: list[float] = []
        self.close_code: int | None = None
        self.reply_pong = reply_pong
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        try:
            for raw in self.ws:
                m = json.loads(raw)
                self.msgs.append(m)
                self.arrived.append(time.monotonic())
                if m["type"] == "ping" and self.reply_pong:
                    self.ws.send(json.dumps({"type": "pong"}))
        except ConnectionClosed:
            pass
        self.close_code = self.ws.close_code

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [m for m in self.msgs if m["type"] == kind]

    def wait_for(self, pred: Any, timeout: float = 8) -> dict[str, Any]:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for m in list(self.msgs):
                if pred(m):
                    return m
            time.sleep(0.05)
        raise AssertionError(f"no matching message in {timeout} s; got {[m['type'] for m in self.msgs][-15:]}")

    def wait_closed(self, timeout: float = 8) -> int | None:
        self._t.join(timeout)
        return self.close_code

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass
        self._t.join(2)


def closed_with(url: str, headers: dict[str, str] | None = None) -> int | None:
    """Connect and report the close code (or the HTTP status if the upgrade itself is refused)."""
    try:
        with connect(url, additional_headers=headers or {}, open_timeout=5, origin=None) as ws:
            try:
                while True:
                    ws.recv(timeout=5)
            except ConnectionClosed:
                return ws.close_code
            except TimeoutError:
                return None
    except InvalidStatus as e:
        return e.response.status_code


@pytest.fixture(scope="module")
def sensor(admin: Api) -> Iterator[dict[str, Any]]:
    s = admin.post("/sensors", json={"name": f"qa-ws-{uuid.uuid4().hex[:6]}"}).json()
    yield s
    admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


@pytest.fixture
def analyst(spec: dict[str, Any], make_user: Any) -> Any:
    u = make_user("analyst")
    return u, Api(spec, token=token_for(u.email, u.password))


# ---------------------------------------------------------------- tickets and origin


def test_ticket_required_and_single_use(analyst: Any) -> None:
    _, an = analyst
    assert closed_with(WS) in (4401, 401, 403), "no ticket"
    assert closed_with(f"{WS}?ticket=not-a-ticket") in (4401, 401, 403), "made-up ticket"
    t = ticket(tok(an))
    with connect(f"{WS}?ticket={t}", open_timeout=5, origin=None) as ws:
        assert json.loads(ws.recv(timeout=5))["type"] == "hello"
        assert closed_with(f"{WS}?ticket={t}") in (4401, 401, 403), "a ticket was accepted twice"


def test_ticket_needs_a_session() -> None:
    r = httpx.post(BASE + "/auth/ws-ticket", headers={"X-Requested-With": "dectovar"})
    assert r.status_code == 401


@pytest.mark.slow
def test_ticket_expires_after_30_s(analyst: Any) -> None:
    _, an = analyst
    t = ticket(tok(an))
    time.sleep(31)
    assert closed_with(f"{WS}?ticket={t}") in (4401, 401, 403), "a 31 s old ticket was accepted"


@pytest.mark.parametrize(
    "origin, ok",
    [
        ("http://127.0.0.1:3001", True),
        (None, True),
        ("http://evil.example", False),
        ("http://127.0.0.1:3001.evil.example", False),
        ("null", False),
    ],
)
def test_origin_checked(analyst: Any, origin: str | None, ok: bool) -> None:
    _, an = analyst
    hdrs = {"Origin": origin} if origin else {}
    code = closed_with(f"{WS}?ticket={ticket(tok(an))}", hdrs)
    if ok:
        assert code is None, f"origin {origin!r} refused with {code}"
    else:
        assert code in (4403, 403), f"origin {origin!r}: {code}"


# ---------------------------------------------------------------- hello, seq, envelope


def test_hello_seq_and_envelope(analyst: Any, spec: dict[str, Any], sensor: dict[str, Any]) -> None:
    u, an = analyst
    ws = Listener(tok(an))
    try:
        hello = ws.wait_for(lambda m: m["type"] == "hello")
        assert hello["seq"] == 1 and ws.msgs[0] is hello
        assert hello["data"]["user"]["email"] == u.email and hello["data"]["server_version"]
        ingest(spec, sensor["key"], {"flows": scan_flows(attacker())})
        ws.wait_for(lambda m: m["type"] == "alert.created")
        time.sleep(1.5)
        seqs = [m["seq"] for m in ws.msgs]
        assert seqs == list(range(1, len(seqs) + 1)), f"seq not 1,2,3,…: {seqs[:30]}"
        for m in ws.msgs:
            assert set(m) == {"type", "seq", "ts", "data"}, m.keys()
            assert ISO.match(m["ts"]), m["ts"]
    finally:
        ws.close()


def test_two_connections_have_their_own_seq(analyst: Any) -> None:
    _, an = analyst
    a, b = Listener(tok(an)), Listener(tok(an))
    try:
        assert a.wait_for(lambda m: m["type"] == "hello")["seq"] == 1
        assert b.wait_for(lambda m: m["type"] == "hello")["seq"] == 1
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------- one event per change, equal to REST


def same(ws_obj: dict[str, Any], rest: dict[str, Any], keys: list[str]) -> None:
    diff = {k: (ws_obj.get(k), rest.get(k)) for k in keys if ws_obj.get(k) != rest.get(k)}
    assert not diff, f"socket and REST disagree: {diff}"


def test_alert_and_incident_events(analyst: Any, spec: dict[str, Any], sensor: dict[str, Any]) -> None:
    _, an = analyst
    ws = Listener(tok(an))
    try:
        src = attacker()
        ingest(spec, sensor["key"], {"flows": scan_flows(src)})
        created = ws.wait_for(
            lambda m: (
                m["type"] == "alert.created"
                and m["data"]["src_ip"] == src
                and m["data"]["rule_id"] == "ares.port_scan.vertical"
            )
        )["data"]
        rest = an.get(f"/alerts/{created['id']}", template="/alerts/{id}").json()
        same(created, rest, ["id", "rule_id", "severity", "origin", "src_ip", "dst_ip", "run_id", "first_seen"])
        n_created = sum(m["data"]["id"] == created["id"] for m in ws.of("alert.created"))
        assert n_created == 1, f"alert.created sent {n_created} times for one alert"
        an.patch(f"/alerts/{created['id']}", template="/alerts/{id}", json={"status": "acknowledged"})
        upd = ws.wait_for(
            lambda m: (
                m["type"] == "alert.updated"
                and m["data"]["id"] == created["id"]
                and m["data"]["status"] == "acknowledged"
            )
        )
        assert upd["data"]["status"] == "acknowledged"
        inc = an.post("/incidents", json={"title": "qa ws", "severity": "medium", "alert_ids": [created["id"]]}).json()
        ws.wait_for(lambda m: m["type"] == "incident.created" and m["data"]["id"] == inc["id"])
        an.patch(f"/incidents/{inc['id']}", template="/incidents/{id}", json={"status": "investigating"})
        iu = ws.wait_for(
            lambda m: (
                m["type"] == "incident.updated"
                and m["data"]["id"] == inc["id"]
                and m["data"]["status"] == "investigating"
            )
        )
        same(
            iu["data"],
            an.get(f"/incidents/{inc['id']}", template="/incidents/{id}").json(),
            ["id", "ref", "status", "severity", "origin"],
        )
        act = an.post(
            f"/incidents/{inc['id']}/actions",
            template="/incidents/{id}/actions",
            json={"title": "qa ws action", "rationale": "r", "disruptive": False},
        ).json()
        ws.wait_for(
            lambda m: (
                m["type"] == "action.updated" and m["data"]["id"] == act["id"] and m["data"]["status"] == "proposed"
            )
        )
    finally:
        ws.close()


def test_run_events(analyst: Any, admin: Api) -> None:
    _, an = analyst
    ws = Listener(tok(an))
    runs: list[str] = []
    try:
        run = start(an, runs, "port_scan", speed=20, seed=3)
        ws.wait_for(lambda m: m["type"] == "run.updated" and m["data"]["id"] == run["id"])
        done = wait(an, run["id"], ("completed", "failed"))
        last = ws.wait_for(
            lambda m: (
                m["type"] == "run.updated" and m["data"]["id"] == run["id"] and m["data"]["status"] == done["status"]
            ),
            timeout=10,
        )
        assert last["data"]["status"] == "completed"
        sim = [m["data"] for m in ws.of("alert.created") if m["data"].get("run_id") == run["id"]]
        rest = an.get("/alerts", params={"run_id": run["id"], "limit": 200}).json()
        assert {a["id"] for a in sim} == {a["id"] for a in rest["items"]}, "run alerts on the socket != REST"
        assert all(a["origin"] == "simulation" for a in sim)
    finally:
        ws.close()
        for rid in runs:
            admin.c.delete(f"/runs/{rid}")


# ---------------------------------------------------------------- flows and stats


def test_flows_are_throttled_and_dropped_is_honest(analyst: Any, spec: dict[str, Any], sensor: dict[str, Any]) -> None:
    _, an = analyst
    ws = Listener(tok(an))
    try:
        ws.wait_for(lambda m: m["type"] == "hello")
        t_send = time.monotonic()
        sent = 0
        for _ in range(3):
            fl = scan_flows(attacker(), ports=1000, ago_s=20)
            assert ingest(spec, sensor["key"], {"flows": fl}).status_code == 202
            sent += len(fl)
        time.sleep(3)
        frames = [(t, m) for t, m in zip(ws.arrived, ws.msgs, strict=True) if m["type"] == "flows" and t >= t_send]
        assert frames, "no flows frames"
        assert all(len(m["data"]["flows"]) <= 25 for _, m in frames), "a frame with more than 25 flows"
        times = [t for t, _ in frames]
        worst = max(sum(1 for x in times if s <= x < s + 1) for s in times)
        assert worst <= 4, f"{worst} flows frames within one second"
        shown = sum(len(m["data"]["flows"]) for _, m in frames)
        dropped = sum(m["data"]["dropped"] for _, m in frames)
        assert shown + dropped == sent, f"shown {shown} + dropped {dropped} != sent {sent}"
    finally:
        ws.close()


def test_stats_cadence_and_counts(analyst: Any) -> None:
    _, an = analyst
    ws = Listener(tok(an))
    try:
        time.sleep(11)
        stats = ws.of("stats")
        assert stats, "no stats in 11 s"
        gaps = [
            b - a
            for a, b in zip(
                [t for t, m in zip(ws.arrived, ws.msgs, strict=True) if m["type"] == "stats"],
                [t for t, m in zip(ws.arrived, ws.msgs, strict=True) if m["type"] == "stats"][1:],
                strict=False,
            )
        ]
        assert all(0.7 < g < 5.8 for g in gaps), f"stats gaps {gaps}"
        last = stats[-1]["data"]
        want = {
            s: an.get(
                "/alerts", params={"severity": s, "status": ["open", "acknowledged", "escalated"], "limit": 1}
            ).json()["total"]
            for s in last["open_alerts"]
        }
        assert last["open_alerts"] == want, f"stats open_alerts {last['open_alerts']} != /alerts {want}"
        open_inc = an.get("/incidents", params={"status": ["open", "investigating", "contained"], "limit": 1}).json()
        assert last["open_incidents"] == open_inc["total"]
    finally:
        ws.close()


@pytest.mark.slow
def test_ping_every_20_s(analyst: Any) -> None:
    _, an = analyst
    ws = Listener(tok(an))
    try:
        ws.wait_for(lambda m: m["type"] == "ping", timeout=25)
        assert ws.close_code is None
    finally:
        ws.close()


# ---------------------------------------------------------------- sessions that end close the socket


def _session(spec: dict[str, Any], make_user: Any, role: str = "analyst") -> tuple[Any, Api, Listener]:
    u = make_user(role)
    api = Api(spec, token=token_for(u.email, u.password))
    ws = Listener(tok(api))
    ws.wait_for(lambda m: m["type"] == "hello")
    return u, api, ws


def test_logout_closes_socket(spec: dict[str, Any], make_user: Any) -> None:
    _, api, ws = _session(spec, make_user)
    httpx.post(BASE + "/auth/logout", headers={"Authorization": f"Bearer {tok(api)}", "X-Requested-With": "dectovar"})
    assert ws.wait_closed() == 4401, f"after logout the socket is {'open' if ws.close_code is None else ws.close_code}"


@pytest.mark.parametrize("change", ["deactivate", "role"])
def test_admin_change_closes_socket(spec: dict[str, Any], make_user: Any, admin: Api, change: str) -> None:
    u, _, ws = _session(spec, make_user)
    body = {"is_active": False} if change == "deactivate" else {"role": "viewer"}
    assert admin.patch(f"/users/{u.id}", template="/users/{id}", json=body).status_code == 200
    assert ws.wait_closed() == 4401, (
        f"after {change} the socket is {'open' if ws.close_code is None else ws.close_code}"
    )


def test_password_change_closes_other_sessions_sockets(spec: dict[str, Any], make_user: Any) -> None:
    u, api, ws = _session(spec, make_user)
    keeper = token_for(u.email, u.password)
    r = httpx.post(
        BASE + "/auth/change-password",
        headers={"Authorization": f"Bearer {keeper}", "X-Requested-With": "dectovar", "X-Forwarded-For": fresh_ip()},
        json={"current_password": u.password, "new_password": secrets.token_urlsafe(18)},
    )
    assert r.status_code == 204, r.text
    assert ws.wait_closed() == 4401, "another session's socket stayed open after a password change"


# ---------------------------------------------------------------- slow client


@pytest.mark.slow
def test_slow_client_is_closed_4408(analyst: Any, spec: dict[str, Any], sensor: dict[str, Any]) -> None:
    """Never read: the server must close with 4408 once more than 256 messages wait. The kernel buffers some
    messages first, so we send several thousand events' worth of alerts and allow time."""
    _, an = analyst
    ws = connect(f"{WS}?ticket={ticket(tok(an))}", open_timeout=5, origin=None, max_queue=None)
    try:
        t0 = datetime.now(UTC) - timedelta(seconds=30)
        for b in range(8):
            fl = [
                {
                    "ts": (t0 + timedelta(milliseconds=i)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                    "src_ip": f"10.20.{10 + b}.{1 + i % 250}",
                    "dst_ip": f"198.51.100.{1 + i // 4 % 250}",
                    "src_port": 30000 + i,
                    "dst_port": 4444,
                    "protocol": "tcp",
                    "service": None,
                    "duration_ms": 10,
                    "bytes_out": 100,
                    "bytes_in": 100,
                    "packets_out": 2,
                    "packets_in": 2,
                    "conn_state": "SF",
                }
                for i in range(1000)
            ]
            ingest(spec, sensor["key"], {"flows": fl})
        time.sleep(5)
        code = None
        try:
            while True:
                ws.recv(timeout=5)
        except ConnectionClosed:
            code = ws.close_code
        except TimeoutError:
            code = None
        assert code == 4408, f"slow client not closed with 4408 (close code {code})"
    finally:
        ws.close()

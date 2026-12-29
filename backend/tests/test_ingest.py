"""POST /ingest and the pipeline: key check, batch limits, row-by-row rejection, persistence, alerts."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from dectovar import models
from tests.conftest import Api, H

INGEST = "/api/v1/ingest"


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def flow(i: int, t0: datetime, **kw: Any) -> dict[str, Any]:
    d = {
        "ts": iso(t0 + timedelta(milliseconds=10 * i)),
        "src_ip": "198.51.100.9",
        "dst_ip": "10.0.0.10",
        "src_port": 40000 + (i % 20000),
        "dst_port": 1 + (i % 1000),
        "protocol": "tcp",
        "service": None,
        "duration_ms": 1.5,
        "bytes_out": 60,
        "bytes_in": 0,
        "packets_out": 1,
        "packets_in": 0,
        "conn_state": "S0",
    }
    d.update(kw)
    return d


def setup(api: Api) -> tuple[Any, str]:
    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    return admin, api.sensor_key(admin)


def count(api: Api, model: Any, *where: Any) -> int:
    async def q(s: Any) -> int:
        return int((await s.execute(select(func.count()).select_from(model).where(*where))).scalar_one())

    return api.db(q)


def test_d7_key_checked_first(api: Api) -> None:
    admin, key = setup(api)
    c = api.new_client()
    body = {"flows": [flow(0, datetime.now(UTC))]}
    assert c.post(INGEST, json=body).status_code == 401
    assert c.post(INGEST, json=body, headers={"X-Sensor-Key": "dvs_wrong"}).status_code == 401
    assert c.post(INGEST, json=body, headers=api.bearer("admin@x.test")).status_code == 401
    sensors = admin.get("/api/v1/sensors").json()["items"]
    admin.delete(f"/api/v1/sensors/{sensors[0]['id']}", headers=H)
    r = c.post(INGEST, json=body, headers={"X-Sensor-Key": key})
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"


def test_thousand_events_accepted_and_1001_rejected(api: Api) -> None:
    _, key = setup(api)
    c = api.new_client()
    t0 = datetime.now(UTC) - timedelta(minutes=2)
    body = {
        "flows": [flow(i, t0) for i in range(900)],
        "auth_events": [
            {
                "ts": iso(t0),
                "src_ip": "198.51.100.9",
                "dst_ip": "10.0.0.10",
                "dst_port": 22,
                "service": "ssh",
                "username": "root",
                "outcome": "failure",
            }
            for _ in range(100)
        ],
    }
    t = time.perf_counter()
    r = c.post(INGEST, json=body, headers={"X-Sensor-Key": key})
    elapsed = time.perf_counter() - t
    assert r.status_code == 202, r.text
    assert r.json() == {"accepted": 1000, "rejected": []}
    assert count(api, models.Flow) == 900 and count(api, models.AuthEvent) == 100
    assert count(api, models.Flow, models.Flow.origin != "live") == 0
    assert elapsed < 5.0
    body["flows"].append(flow(5000, t0))
    r = c.post(INGEST, json=body, headers={"X-Sensor-Key": key})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_bad_rows_are_reported_individually(api: Api) -> None:
    _, key = setup(api)
    c = api.new_client()
    now = datetime.now(UTC)
    good = flow(0, now - timedelta(seconds=5))
    rows = [
        good,
        {**good, "src_ip": "not-an-ip"},
        {**good, "ts": "2026-01-05T10:00:00"},  # no offset
        {**good, "ts": iso(now + timedelta(minutes=10))},  # future
        {**good, "ts": "2001-01-01T00:00:00+02:00"},  # far past: accepted
        {**good, "origin": "simulation"},  # a sensor cannot claim another origin
        {**good, "dst_port": 70000},
    ]
    r = c.post(INGEST, json={"flows": rows, "auth_events": [{"ts": iso(now)}]}, headers={"X-Sensor-Key": key})
    assert r.status_code == 202
    body = r.json()
    assert body["accepted"] == 2
    rej = {(x["kind"], x["index"]) for x in body["rejected"]}
    assert rej == {("flow", 1), ("flow", 2), ("flow", 3), ("flow", 5), ("flow", 6), ("auth_event", 0)}
    assert all(x["reason"] for x in body["rejected"])


def test_envelope_errors(api: Api) -> None:
    _, key = setup(api)
    c = api.new_client()
    k = {"X-Sensor-Key": key}
    assert c.post(INGEST, content=b"not json", headers={**k, "Content-Type": "application/json"}).status_code == 422
    assert c.post(INGEST, json=[], headers=k).status_code == 422
    assert c.post(INGEST, json={"flows": {}}, headers=k).status_code == 422
    assert c.post(INGEST, json={"flows": [], "extra": 1}, headers=k).status_code == 422
    assert c.post(INGEST, json={}, headers=k).json() == {"accepted": 0, "rejected": []}


def test_ingest_raises_alert_and_discovers_assets(api: Api) -> None:
    admin, key = setup(api)
    c = api.new_client()
    t0 = datetime.now(UTC) - timedelta(seconds=30)
    # two batches: the threshold is crossed in the second
    c.post(INGEST, json={"flows": [flow(i, t0) for i in range(10)]}, headers={"X-Sensor-Key": key})
    assert count(api, models.Alert) == 0
    c.post(INGEST, json={"flows": [flow(i, t0) for i in range(10, 40)]}, headers={"X-Sensor-Key": key})
    assert count(api, models.Alert) == 1

    async def get(s: Any) -> models.Alert:
        return (await s.execute(select(models.Alert))).scalar_one()

    a = api.db(get)
    assert a.rule_id == "ares.port_scan.vertical" and a.origin == "live" and a.event_count == 40
    assert a.detection_latency_ms >= 0
    obs = {o["key"]: o for o in a.evidence["observations"]}
    assert obs["distinct_ports"]["threshold"] == 15
    assert count(api, models.Asset, models.Asset.ip == "10.0.0.10", models.Asset.origin == "live") == 1
    assert count(api, models.Asset, models.Asset.ip == "198.51.100.9") == 0  # external: not an asset
    flows = admin.get("/api/v1/flows?window=15m&dst_ip=10.0.0.10&limit=5").json()
    assert flows["total"] == 40 and len(flows["items"]) == 5 and flows["items"][0]["origin"] == "live"
    assert flows["items"][0]["ts"] >= flows["items"][1]["ts"]
    sensors = admin.get("/api/v1/sensors").json()["items"]
    assert sensors[0]["state"] == "online" and sensors[0]["events_24h"] == 40


def test_d6_bearer_logout_ends_token(api: Api) -> None:
    api.make_user("a@x.test")
    auth = api.bearer("a@x.test")
    c = api.new_client()
    assert c.get("/api/v1/auth/me", headers=auth).status_code == 200
    assert c.post("/api/v1/auth/logout", headers=auth).status_code == 204
    assert c.get("/api/v1/auth/me", headers=auth).status_code == 401


def test_d5_seed_demo_enables_demo_login(api: Api) -> None:
    from dectovar.seed import ensure_demo_user

    api.run(ensure_demo_user)
    r = api.new_client().post("/api/v1/auth/demo", headers=H)
    assert r.status_code == 200 and r.json()["user"]["is_demo"] is True


def test_d8_failed_commit_does_not_lose_the_alert(api: Api, monkeypatch: Any) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    from dectovar.core.ws import hub
    from dectovar.orchestrator.pipeline import pipeline

    _, key = setup(api)
    # record everything the WebSocket hub is asked to send, as if a browser were connected
    sent: list[tuple[str, Any]] = []
    monkeypatch.setattr(hub, "clients", {object()})
    monkeypatch.setattr(hub, "publish", lambda kind, data: sent.append((kind, data)))
    monkeypatch.setattr(hub, "publish_flows", lambda flows, total=None: sent.append(("flows", total)))
    assert pipeline.notifier is not None
    c = api.new_client(raise_server_exceptions=False)
    k = {"X-Sensor-Key": key}
    t0 = datetime.now(UTC) - timedelta(seconds=60)
    assert c.post(INGEST, json={"flows": [flow(i, t0) for i in range(10)]}, headers=k).status_code == 202

    real = AsyncSession.commit
    state = {"fail": True}

    async def flaky(self: AsyncSession) -> None:
        if state["fail"]:
            state["fail"] = False
            raise RuntimeError("simulated commit failure")
        await real(self)

    assert sent == [("flows", 10)]
    monkeypatch.setattr(AsyncSession, "commit", flaky)
    assert c.post(INGEST, json={"flows": [flow(i, t0) for i in range(10, 40)]}, headers=k).status_code == 500
    monkeypatch.setattr(AsyncSession, "commit", real)
    assert count(api, models.Alert) == 0 and count(api, models.Flow) == 10
    assert sent == [("flows", 10)]  # nothing at all went out for the rolled-back batch: no flows, no alert.created
    # the sensor resends (or the attack continues): the alert is created, not "updated" into nothing
    r = c.post(INGEST, json={"flows": [flow(i, t0) for i in range(40, 45)]}, headers=k)
    assert r.status_code == 202
    assert count(api, models.Alert) == 1
    created = [d for kind, d in sent if kind == "alert.created"]
    assert len(created) == 1 and sent[1] == ("flows", 5)
    async def ids(db: Any) -> list[str]:
        return [str(x) for x in (await db.execute(select(models.Alert.id))).scalars()]

    assert [created[0]["id"]] == api.db(ids)  # the one alert.created is the committed alert


def test_seed_demo_fails_visibly(api: Api, monkeypatch: Any, capsys: Any) -> None:
    import dectovar.runs.seed as rs
    from dectovar.seed import seed_demo

    async def boom(user: Any) -> int:
        raise RuntimeError("simulated step failure")

    monkeypatch.setattr(rs, "seed_runs", boom)
    assert api.run(lambda: seed_demo(with_runs=True)) == 1
    assert "demo runs failed" in capsys.readouterr().err

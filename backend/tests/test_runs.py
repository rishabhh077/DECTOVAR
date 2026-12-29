"""Runs: start, 409 while running, time shift, determinism across speeds, stop, delete isolation."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from dectovar import models
from tests.conftest import Api, H


def wait_done(c: Any, run_id: str, timeout: float = 30.0) -> dict[str, Any]:
    t = time.time()
    while time.time() - t < timeout:
        r = c.get(f"/api/v1/runs/{run_id}").json()
        if r["status"] != "running":
            return r
        time.sleep(0.2)
    raise AssertionError("run did not finish")


def count(api: Api, model: Any, *where: Any) -> int:
    async def q(s: Any) -> int:
        return int((await s.execute(select(func.count()).select_from(model).where(*where))).scalar_one())

    return api.db(q)


def alerts_of(api: Api, run_id: str) -> list[models.Alert]:
    async def q(s: Any) -> list[models.Alert]:
        import uuid

        return list(
            (
                await s.execute(
                    select(models.Alert)
                    .where(models.Alert.run_id == uuid.UUID(run_id))
                    .order_by(models.Alert.first_seen)
                )
            ).scalars()
        )

    return api.db(q)


def test_scenarios_listed(api: Api) -> None:
    api.make_user("v@x.test", "viewer")
    body = api.login("v@x.test").get("/api/v1/scenarios").json()
    ids = {s["id"] for s in body["items"]}
    assert ids == {
        "baseline",
        "port_scan",
        "horizontal_sweep",
        "ssh_brute_force",
        "credential_compromise",
        "data_exfiltration",
        "multi_stage",
    }
    assert body["total"] == 7 and all(s["events"] > 0 and s["kind"] == "simulation" for s in body["items"])


def test_run_lifecycle_and_time_shift(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    api.make_user("v@x.test", "viewer")
    c = api.login("a@x.test")
    assert (
        api.login("v@x.test")
        .post("/api/v1/runs", json={"scenario_id": "port_scan", "speed": 20}, headers=H)
        .status_code
        == 403
    )
    assert c.post("/api/v1/runs", json={"scenario_id": "nope", "speed": 20}, headers=H).status_code == 404
    assert c.post("/api/v1/runs", json={"scenario_id": "port_scan", "speed": 3}, headers=H).status_code == 422
    r = c.post("/api/v1/runs", json={"scenario_id": "port_scan", "speed": 20, "seed": 5}, headers=H)
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["status"] == "running" and run["started_by"]["name"] == "a"
    assert c.post("/api/v1/runs", json={"scenario_id": "baseline", "speed": 20}, headers=H).status_code == 409
    assert c.delete(f"/api/v1/runs/{run['id']}", headers=H).status_code == 409
    done = wait_done(c, run["id"])
    assert done["status"] == "completed" and done["progress"] == 1.0 and done["events_emitted"] > 800
    assert done["alerts_created"] >= 1
    started = datetime.fromisoformat(run["started_at"].replace("Z", "+00:00"))

    async def maxts(s: Any) -> datetime:
        return (await s.execute(select(func.max(models.Flow.ts)))).scalar_one()

    last = api.db(maxts)
    assert last <= started + timedelta(milliseconds=1)  # never in the future
    a = alerts_of(api, run["id"])
    assert {x.rule_id for x in a} >= {"ares.port_scan.vertical"}
    assert all(x.origin == "simulation" for x in a)
    flows = c.get(f"/api/v1/flows?window=15m&origin=simulation&run_id={run['id']}&limit=1").json()
    auths = c.get("/api/v1/auth-events?window=15m&origin=simulation&limit=1").json()
    assert flows["total"] + auths["total"] == done["events_emitted"]


def _fingerprint(api: Api, run_id: str) -> list[tuple[Any, ...]]:
    import uuid

    async def q(s: Any) -> datetime:
        return (await s.get(models.Run, uuid.UUID(run_id))).started_at

    st = api.db(q)
    return [
        (
            x.rule_id,
            x.src_ip,
            x.dst_ip,
            round((x.first_seen - st).total_seconds(), 3),
            round((x.last_seen - st).total_seconds(), 3),
            x.event_count,
        )
        for x in alerts_of(api, run_id)
    ]


def test_same_seed_same_alerts_at_different_speeds(api: Api) -> None:
    from dectovar.runs.engine import manager

    api.make_user("a@x.test", "analyst")
    c = api.login("a@x.test")
    r1 = c.post(
        "/api/v1/runs", json={"scenario_id": "credential_compromise", "speed": 20, "seed": 11}, headers=H
    ).json()
    wait_done(c, r1["id"], 40)

    # same scenario and seed, much faster than the API allows, through the same engine
    async def fast(s: Any) -> str:
        run = models.Run(
            scenario_id="credential_compromise",
            scenario_name="x",
            kind="simulation",
            status="running",
            speed=1000,
            seed=11,
            started_at=datetime.now(UTC),
        )
        s.add(run)
        await s.flush()
        return str(run.id), run.started_at

    rid2, st2 = api.db(fast)
    import uuid

    async def go() -> None:
        manager.start(uuid.UUID(rid2), "credential_compromise", 11, 1000, st2)

    api.run(go)
    wait_done(c, rid2, 40)
    f1 = _fingerprint(api, r1["id"])
    f2 = _fingerprint(api, rid2)
    assert f1 and f1 == f2
    assert {x[0] for x in f1} == {"ares.brute_force.auth", "ares.brute_force.success"}


def test_stop_and_permissions(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    api.make_user("b@x.test", "analyst")
    api.make_user("admin@x.test", "admin")
    a, b, admin = api.login("a@x.test"), api.login("b@x.test"), api.login("admin@x.test")
    run = a.post("/api/v1/runs", json={"scenario_id": "multi_stage", "speed": 1}, headers=H).json()
    assert b.post(f"/api/v1/runs/{run['id']}/stop", headers=H).status_code == 403
    r = admin.post(f"/api/v1/runs/{run['id']}/stop", headers=H)
    assert r.status_code == 200 and r.json()["status"] == "stopped"
    assert a.post(f"/api/v1/runs/{run['id']}/stop", headers=H).status_code == 409
    assert b.delete(f"/api/v1/runs/{run['id']}", headers=H).status_code == 403
    assert a.delete(f"/api/v1/runs/{run['id']}", headers=H).status_code == 204
    assert a.get(f"/api/v1/runs/{run['id']}").status_code == 404


def test_delete_never_touches_live_data(api: Api) -> None:
    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    now = datetime.now(UTC) - timedelta(seconds=20)
    # live scan of the same server the simulation uses
    flows = [
        {
            "ts": (now + timedelta(milliseconds=i)).isoformat(),
            "src_ip": "198.51.100.23",
            "dst_ip": "10.42.0.10",
            "src_port": 40000,
            "dst_port": 100 + i,
            "protocol": "tcp",
            "duration_ms": 1,
            "bytes_out": 40,
            "bytes_in": 0,
            "packets_out": 1,
            "packets_in": 0,
            "conn_state": "S0",
        }
        for i in range(30)
    ]
    assert admin.post("/api/v1/ingest", json={"flows": flows}, headers={"X-Sensor-Key": key}).status_code == 202
    run = admin.post("/api/v1/runs", json={"scenario_id": "port_scan", "speed": 20, "seed": 1}, headers=H).json()
    wait_done(admin, run["id"])
    live_alerts = count(api, models.Alert, models.Alert.origin == "live")
    assert live_alerts == 1
    assert count(api, models.Alert, models.Alert.origin == "simulation") >= 1
    # the live and simulated scans of the same pair are separate alerts (no mixing of contexts)
    assert admin.delete(f"/api/v1/runs/{run['id']}", headers=H).status_code == 204
    assert count(api, models.Flow, models.Flow.origin == "simulation") == 0
    assert count(api, models.Alert, models.Alert.origin == "simulation") == 0
    assert count(api, models.Asset, models.Asset.origin == "simulation") == 0
    assert count(api, models.Flow, models.Flow.origin == "live") == 30
    assert count(api, models.Alert, models.Alert.origin == "live") == live_alerts
    assert count(api, models.Asset, models.Asset.origin == "live", models.Asset.ip == "10.42.0.10") == 1

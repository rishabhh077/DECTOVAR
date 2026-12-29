"""M7 runs and the flow half of P-7 (C1 isolation), live on 127.0.0.1:8001.

Only one run may go at a time on the server, so every test stops and deletes what it started.
The alert half of P-7 (a run's alerts never merge with live ones) waits for GET /alerts.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Any

import httpx
import pytest

from api.conftest import BASE, Account, Api, token_for
from api.test_ingest_live import flow as live_flow
from api.test_ingest_live import ingest

FLOW_FIELDS = (
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "service",
    "duration_ms",
    "bytes_out",
    "bytes_in",
    "packets_out",
    "packets_in",
    "conn_state",
)


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


@pytest.fixture(scope="module")
def people(spec: dict[str, Any], make_user: Any) -> dict[str, Api]:
    out = {}
    for name, role in (("a1", "analyst"), ("a2", "analyst"), ("viewer", "viewer")):
        u: Account = make_user(role)
        out[name] = Api(spec, token=token_for(u.email, u.password))
    return out


@pytest.fixture
def runs(admin: Api) -> Any:
    """Collects run ids; stops and deletes them after the test, whatever happened."""
    ids: list[str] = []
    yield ids
    for rid in ids:
        admin.c.post(f"/runs/{rid}/stop")
        wait(admin, rid, ("completed", "stopped", "failed"), timeout=30)
        admin.c.delete(f"/runs/{rid}")


def wait(api: Api, rid: str, states: tuple[str, ...], timeout: float = 90) -> dict[str, Any]:
    end = time.monotonic() + timeout
    while True:
        r = api.c.get(f"/runs/{rid}")
        if r.status_code == 404:
            return {}
        run = dict(r.json())
        if run["status"] in states or time.monotonic() > end:
            return run
        time.sleep(0.5)


def start(
    api: Api, runs: list[str], scenario: str = "port_scan", speed: int = 20, seed: int | None = 7
) -> dict[str, Any]:
    body: dict[str, Any] = {"scenario_id": scenario, "speed": speed}
    if seed is not None:
        body["seed"] = seed
    r = api.post("/runs", json=body)
    assert r.status_code == 201, r.text
    runs.append(r.json()["id"])
    return dict(r.json())


def run_flows(api: Api, rid: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    while True:
        page = api.get("/flows", params={"run_id": rid, "limit": 200, "offset": len(out)}).json()
        out += page["items"]
        if not page["items"] or len(out) >= page["total"]:
            return out


def scenario(api: Api, sid: str) -> dict[str, Any]:
    return next(s for s in api.get("/scenarios").json()["items"] if s["id"] == sid)


def test_scenarios_listed(admin: Api) -> None:
    ids = {s["id"] for s in admin.get("/scenarios").json()["items"]}
    assert ids == {
        "baseline",
        "port_scan",
        "horizontal_sweep",
        "ssh_brute_force",
        "credential_compromise",
        "data_exfiltration",
        "multi_stage",
    }


def test_run_lifecycle_and_events(people: dict[str, Api], runs: list[str], admin: Api) -> None:
    a1 = people["a1"]
    run = start(a1, runs)
    assert run["status"] == "running" and run["speed"] == 20 and run["kind"] == "simulation"
    assert a1.post("/runs", json={"scenario_id": "baseline", "speed": 20}).status_code == 409
    done = wait(a1, run["id"], ("completed", "failed"))
    assert done["status"] == "completed", done
    assert done["progress"] == 1 and done["finished_at"] is not None and done["error"] is None
    sc = scenario(a1, "port_scan")
    assert done["events_emitted"] == sc["events"]
    flows = run_flows(a1, run["id"])
    assert flows and all(f["origin"] == "simulation" and f["run_id"] == run["id"] for f in flows)
    started = ts(done["started_at"])
    latest = max(ts(f["ts"]) for f in flows)
    assert latest <= started, "event times must never be after the run started (never in the future)"
    assert (started - latest).total_seconds() < 5, "the last event should fall at started_at"
    assert all(ts(f["ts"]) <= ts(f["received_at"]) for f in flows), "an event received before it happened"


@pytest.mark.parametrize(
    "body",
    [
        {"scenario_id": "port_scan", "speed": 2},
        {"scenario_id": "port_scan", "speed": 0},
        {"scenario_id": "port_scan", "speed": 100},
        {"scenario_id": "port_scan"},
        {"scenario_id": "port_scan", "speed": 20, "extra": 1},
    ],
)
def test_run_body_validation(people: dict[str, Api], body: dict[str, Any]) -> None:
    assert people["a1"].post("/runs", json=body).status_code == 422, body


def test_unknown_scenario(people: dict[str, Api]) -> None:
    r = people["a1"].post("/runs", json={"scenario_id": "nope", "speed": 20})
    assert r.status_code in (404, 422), r.text


def test_viewer_cannot_start(people: dict[str, Api]) -> None:
    assert people["viewer"].post("/runs", json={"scenario_id": "port_scan", "speed": 20}).status_code == 403


def test_stop_and_delete_owner_or_admin(people: dict[str, Api], runs: list[str], admin: Api) -> None:
    a1, a2 = people["a1"], people["a2"]
    run = start(a1, runs, "multi_stage", speed=1)
    rid = run["id"]
    assert a2.post(f"/runs/{rid}/stop", template="/runs/{id}/stop").status_code == 403
    assert people["viewer"].post(f"/runs/{rid}/stop", template="/runs/{id}/stop").status_code == 403
    assert a1.delete(f"/runs/{rid}", template="/runs/{id}").status_code == 409, "delete while running"
    assert admin.post(f"/runs/{rid}/stop", template="/runs/{id}/stop").status_code == 200
    stopped = wait(a1, rid, ("stopped",), timeout=15)
    assert stopped["status"] == "stopped" and stopped["finished_at"] is not None
    assert a2.delete(f"/runs/{rid}", template="/runs/{id}").status_code == 403
    assert a1.delete(f"/runs/{rid}", template="/runs/{id}").status_code in (200, 204)
    assert a1.get(f"/runs/{rid}", template="/runs/{id}").status_code == 404
    assert a1.get("/flows", params={"run_id": rid}).json()["total"] == 0


def _shape(flows: list[dict[str, Any]]) -> dict[tuple[Any, ...], list[float]]:
    """Flows grouped by every field except ids and times; per group, the sorted event times relative to
    the run's last flow. Times are compared with 2 ms tolerance: the server shifts by a sub-millisecond
    start time and prints milliseconds, so the same event can differ by 1 ms between runs."""
    anchor = max(ts(f["ts"]) for f in flows)
    out: dict[tuple[Any, ...], list[float]] = {}
    for f in flows:
        out.setdefault(tuple(f[k] for k in FLOW_FIELDS), []).append((ts(f["ts"]) - anchor).total_seconds())
    return {k: sorted(v) for k, v in out.items()}


def same_shape(a: dict[tuple[Any, ...], list[float]], b: dict[tuple[Any, ...], list[float]]) -> bool:
    return a.keys() == b.keys() and all(
        len(a[k]) == len(b[k]) and all(abs(x - y) <= 0.002 for x, y in zip(a[k], b[k], strict=True)) for k in a
    )


@pytest.mark.slow
def test_same_seed_same_events_at_different_speeds(people: dict[str, Api], runs: list[str]) -> None:
    """M7: same seed gives the same events at 20x and 10x (alerts compared once /alerts exists)."""
    a1 = people["a1"]
    shapes, created = [], []
    for speed in (20, 10):
        run = wait(a1, start(a1, runs, "port_scan", speed=speed, seed=11)["id"], ("completed", "failed"))
        assert run["status"] == "completed", run
        shapes.append(_shape(run_flows(a1, run["id"])))
        created.append(run["alerts_created"])
        a1.delete(f"/runs/{run['id']}", template="/runs/{id}")
    assert same_shape(shapes[0], shapes[1]), "same seed, different events at 20x and 10x"
    assert created[0] == created[1]


def test_different_seed_different_events(people: dict[str, Api], runs: list[str]) -> None:
    a1 = people["a1"]
    shapes = []
    for seed in (11, 12):
        run = wait(a1, start(a1, runs, "port_scan", speed=20, seed=seed)["id"], ("completed", "failed"))
        shapes.append(_shape(run_flows(a1, run["id"])))
        a1.delete(f"/runs/{run['id']}", template="/runs/{id}")
    assert not same_shape(shapes[0], shapes[1]), "seed has no effect"


def test_p7_delete_run_leaves_live_data_from_the_same_ip(
    spec: dict[str, Any], people: dict[str, Api], runs: list[str], admin: Api
) -> None:
    """Live traffic from an internal IP the scenario also uses survives the run's deletion unchanged."""
    a1 = people["a1"]
    probe = wait(a1, start(a1, runs, "port_scan", speed=20, seed=21)["id"], ("completed", "failed"))
    internal = sorted(
        {f["dst_ip"] for f in run_flows(a1, probe["id"]) if f["dst_ip"].startswith(("10.", "192.168.", "172."))}
    )
    assert internal, "port_scan should target an internal host"
    target = internal[0]
    a1.delete(f"/runs/{probe['id']}", template="/runs/{id}")

    sensor = admin.post("/sensors", json={"name": f"qa-p7-{uuid.uuid4().hex[:6]}"}).json()
    try:
        r = ingest(
            spec,
            sensor["key"],
            {"flows": [live_flow(target, src_port=42000 + i, dst_ip="10.20.0.13") for i in range(25)]},
        )
        assert r.status_code == 202 and r.json()["accepted"] == 25

        def live_from_target() -> int:
            return int(admin.get("/flows", params={"src_ip": target, "origin": "live", "window": "1h"}).json()["total"])

        before = live_from_target()
        run = wait(a1, start(a1, runs, "port_scan", speed=20, seed=21)["id"], ("completed", "failed"))
        sim = run_flows(a1, run["id"])
        assert any(target in (f["src_ip"], f["dst_ip"]) for f in sim)
        assert all(f["origin"] == "simulation" for f in sim)
        assert live_from_target() == before, "a run changed live flows from the same IP"
        assert a1.delete(f"/runs/{run['id']}", template="/runs/{id}").status_code in (200, 204)
        assert live_from_target() == before, "deleting a run removed live flows from the same IP"
        assert admin.get("/flows", params={"run_id": run["id"]}).json()["total"] == 0
        r = admin.c.get("/assets", params={"q": target, "limit": 200})  # contract filters: kind, q, sort
        if r.status_code == 501:
            pytest.xfail("flow isolation passed; the asset part is not built yet (/assets is 501)")
        live_asset = [x for x in r.json()["items"] if x["ip"] == target]
        assert live_asset and live_asset[0]["origin"] == "live", "the live asset was removed or relabelled"
    finally:
        admin.delete(f"/sensors/{sensor['id']}", template="/sensors/{id}")


def test_runs_list_shape(admin: Api) -> None:
    r = admin.get("/runs", params={"limit": 5})
    assert r.status_code == 200 and {"items", "total", "limit", "offset"} <= set(r.json())


def test_run_routes_need_auth() -> None:
    assert httpx.get(f"{BASE}/runs").status_code == 401

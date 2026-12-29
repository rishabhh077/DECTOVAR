"""M4 acceptance and the /ingest contract (v1.2), live on 127.0.0.1:8001.

Each test uses its own source addresses from 2001:db8::/32 so its rows can be found with
`/flows?src_ip=` regardless of what else is in the database.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from api.conftest import BASE, Api

INGEST_KEYS = {"accepted", "rejected"}


def now(offset_s: float = 0) -> str:
    t = datetime.now(UTC) + timedelta(seconds=offset_s)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def src() -> str:
    return "2001:db8:" + ":".join(f"{secrets.randbits(16):x}" for _ in range(6))


def flow(s: str, **over: Any) -> dict[str, Any]:
    f = {
        "ts": now(-30),
        "src_ip": s,
        "dst_ip": "10.20.0.13",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": "tcp",
        "service": "ssl",
        "duration_ms": 120,
        "bytes_out": 900,
        "bytes_in": 4000,
        "packets_out": 6,
        "packets_in": 8,
        "conn_state": "SF",
    }
    f.update(over)
    return f


def auth(s: str, **over: Any) -> dict[str, Any]:
    a = {
        "ts": now(-30),
        "src_ip": s,
        "dst_ip": "10.20.0.10",
        "dst_port": 22,
        "service": "ssh",
        "username": "alice",
        "outcome": "success",
    }
    a.update(over)
    return a


@pytest.fixture(scope="module")
def sensor(admin: Api) -> Any:
    r = admin.post("/sensors", json={"name": f"qa-ingest-{uuid.uuid4().hex[:6]}"})
    assert r.status_code == 201, r.text
    s = r.json()
    yield s
    admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


def ingest(spec: dict[str, Any], key: str, body: dict[str, Any]) -> httpx.Response:
    from api.conftest import conform

    r = httpx.post(f"{BASE}/ingest", json=body, headers={"X-Sensor-Key": key}, timeout=60)
    conform(spec, "POST", "/ingest", r)
    return r


def flows_from(admin: Api, s: str) -> dict[str, Any]:
    r = admin.get("/flows", params={"src_ip": s, "window": "1h", "limit": 200})
    assert r.status_code == 200, r.text
    return dict(r.json())


def test_batch_of_1000_accepted_and_stored(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    s = src()
    body = {"flows": [flow(s, src_port=40000 + i) for i in range(700)], "auth_events": [auth(s) for _ in range(300)]}
    r = ingest(spec, sensor["key"], body)
    assert r.status_code == 202, r.text
    assert r.json() == {"accepted": 1000, "rejected": []}
    page = flows_from(admin, s)
    assert page["total"] == 700
    assert all(f["origin"] == "live" and f["sensor_id"] == sensor["id"] and f["run_id"] is None for f in page["items"])
    ae = admin.get("/auth-events", params={"src_ip": s, "window": "1h", "limit": 1}).json()
    assert ae["total"] == 300


def test_more_than_1000_is_422_and_stores_nothing(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    s = src()
    body = {"flows": [flow(s) for _ in range(600)], "auth_events": [auth(s) for _ in range(401)]}
    r = ingest(spec, sensor["key"], body)
    assert r.status_code == 422, r.text
    assert flows_from(admin, s)["total"] == 0


BAD_FLOWS: list[tuple[str, dict[str, Any]]] = [
    ("bad src_ip", {"src_ip": "999.1.1.1"}),
    ("negative bytes", {"bytes_out": -1}),
    ("bad protocol", {"protocol": "sctp"}),
    ("bad conn_state", {"conn_state": "XX"}),
    ("port out of range", {"dst_port": 70000}),
    ("ts 6 min ahead", {"ts": now(360)}),
    ("ts without zone", {"ts": "2026-12-29T10:00:00"}),
    ("claims origin", {"origin": "simulation"}),
    ("claims run_id", {"run_id": str(uuid.uuid4())}),
    ("string duration", {"duration_ms": "fast"}),
]


def test_bad_rows_rejected_individually(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    s = src()
    flows = [flow(s, src_port=41000 + i) for i in range(30)]
    bad_at = {}
    for n, (why, patch) in enumerate(BAD_FLOWS):
        idx = 2 + n * 3
        flows[idx] = {**flows[idx], **patch}
        bad_at[idx] = why
    missing = dict(flows[29])
    del missing["conn_state"]
    flows[29] = missing
    bad_at[29] = "missing conn_state"
    auths = [auth(s), auth(s, outcome="maybe"), auth(s), auth(s, ts=now(400))]
    r = ingest(spec, sensor["key"], {"flows": flows, "auth_events": auths})
    assert r.status_code == 202, r.text
    body = r.json()
    got = {(x["kind"], x["index"]) for x in body["rejected"]}
    want = {("flow", i) for i in bad_at} | {("auth_event", 1), ("auth_event", 3)}
    assert got == want, f"missing {sorted(want - got)}, unexpected {sorted(got - want)}"
    assert all(x["reason"] for x in body["rejected"])
    assert body["accepted"] == 30 + 4 - len(want)
    assert flows_from(admin, s)["total"] == 30 - len(bad_at)


def test_ts_up_to_5_min_ahead_accepted_and_past_accepted(spec: dict[str, Any], sensor: Any) -> None:
    s = src()
    r = ingest(spec, sensor["key"], {"flows": [flow(s, ts=now(240)), flow(s, ts="2025-06-01T00:00:00.000Z")]})
    assert r.status_code == 202 and r.json()["accepted"] == 2, r.text


def test_ipv4_ipv6_and_nullable_fields(spec: dict[str, Any], sensor: Any) -> None:
    s = src()
    rows = [
        flow(s, service=None, src_port=None, dst_port=None, protocol="icmp"),
        flow(s, dst_ip="fd00::10"),
        flow("10.20.1.250", dst_ip="203.0.113.9"),
    ]
    r = ingest(spec, sensor["key"], {"flows": rows, "auth_events": [auth(s, username=None, dst_port=None)]})
    assert r.status_code == 202 and r.json() == {"accepted": 4, "rejected": []}, r.text


def test_empty_and_malformed_bodies(spec: dict[str, Any], sensor: Any) -> None:
    r = ingest(spec, sensor["key"], {})
    assert r.status_code in (202, 422)
    if r.status_code == 202:
        assert r.json() == {"accepted": 0, "rejected": []}
    bad = httpx.post(
        f"{BASE}/ingest", content=b"{nope", headers={"X-Sensor-Key": sensor["key"], "Content-Type": "application/json"}
    )
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "validation_error"
    wrong_shape = ingest(spec, sensor["key"], {"flows": {"not": "a list"}})
    assert wrong_shape.status_code == 422


def test_sensor_state_after_ingest(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    ingest(spec, sensor["key"], {"flows": [flow(src())]})
    rows = admin.get("/sensors", params={"limit": 200}).json()["items"]
    me = next(x for x in rows if x["id"] == sensor["id"])
    assert me["state"] == "online" and me["last_seen_at"] is not None and me["events_24h"] >= 1
    assert "key" not in me


def test_flow_detail_and_filters(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    s = src()
    ingest(
        spec,
        sensor["key"],
        {
            "flows": [
                flow(s, dst_port=22, protocol="tcp", conn_state="REJ"),
                flow(s, dst_port=53, protocol="udp", conn_state="SF"),
            ]
        },
    )
    page = flows_from(admin, s)
    assert page["total"] == 2
    f = page["items"][0]
    assert admin.get(f"/flows/{f['id']}", template="/flows/{id}").json()["id"] == f["id"]
    assert admin.get(f"/flows/{uuid.uuid4()}", template="/flows/{id}").status_code == 404
    for params, n in (
        ({"dst_port": 22}, 1),
        ({"protocol": "udp"}, 1),
        ({"conn_state": "REJ"}, 1),
        ({"ip": s}, 2),
        ({"origin": "simulation"}, 0),
    ):
        got = admin.get("/flows", params={"src_ip": s, "window": "1h", **params}).json()["total"]
        assert got == n, (params, got)
    times = [x["ts"] for x in page["items"]]
    assert times == sorted(times, reverse=True), "flows must be newest first"


@pytest.mark.parametrize(
    "params", [{"limit": 201}, {"limit": 0}, {"offset": -1}, {"window": "2h"}, {"origin": "fake"}, {"protocol": "sctp"}]
)
def test_list_parameter_validation(admin: Api, params: dict[str, Any]) -> None:
    assert admin.get("/flows", params=params).status_code == 422, params


def test_network_stats_reconcile_with_flows(admin: Api) -> None:
    stats = admin.get("/network/stats", params={"window": "1h"}).json()
    total = admin.get("/flows", params={"window": "1h", "limit": 1}).json()["total"]
    assert stats["flows"] == total
    assert sum(p["flows"] for p in stats["protocols"]) == total
    assert sum(c["flows"] for c in stats["conn_states"]) == total


def test_topology_bounded(admin: Api) -> None:
    t = admin.get("/network/topology", params={"window": "1h"}).json()
    assert len(t["nodes"]) <= 60
    ids = {n["id"] for n in t["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in t["edges"])

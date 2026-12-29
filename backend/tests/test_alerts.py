"""Alert REST: list filters and sort, detail with evidence, transitions, notes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from tests.conftest import Api, H
from tests.test_ingest import flow


def scan(api: Api, src: str = "198.51.100.9", dst: str = "10.0.0.10", n: int = 30) -> tuple[Any, str]:
    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    t0 = datetime.now(UTC) - timedelta(seconds=40)
    r = admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(i, t0, src_ip=src, dst_ip=dst) for i in range(n)]},
        headers={"X-Sensor-Key": key},
    )
    assert r.status_code == 202
    return admin, key


def test_list_and_detail(api: Api) -> None:
    admin, key = scan(api)
    t0 = datetime.now(UTC) - timedelta(seconds=30)
    # a second scanner, against another host
    admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(i, t0, src_ip="203.0.113.5", dst_ip="10.0.0.11") for i in range(60)]},
        headers={"X-Sensor-Key": key},
    )
    page = admin.get("/api/v1/alerts").json()
    assert page["total"] == 2 and page["limit"] == 50 and page["offset"] == 0
    assert page["items"][0]["created_at"] >= page["items"][1]["created_at"]
    assert admin.get("/api/v1/alerts?src_ip=203.0.113.5").json()["total"] == 1
    assert admin.get("/api/v1/alerts?q=203.0.113").json()["total"] == 1
    assert admin.get("/api/v1/alerts?q=port_scan").json()["total"] == 2
    assert admin.get("/api/v1/alerts?q=100%25").json()["total"] == 0  # % is literal
    assert admin.get("/api/v1/alerts?severity=medium&severity=high").json()["total"] == 2
    assert admin.get("/api/v1/alerts?status=resolved").json()["total"] == 0
    assert admin.get("/api/v1/alerts?origin=simulation").json()["total"] == 0
    assert admin.get("/api/v1/alerts?window=15m&module=ares").json()["total"] == 2
    asc = admin.get("/api/v1/alerts?sort=risk_score&order=asc").json()["items"]
    assert asc[0]["risk_score"] <= asc[1]["risk_score"]
    for bad in ("severity=huge", "status=closed", "sort=title", "limit=0", "limit=201", "window=2h", "src_ip=x"):
        assert admin.get(f"/api/v1/alerts?{bad}").status_code == 422, bad
    one = page["items"][0]
    d = admin.get(f"/api/v1/alerts/{one['id']}").json()
    assert d["id"] == one["id"] and d["notes"] == []
    assert d["evidence"]["observations"] and d["evidence"]["sample_flow_ids"]
    assert d["recommendations"] and all(not r["disruptive"] or r["title"] for r in d["recommendations"])
    assert admin.get("/api/v1/alerts/00000000-0000-0000-0000-000000000000").status_code == 404
    assert admin.get("/api/v1/alerts/nope").status_code == 422


def test_transitions_and_notes(api: Api) -> None:
    admin, key = scan(api)
    api.make_user("v@x.test", "viewer")
    viewer = api.login("v@x.test")
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    url = f"/api/v1/alerts/{aid}"

    def to(status: str) -> int:
        return admin.patch(url, json={"status": status}, headers=H).status_code

    assert viewer.patch(url, json={"status": "acknowledged"}, headers=H).status_code == 403
    assert to("open") == 200  # current status: no-op
    assert to("escalated") == 409
    assert to("acknowledged") == 200 and to("acknowledged") == 200
    assert to("open") == 409
    r = admin.patch(url, json={"status": "resolved"}, headers=H)
    assert r.status_code == 200 and r.json()["status"] == "resolved" and "evidence" in r.json()
    assert to("acknowledged") == 409
    assert to("open") == 200
    assert to("false_positive") == 200
    assert admin.patch(url, json={"status": "bogus"}, headers=H).status_code == 422

    n = admin.post(f"{url}/notes", json={"body": "checked with the owner"}, headers=H)
    assert n.status_code == 201 and n.json()["author"]["name"] == "admin"
    assert admin.post(f"{url}/notes", json={"body": ""}, headers=H).status_code == 422
    assert viewer.post(f"{url}/notes", json={"body": "x"}, headers=H).status_code == 403
    assert [x["body"] for x in admin.get(url).json()["notes"]] == ["checked with the owner"]


def test_resolved_alert_starts_new_one(api: Api) -> None:
    admin, key = scan(api)
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    admin.patch(f"/api/v1/alerts/{aid}", json={"status": "resolved"}, headers=H)
    t0 = datetime.now(UTC) - timedelta(seconds=10)
    admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(i, t0, dst_port=2000 + i) for i in range(30)]},
        headers={"X-Sensor-Key": key},
    )
    items = admin.get("/api/v1/alerts").json()["items"]
    assert len(items) == 2 and {i["status"] for i in items} == {"open", "resolved"}

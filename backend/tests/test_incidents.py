"""Correlation and incidents: multi_stage gives one incident; escalation, transitions, actions, assets, rules."""

from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime
from typing import Any

from dectovar import models
from tests.conftest import Api, H
from tests.test_alerts import scan
from tests.test_runs import wait_done


def fast_run(api: Api, client: Any, scenario: str, seed: int = 3) -> str:
    from dectovar.runs.engine import manager

    async def mk(s: Any) -> tuple[str, datetime]:
        run = models.Run(
            scenario_id=scenario,
            scenario_name=scenario,
            kind="simulation",
            status="running",
            speed=20,
            seed=seed,
            started_at=datetime.now(UTC),
        )
        s.add(run)
        await s.flush()
        return str(run.id), run.started_at

    rid, st = api.db(mk)

    async def go() -> None:
        manager.start(uuid.UUID(rid), scenario, seed, 10**6, st)

    api.run(go)
    assert wait_done(client, rid, 60)["status"] == "completed"
    return rid


def test_multi_stage_gives_one_incident(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    c = api.login("a@x.test")
    rid = fast_run(api, c, "multi_stage")
    incs = c.get(f"/api/v1/incidents?run_id={rid}").json()
    assert incs["total"] == 1, incs
    inc = incs["items"][0]
    assert inc["created_by"] == "correlation" and inc["origin"] == "simulation" and inc["run_id"] == rid
    assert inc["ref"].startswith("INC-") and inc["severity"] == "critical"
    assert inc["src_ips"] == ["198.51.100.66"]
    alerts = c.get(f"/api/v1/alerts?run_id={rid}&limit=200").json()["items"]
    expected = {
        "ares.port_scan.vertical",
        "ares.brute_force.auth",
        "ares.brute_force.success",
        "ares.suspicious_port",
        "ares.data_exfiltration",
    }
    linked = {a["rule_id"] for a in alerts if a["incident_id"] == inc["id"]}
    assert linked >= expected
    assert inc["alert_count"] == sum(1 for a in alerts if a["incident_id"] == inc["id"])
    # correlation links, it does not change status
    assert all(a["status"] == "open" for a in alerts)
    d = c.get(f"/api/v1/incidents/{inc['id']}").json()
    assert d["correlation"]["keys"] and "ip:10.42.0.10" in d["correlation"]["keys"]
    assert d["summary"]["method"] == "template" and "198.51.100.66" in d["summary"]["text"]
    assert "simulation" in d["summary"]["text"]
    kinds = [e["kind"] for e in d["timeline"]]
    assert kinds.count("alert") == inc["alert_count"]
    assert [e["ts"] for e in d["timeline"]] == sorted(e["ts"] for e in d["timeline"])
    assert {a["ip"] for a in d["assets"]} >= {"10.42.0.10"} and all(a["origin"] == "simulation" for a in d["assets"])
    assert c.get(f"/api/v1/incidents?q={inc['ref']}").json()["total"] == 1
    assert c.get("/api/v1/incidents?q=198.51.100.66").json()["total"] == 1
    assert c.get("/api/v1/incidents?status=closed").json()["total"] == 0


def test_baseline_and_lone_scan_give_no_incident(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    c = api.login("a@x.test")
    fast_run(api, c, "baseline")
    rid = fast_run(api, c, "port_scan")
    assert c.get("/api/v1/alerts?run_id=" + rid).json()["total"] >= 1
    assert c.get("/api/v1/incidents").json()["total"] == 0


def test_escalate_and_mixing(api: Api) -> None:
    admin, key = scan(api)
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    r = admin.post(f"/api/v1/alerts/{aid}/escalate", json={}, headers=H)
    assert r.status_code == 200, r.text
    inc = r.json()
    assert inc["created_by"] == "analyst" and inc["alert_count"] == 1 and inc["origin"] == "live"
    a = admin.get(f"/api/v1/alerts/{aid}").json()
    assert a["status"] == "escalated" and a["incident_id"] == inc["id"]
    assert admin.patch(f"/api/v1/alerts/{aid}", json={"status": "acknowledged"}, headers=H).status_code == 409
    # again: same incident, no new one
    assert admin.post(f"/api/v1/alerts/{aid}/escalate", json={}, headers=H).json()["id"] == inc["id"]
    assert admin.get("/api/v1/incidents").json()["total"] == 1

    rid = fast_run(api, admin, "port_scan")
    sim = admin.get(f"/api/v1/alerts?run_id={rid}").json()["items"][0]["id"]
    r = admin.post(f"/api/v1/alerts/{sim}/escalate", json={"incident_id": inc["id"]}, headers=H)
    assert r.status_code == 409
    r = admin.post("/api/v1/incidents", json={"title": "mix", "severity": "high", "alert_ids": [sim, aid]}, headers=H)
    assert r.status_code == 409
    r = admin.post("/api/v1/incidents", json={"title": "sim", "severity": "low", "alert_ids": [sim]}, headers=H)
    assert r.status_code == 201 and r.json()["run_id"] == rid and r.json()["alerts"][0]["status"] == "escalated"
    assert (
        admin.post("/api/v1/incidents", json={"title": "x", "severity": "low", "alert_ids": []}, headers=H).status_code
        == 422
    )
    assert (
        admin.post(
            "/api/v1/incidents", json={"title": "x", "severity": "low", "alert_ids": [str(uuid.uuid4())]}, headers=H
        ).status_code
        == 404
    )


def test_incident_transitions_notes_assignment(api: Api) -> None:
    admin, _ = scan(api)
    api.make_user("an@x.test", "analyst")
    api.make_user("v@x.test", "viewer")
    viewer = api.login("v@x.test")
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    iid = admin.post(f"/api/v1/alerts/{aid}/escalate", json={}, headers=H).json()["id"]
    url = f"/api/v1/incidents/{iid}"

    def to(s: str) -> int:
        return admin.patch(url, json={"status": s}, headers=H).status_code

    assert viewer.patch(url, json={"status": "investigating"}, headers=H).status_code == 403
    assert to("open") == 200 and to("contained") == 200  # skip forward
    assert to("investigating") == 409  # no going back, except reopening
    r = admin.patch(url, json={"status": "resolved"}, headers=H)
    assert r.status_code == 200 and r.json()["resolved_at"] is not None
    assert to("open") == 409
    r = admin.patch(url, json={"status": "investigating"}, headers=H)
    assert r.json()["resolved_at"] is None
    assert to("closed") == 200 and to("investigating") == 200

    users = admin.get("/api/v1/users/assignable").json()["items"]
    assert {u["name"] for u in users} == {"admin", "an"}
    assert viewer.get("/api/v1/users/assignable").status_code == 403
    vid = next(u["id"] for u in admin.get("/api/v1/users").json()["items"] if u["role"] == "viewer")
    assert admin.patch(url, json={"assignee_id": vid}, headers=H).status_code == 422
    an = next(u["id"] for u in users if u["name"] == "an")
    d = admin.patch(url, json={"assignee_id": an, "severity": "critical", "title": "Renamed"}, headers=H).json()
    assert d["assignee"]["name"] == "an" and d["severity"] == "critical" and d["title"] == "Renamed"
    assert admin.get(f"/api/v1/incidents?assignee_id={an}").json()["total"] == 1
    n = admin.post(f"{url}/notes", json={"body": "Called the server owner"}, headers=H)
    assert n.status_code == 201 and n.json()["kind"] == "note" and n.json()["actor"]["name"] == "admin"
    kinds = [e["kind"] for e in admin.get(url).json()["timeline"]]
    assert {"alert", "status", "assignment", "note"} <= set(kinds)
    assert admin.patch(url, json={"assignee_id": None}, headers=H).json()["assignee"] is None


def test_actions_need_approval(api: Api) -> None:
    admin, _ = scan(api)
    api.make_user("admin2@x.test", "admin")
    api.make_user("an@x.test", "analyst")
    admin2, an = api.login("admin2@x.test"), api.login("an@x.test")
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    iid = an.post(f"/api/v1/alerts/{aid}/escalate", json={}, headers=H).json()["id"]
    body = {
        "title": "Block 198.51.100.9 at the firewall",
        "rationale": "Active scanner",
        "target": "198.51.100.9",
        "disruptive": True,
    }
    r = admin.post(f"/api/v1/incidents/{iid}/actions", json=body, headers=H)
    assert r.status_code == 201
    act = r.json()
    assert act["status"] == "proposed" and act["execution"] == "manual" and act["incident_ref"].startswith("INC-")
    dec = f"/api/v1/actions/{act['id']}/decision"
    done = f"/api/v1/actions/{act['id']}/complete"
    assert an.post(dec, json={"decision": "approve"}, headers=H).status_code == 403  # analyst
    assert admin.post(dec, json={"decision": "approve"}, headers=H).status_code == 403  # own disruptive request
    assert an.post(done, json={}, headers=H).status_code == 409  # not approved yet
    r = admin2.post(dec, json={"decision": "approve", "note": "ok"}, headers=H)
    assert r.status_code == 200 and r.json()["decided_by"]["name"] == "admin2"
    assert admin2.post(dec, json={"decision": "reject"}, headers=H).status_code == 409
    r = an.post(done, json={"note": "done by the network team"}, headers=H)
    assert r.status_code == 200 and r.json()["status"] == "completed"
    assert an.post(done, json={}, headers=H).status_code == 409
    # a non-disruptive action may be approved by its requester
    a2 = admin.post(f"/api/v1/incidents/{iid}/actions", json={**body, "disruptive": False}, headers=H).json()
    assert admin.post(f"/api/v1/actions/{a2['id']}/decision", json={"decision": "reject"}, headers=H).status_code == 200
    assert admin.get("/api/v1/actions?status=completed").json()["total"] == 1
    assert admin.get(f"/api/v1/actions?incident_id={iid}").json()["total"] == 2
    tl = admin.get(f"/api/v1/incidents/{iid}").json()
    assert len(tl["actions"]) == 2 and sum(e["kind"] == "action" for e in tl["timeline"]) == 5


def test_related_incidents(api: Api) -> None:
    admin, key = scan(api)
    from tests.test_ingest import flow

    t0 = datetime.now(UTC)
    admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(i, t0, src_ip="203.0.113.7") for i in range(30)]},
        headers={"X-Sensor-Key": key},
    )
    a1, a2 = (a["id"] for a in admin.get("/api/v1/alerts").json()["items"])
    i1 = admin.post(f"/api/v1/alerts/{a1}/escalate", json={}, headers=H).json()["id"]
    i2 = admin.post(f"/api/v1/alerts/{a2}/escalate", json={}, headers=H).json()["id"]
    rel = admin.get(f"/api/v1/incidents/{i1}/related").json()["items"]
    assert [r["incident"]["id"] for r in rel] == [i2] and "10.0.0.10" in rel[0]["reason"]


def test_assets_and_rules(api: Api) -> None:
    admin, key = scan(api)
    api.make_user("an@x.test", "analyst")
    an = api.login("an@x.test")
    page = an.get("/api/v1/assets").json()
    assert page["total"] == 1
    a = page["items"][0]
    assert a["ip"] == "10.0.0.10" and a["open_alerts"] == 1 and a["risk_score"] > 0 and a["origin"] == "live"
    r = an.patch(
        f"/api/v1/assets/{a['id']}", json={"hostname": "ssh-01", "kind": "server", "criticality": 5}, headers=H
    )
    assert r.status_code == 200 and r.json()["hostname"] == "ssh-01" and len(r.json()["recent_alerts"]) == 1
    assert (
        an.get("/api/v1/assets?q=ssh").json()["total"] == 1 and an.get("/api/v1/assets?kind=iot").json()["total"] == 0
    )
    assert an.patch(f"/api/v1/assets/{a['id']}", json={"criticality": 9}, headers=H).status_code == 422

    rules = {r["id"]: r for r in an.get("/api/v1/rules").json()["items"]}
    assert len(rules) == 10 and rules["ares.port_scan.vertical"]["alerts_24h"] == 1
    url = "/api/v1/rules/ares.port_scan.vertical"
    assert an.patch(url, json={"enabled": False}, headers=H).status_code == 403
    assert admin.patch(url, json={"params": {"nope": 1}}, headers=H).status_code == 422
    assert admin.patch(url, json={"params": {"distinct_ports": 0}}, headers=H).status_code == 422
    assert admin.patch(url, json={"allowlist": ["not-a-cidr"]}, headers=H).status_code == 422
    assert admin.patch("/api/v1/rules/ares.nope", json={}, headers=H).status_code == 404
    r = admin.patch(url, json={"params": {"distinct_ports": 50}, "allowlist": ["192.0.2.0/24"]}, headers=H)
    assert r.status_code == 200
    p = {x["key"]: x["value"] for x in r.json()["params"]}
    assert p["distinct_ports"] == 50 and r.json()["allowlist"] == ["192.0.2.0/24"]
    # applies without a restart: 30 ports from a new scanner no longer reach the threshold
    from tests.test_ingest import flow

    t0 = datetime.now(UTC)
    admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(i, t0, src_ip="203.0.113.99", dst_ip="10.0.0.12") for i in range(30)]},
        headers={"X-Sensor-Key": key},
    )
    assert admin.get("/api/v1/alerts?src_ip=203.0.113.99").json()["total"] == 0
    assert admin.get("/api/v1/rules").json()["items"][0]["updated_at"]


def test_rule_updated_at_is_null_until_changed(api: Api) -> None:
    """D24 / contract v1.11: an unchanged rule has no `updated_at`; an edit sets it to the time of the edit."""
    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    rules = admin.get("/api/v1/rules").json()["items"]
    assert rules and all(r["updated_at"] is None for r in rules)
    before = datetime.now(UTC)
    r = admin.patch("/api/v1/rules/ares.connection_rate", json={"enabled": False}, headers=H)
    assert r.status_code == 200
    changed = datetime.fromisoformat(r.json()["updated_at"].replace("Z", "+00:00"))
    assert before <= changed <= datetime.now(UTC)
    after = {x["id"]: x["updated_at"] for x in admin.get("/api/v1/rules").json()["items"]}
    assert after["ares.connection_rate"] == r.json()["updated_at"]
    assert all(v is None for k, v in after.items() if k != "ares.connection_rate")


def _pdf_text(data: bytes) -> str:
    """Text drawn in a reportlab PDF: the page streams, ASCII85- and Flate-decoded when encoded."""
    import base64
    import re
    import zlib

    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = m.group(1).strip()
        if raw.endswith(b"~>"):
            raw = base64.a85decode(raw.removesuffix(b"~>").replace(b"\n", b""))
        with contextlib.suppress(zlib.error):
            raw = zlib.decompress(raw)
        out.append(raw.decode("latin-1"))
    return "\n".join(out)


def test_actions_carry_their_incident_origin(api: Api) -> None:
    """D25 / contract v1.12: an action states its incident's origin in every answer and in reports."""
    admin, _ = scan(api)  # a live scan
    api.make_user("admin2@x.test", "admin")
    admin2 = api.login("admin2@x.test")
    live_alert = admin.get("/api/v1/alerts?origin=live").json()["items"][0]["id"]
    live_inc = admin.post(f"/api/v1/alerts/{live_alert}/escalate", json={}, headers=H).json()["id"]
    rid = fast_run(api, admin, "multi_stage")
    sim_inc = admin.get(f"/api/v1/incidents?run_id={rid}").json()["items"][0]["id"]
    body = {"title": "Block the source", "rationale": "scanner", "target": "198.51.100.9", "disruptive": False}
    want = {live_inc: "live", sim_inc: "simulation"}
    ids = {}
    for iid, origin in want.items():
        act = admin.post(f"/api/v1/incidents/{iid}/actions", json=body, headers=H).json()
        assert act["origin"] == origin
        ids[iid] = act["id"]
        d = admin2.post(f"/api/v1/actions/{act['id']}/decision", json={"decision": "approve"}, headers=H).json()
        assert d["origin"] == origin
        c = admin.post(f"/api/v1/actions/{act['id']}/complete", json={}, headers=H).json()
        assert c["origin"] == origin
        assert [a["origin"] for a in admin.get(f"/api/v1/incidents/{iid}").json()["actions"]] == [origin]
    listed = {a["id"]: a["origin"] for a in admin.get("/api/v1/actions").json()["items"]}
    assert listed == {ids[live_inc]: "live", ids[sim_inc]: "simulation"}

    rep = admin.post("/api/v1/reports", json={"kind": "incident", "incident_id": sim_inc}, headers=H).json()
    js = admin.get(f"/api/v1/reports/{rep['id']}/download?format=json").json()
    assert [a["origin"] for a in js["content"]["incident"]["actions"]] == ["simulation"]
    csv_text = admin.get(f"/api/v1/reports/{rep['id']}/download?format=csv").content.decode("utf-8-sig")
    section = csv_text.split("section,actions", 1)[1].strip().splitlines()
    assert section[0].endswith(",origin") and section[1].endswith(",simulation")
    pdf = admin.get(f"/api/v1/reports/{rep['id']}/download?format=pdf")
    assert pdf.status_code == 200
    text = _pdf_text(pdf.content)
    assert "Origin" in text and "simulation" in text

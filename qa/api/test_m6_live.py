"""A3 for M6 (contract v1.4): alert and incident transitions, escalation, origin mixing, response actions
and approval, rule config through the API (D9), the alert half of P-7, and multi_stage correlation.
Live on 127.0.0.1:8001. Each alert comes from a fresh live scan by its own attacker address.
"""

from __future__ import annotations

import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from api.conftest import Account, Api, token_for
from api.test_ingest_live import ingest
from api.test_runs_live import start, wait

V = "ares.port_scan.vertical"
_used: set[str] = set()


def attacker() -> str:
    while True:
        ip = f"2001:db8:a{secrets.randbits(12):03x}::{secrets.randbits(16):x}"
        if ip not in _used:
            _used.add(ip)
            return ip


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def scan_flows(src: str, dst: str = "10.20.0.10", ports: int = 300, ago_s: float = 40) -> list[dict[str, Any]]:
    t0 = datetime.now(UTC) - timedelta(seconds=ago_s)
    return [
        {
            "ts": iso(t0 + timedelta(milliseconds=50 * i)),
            "src_ip": src,
            "dst_ip": dst,
            "src_port": 50000 + i,
            "dst_port": 1 + i,
            "protocol": "tcp",
            "service": None,
            "duration_ms": 1,
            "bytes_out": 44,
            "bytes_in": 40,
            "packets_out": 1,
            "packets_in": 1,
            "conn_state": "REJ",
        }
        for i in range(ports)
    ]


@pytest.fixture(scope="module")
def sensor(admin: Api) -> Any:
    s = admin.post("/sensors", json={"name": f"qa-m6-{uuid.uuid4().hex[:6]}"}).json()
    yield s
    admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


@pytest.fixture(scope="module")
def staff(spec: dict[str, Any], make_user: Any) -> dict[str, Api]:
    out = {}
    for name, role in (("analyst", "analyst"), ("analyst2", "analyst"), ("admin2", "admin")):
        u: Account = make_user(role)
        out[name] = Api(spec, token=token_for(u.email, u.password))
    return out


def live_alert(spec: dict[str, Any], sensor: Any, api: Api, rule: str = V, dst: str = "10.20.0.10") -> dict[str, Any]:
    src = attacker()
    assert ingest(spec, sensor["key"], {"flows": scan_flows(src, dst)}).status_code == 202
    for _ in range(20):
        items = api.get("/alerts", params={"src_ip": src, "rule_id": rule}).json()["items"]
        if items:
            return dict(items[0])
        time.sleep(0.25)
    raise AssertionError(f"no {rule} alert for a 300-port scan from {src}")


# ---------------------------------------------------------------- alert transitions

ALERT_STATES = ["open", "acknowledged", "escalated", "resolved", "false_positive"]
ALLOWED_ALERT = {
    "open": {"acknowledged", "resolved", "false_positive"},
    "acknowledged": {"acknowledged", "resolved", "false_positive"},
    "escalated": {"resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}


def bring_alert(api: Api, alert: dict[str, Any], state: str) -> None:
    aid = alert["id"]
    if state == "open":
        return
    if state == "escalated":
        r = api.post(f"/alerts/{aid}/escalate", template="/alerts/{id}/escalate", json={})
    else:
        r = api.patch(f"/alerts/{aid}", template="/alerts/{id}", json={"status": state})
    assert r.status_code in (200, 201), (state, r.text)


@pytest.mark.parametrize("to", ALERT_STATES)
@pytest.mark.parametrize("frm", ALERT_STATES)
def test_alert_transition(spec: dict[str, Any], sensor: Any, staff: dict[str, Api], frm: str, to: str) -> None:
    an = staff["analyst"]
    a = live_alert(spec, sensor, an)
    bring_alert(an, a, frm)
    r = an.patch(f"/alerts/{a['id']}", template="/alerts/{id}", json={"status": to})
    if to == frm:
        want = 200  # same status is a no-op
    elif to == "escalated":
        want = 409  # only /escalate sets it
    else:
        want = 200 if to in ALLOWED_ALERT[frm] else 409
    assert r.status_code == want, f"{frm} -> {to}: {r.status_code} {r.text[:150]}"
    now = an.get(f"/alerts/{a['id']}", template="/alerts/{id}").json()["status"]
    assert now == (to if want == 200 else frm)


def test_alert_note_and_detail(spec: dict[str, Any], sensor: Any, staff: dict[str, Api]) -> None:
    an = staff["analyst"]
    a = live_alert(spec, sensor, an)
    r = an.post(f"/alerts/{a['id']}/notes", template="/alerts/{id}/notes", json={"body": "checked <b>bold</b>"})
    assert r.status_code == 201
    d = an.get(f"/alerts/{a['id']}", template="/alerts/{id}").json()
    assert d["notes"][-1]["body"] == "checked <b>bold</b>", (
        "note body must be stored verbatim (escaping is the UI's job)"
    )
    obs = d["evidence"]["observations"]
    assert obs and all("observed" in o and "threshold" in o for o in obs)
    assert sum(f["points"] for f in d["evidence"]["risk_factors"]) >= d["risk_score"], "risk factors do not add up"
    for fid in d["evidence"]["sample_flow_ids"][:10]:
        assert an.get(f"/flows/{fid}", template="/flows/{id}").status_code == 200


# ---------------------------------------------------------------- escalation and mixing


def test_escalate_creates_incident_then_joins_existing(
    spec: dict[str, Any], sensor: Any, staff: dict[str, Api]
) -> None:
    an = staff["analyst"]
    a1, a2 = live_alert(spec, sensor, an), live_alert(spec, sensor, an)
    r = an.post(f"/alerts/{a1['id']}/escalate", template="/alerts/{id}/escalate", json={})
    assert r.status_code in (200, 201), r.text
    inc = r.json()
    assert inc["origin"] == "live" and inc["created_by"] == "analyst"
    d1 = an.get(f"/alerts/{a1['id']}", template="/alerts/{id}").json()
    assert d1["status"] == "escalated" and d1["incident_id"] == inc["id"]
    r = an.post(f"/alerts/{a2['id']}/escalate", template="/alerts/{id}/escalate", json={"incident_id": inc["id"]})
    assert r.status_code in (200, 201) and r.json()["id"] == inc["id"]
    detail = an.get(f"/incidents/{inc['id']}", template="/incidents/{id}").json()
    assert {a1["id"], a2["id"]} <= {x["id"] for x in detail["alerts"]}
    assert detail["alert_count"] == len(detail["alerts"])


@pytest.fixture(scope="module")
def sim_alert(staff: dict[str, Api], admin: Api) -> Any:
    an = staff["analyst"]
    runs: list[str] = []
    run = wait(an, start(an, runs, "port_scan", speed=20, seed=31)["id"], ("completed", "failed"))
    items = an.get("/alerts", params={"run_id": run["id"], "rule_id": V}).json()["items"]
    assert items, "port_scan run produced no vertical-scan alert"
    yield items[0]
    admin.c.delete(f"/runs/{run['id']}")


def test_incident_cannot_mix_origins(spec: dict[str, Any], sensor: Any, staff: dict[str, Api], sim_alert: Any) -> None:
    an = staff["analyst"]
    live = live_alert(spec, sensor, an)
    assert sim_alert["origin"] == "simulation"
    r = an.post("/incidents", json={"title": "mixed", "severity": "high", "alert_ids": [live["id"], sim_alert["id"]]})
    assert r.status_code == 409, f"incident mixing live and simulation alerts: {r.status_code} {r.text[:150]}"
    inc = an.post(f"/alerts/{live['id']}/escalate", template="/alerts/{id}/escalate", json={}).json()
    r = an.post(
        f"/alerts/{sim_alert['id']}/escalate", template="/alerts/{id}/escalate", json={"incident_id": inc["id"]}
    )
    assert r.status_code == 409, "escalating a simulation alert into a live incident"


def test_incident_with_unknown_alert(staff: dict[str, Api]) -> None:
    r = staff["analyst"].post("/incidents", json={"title": "x", "severity": "low", "alert_ids": [str(uuid.uuid4())]})
    assert r.status_code in (404, 422), r.text


# ---------------------------------------------------------------- incident transitions

INC_STATES = ["open", "investigating", "contained", "resolved", "closed"]


def incident_allowed(frm: str, to: str) -> bool:
    if frm == to:
        return True
    if INC_STATES.index(to) > INC_STATES.index(frm):
        return True  # forward, including skips
    return frm in ("resolved", "closed") and to == "investigating"


@pytest.mark.parametrize("to", INC_STATES)
@pytest.mark.parametrize("frm", INC_STATES)
def test_incident_transition(spec: dict[str, Any], sensor: Any, staff: dict[str, Api], frm: str, to: str) -> None:
    an = staff["analyst"]
    a = live_alert(spec, sensor, an)
    r = an.post("/incidents", json={"title": f"qa {frm}->{to}", "severity": "medium", "alert_ids": [a["id"]]})
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    if frm != "open":
        assert an.patch(f"/incidents/{iid}", template="/incidents/{id}", json={"status": frm}).status_code == 200
    r = an.patch(f"/incidents/{iid}", template="/incidents/{id}", json={"status": to})
    want = 200 if incident_allowed(frm, to) else 409
    assert r.status_code == want, f"{frm} -> {to}: {r.status_code} {r.text[:150]}"
    d = an.get(f"/incidents/{iid}", template="/incidents/{id}").json()
    assert d["status"] == (to if want == 200 else frm)
    if want == 200 and to in ("resolved", "closed"):
        assert d["resolved_at"] is not None


def test_incident_timeline_records_changes(spec: dict[str, Any], sensor: Any, staff: dict[str, Api]) -> None:
    an = staff["analyst"]
    a = live_alert(spec, sensor, an)
    iid = an.post("/incidents", json={"title": "qa timeline", "severity": "medium", "alert_ids": [a["id"]]}).json()[
        "id"
    ]
    assignee = an.get("/users/assignable").json()["items"][0]
    an.patch(
        f"/incidents/{iid}", template="/incidents/{id}", json={"status": "investigating", "assignee_id": assignee["id"]}
    )
    an.post(f"/incidents/{iid}/notes", template="/incidents/{id}/notes", json={"body": "looked"})
    d = an.get(f"/incidents/{iid}", template="/incidents/{id}").json()
    kinds = [e["kind"] for e in d["timeline"]]
    assert {"status", "assignment", "note"} <= set(kinds), kinds
    assert d["assignee"]["id"] == assignee["id"]
    assert d["summary"]["method"] == "template"


# ---------------------------------------------------------------- response actions


def new_incident(spec: dict[str, Any], sensor: Any, api: Api) -> str:
    a = live_alert(spec, sensor, api)
    r = api.post("/incidents", json={"title": "qa actions", "severity": "high", "alert_ids": [a["id"]]})
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def propose(api: Api, iid: str, disruptive: bool) -> dict[str, Any]:
    r = api.post(
        f"/incidents/{iid}/actions",
        template="/incidents/{id}/actions",
        json={
            "title": "Block source at the firewall",
            "rationale": "scan",
            "target": "203.0.113.5",
            "disruptive": disruptive,
        },
    )
    assert r.status_code == 201, r.text
    act = dict(r.json())
    assert act["status"] == "proposed" and act["execution"] == "manual"
    return act


def decide(api: Api, aid: str, decision: str) -> int:
    return api.post(
        f"/actions/{aid}/decision", template="/actions/{id}/decision", json={"decision": decision, "note": "qa"}
    ).status_code


def complete(api: Api, aid: str) -> int:
    return api.post(
        f"/actions/{aid}/complete", template="/actions/{id}/complete", json={"note": "done by hand"}
    ).status_code


def test_requester_cannot_approve_own_disruptive_action(
    spec: dict[str, Any], sensor: Any, admin: Api, staff: dict[str, Api]
) -> None:
    iid = new_incident(spec, sensor, admin)
    act = propose(admin, iid, disruptive=True)
    assert decide(admin, act["id"], "approve") == 403
    assert decide(staff["admin2"], act["id"], "approve") == 200


def test_requester_may_approve_own_non_disruptive_action(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    iid = new_incident(spec, sensor, admin)
    act = propose(admin, iid, disruptive=False)
    assert decide(admin, act["id"], "approve") == 200


def test_action_lifecycle(spec: dict[str, Any], sensor: Any, admin: Api, staff: dict[str, Api]) -> None:
    an = staff["analyst"]
    iid = new_incident(spec, sensor, an)
    act = propose(an, iid, disruptive=True)
    assert complete(an, act["id"]) == 409, "completed before approval"
    assert decide(an, act["id"], "approve") == 403, "an analyst approved"
    assert decide(admin, act["id"], "approve") == 200
    assert decide(staff["admin2"], act["id"], "reject") == 409, "decided twice"
    assert complete(an, act["id"]) == 200
    assert complete(an, act["id"]) == 409, "completed twice"
    done = [x for x in an.get("/actions", params={"status": "completed"}).json()["items"] if x["id"] == act["id"]]
    assert done and done[0]["completed_at"] and done[0]["decided_by"] and done[0]["execution"] == "manual"
    tl = an.get(f"/incidents/{iid}", template="/incidents/{id}").json()["timeline"]
    assert sum(e["kind"] == "action" for e in tl) >= 3, "proposal, decision and completion belong on the timeline"


def test_rejected_action_cannot_complete(spec: dict[str, Any], sensor: Any, admin: Api, staff: dict[str, Api]) -> None:
    an = staff["analyst"]
    act = propose(an, new_incident(spec, sensor, an), disruptive=False)
    assert decide(admin, act["id"], "reject") == 200
    assert complete(an, act["id"]) == 409


# ---------------------------------------------------------------- rules through the API (D9)


def test_d9_allowlist_through_api(spec: dict[str, Any], sensor: Any, admin: Api) -> None:
    scanner, other = "10.20.5.5", attacker()
    rule = next(r for r in admin.get("/rules", params={"limit": 200}).json()["items"] if r["id"] == V)
    saved = rule["allowlist"]
    try:
        r = admin.patch(f"/rules/{V}", template="/rules/{id}", json={"allowlist": [f"{scanner}/32"]})
        assert r.status_code == 200, r.text
        ingest(spec, sensor["key"], {"flows": scan_flows(scanner, dst="10.20.0.11")})
        ingest(spec, sensor["key"], {"flows": scan_flows(other, dst=scanner)})
        time.sleep(1)
        assert not admin.get("/alerts", params={"src_ip": scanner, "rule_id": V, "window": "15m"}).json()["items"]
        hit = admin.get("/alerts", params={"src_ip": other, "rule_id": V}).json()["items"]
        assert hit and hit[0]["dst_ip"] == scanner, "an attack on the allowlisted host was hidden (D9)"
    finally:
        admin.patch(f"/rules/{V}", template="/rules/{id}", json={"allowlist": saved})


def test_rule_param_bounds(admin: Api) -> None:
    rule = next(r for r in admin.get("/rules", params={"limit": 200}).json()["items"] if r["id"] == V)
    p = rule["params"][0]
    for bad in (p["min"] - 1, p["max"] + 1):
        r = admin.patch(f"/rules/{V}", template="/rules/{id}", json={"params": {p["key"]: bad}})
        assert r.status_code == 422, (p["key"], bad, r.status_code)
    assert admin.patch(f"/rules/{V}", template="/rules/{id}", json={"params": {"no_such": 1}}).status_code == 422
    assert admin.patch("/rules/ares.nope", template="/rules/{id}", json={"enabled": True}).status_code == 404
    bad_cidr = admin.patch(f"/rules/{V}", template="/rules/{id}", json={"allowlist": ["not-a-cidr"]})
    assert bad_cidr.status_code == 422


# ---------------------------------------------------------------- P-7 alert half and correlation


def test_p7_live_and_simulated_alerts_never_merge(
    spec: dict[str, Any], sensor: Any, staff: dict[str, Api], admin: Api
) -> None:
    """Replay a run's attacker and target as live traffic at overlapping times: one alert of each origin,
    evidence of each cites only its own origin's flows, deleting the run leaves the live alert unchanged."""
    an = staff["analyst"]
    runs: list[str] = []
    run = wait(an, start(an, runs, "port_scan", speed=20, seed=41)["id"], ("completed", "failed"))
    sim = an.get("/alerts", params={"run_id": run["id"], "rule_id": V}).json()["items"]
    assert sim, "run produced no vertical-scan alert"
    src, dst = sim[0]["src_ip"], sim[0]["dst_ip"]
    assert ingest(spec, sensor["key"], {"flows": scan_flows(src, dst, ago_s=30)}).status_code == 202
    time.sleep(1)
    alerts = an.get("/alerts", params={"src_ip": src, "rule_id": V, "limit": 200}).json()["items"]
    mine = [a for a in alerts if a["dst_ip"] == dst and (a["run_id"] == run["id"] or a["origin"] == "live")]
    by_origin = {a["origin"]: a for a in mine}
    assert sum(a["origin"] == "simulation" for a in mine) == 1, "this run's scan split into several alerts"
    assert set(by_origin) == {"live", "simulation"}, [(a["origin"], a["run_id"]) for a in alerts]
    assert by_origin["live"]["run_id"] is None and by_origin["simulation"]["run_id"] == run["id"]
    for origin, a in by_origin.items():
        d = an.get(f"/alerts/{a['id']}", template="/alerts/{id}").json()
        for fid in d["evidence"]["sample_flow_ids"][:25]:
            f = an.get(f"/flows/{fid}", template="/flows/{id}").json()
            assert f["origin"] == origin, f"{origin} alert cites a {f['origin']} flow"
    live_before = an.get(f"/alerts/{by_origin['live']['id']}", template="/alerts/{id}").json()
    assert admin.delete(f"/runs/{run['id']}", template="/runs/{id}").status_code in (200, 204)
    assert an.get(f"/alerts/{by_origin['simulation']['id']}", template="/alerts/{id}").status_code == 404
    live_after = an.get(f"/alerts/{by_origin['live']['id']}", template="/alerts/{id}").json()
    assert live_after["event_count"] == live_before["event_count"]
    assert live_after["last_seen"] == live_before["last_seen"]
    for inc in an.get("/incidents", params={"limit": 200}).json()["items"]:
        d = an.get(f"/incidents/{inc['id']}", template="/incidents/{id}").json()
        assert len({(a["origin"], a["run_id"]) for a in d["alerts"]}) <= 1, f"{inc['ref']} mixes origins or runs"


@pytest.mark.slow
def test_multi_stage_gives_one_incident(staff: dict[str, Api], admin: Api) -> None:
    an = staff["analyst"]
    runs: list[str] = []
    for sid, want in (("multi_stage", 1), ("baseline", 0)):
        run = wait(an, start(an, runs, sid, speed=20, seed=5)["id"], ("completed", "failed"), timeout=120)
        assert run["status"] == "completed", run
        time.sleep(1)
        incs = an.get("/incidents", params={"run_id": run["id"]}).json()["items"]
        assert len(incs) == want, f"{sid}: {len(incs)} incidents"
        if want:
            d = an.get(f"/incidents/{incs[0]['id']}", template="/incidents/{id}").json()
            alerts = an.get("/alerts", params={"run_id": run["id"], "limit": 200}).json()["items"]
            assert d["created_by"] == "correlation" and d["origin"] == "simulation"
            assert {a["id"] for a in alerts} == {a["id"] for a in d["alerts"]}, "run alerts outside the incident"
        admin.delete(f"/runs/{run['id']}", template="/runs/{id}")

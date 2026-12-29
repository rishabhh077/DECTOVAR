"""M9: overview, network and analytics totals reconcile with the lists they summarise (contract v1.4+).

Data: one simulated multi_stage run plus live traffic from a QA sensor (a scan and failed logins), some alerts
triaged. Every figure is compared with the list endpoint filtered the same way, for each origin and two windows.
Live on 127.0.0.1:8001.
"""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from api.conftest import Api, token_for
from api.test_ingest_live import ingest
from api.test_m6_live import scan_flows
from api.test_runs_live import start, wait

SEV = ["info", "low", "medium", "high", "critical"]
OPEN_ALERT = ["open", "acknowledged", "escalated"]
OPEN_INCIDENT = ["open", "investigating", "contained"]
WEIGHT = {"info": 0, "low": 2, "medium": 5, "high": 12, "critical": 25}
ORIGINS = [None, "live", "simulation"]
WINDOWS = ["1h", "24h"]


def total(api: Api, path: str, **params: Any) -> int:
    params = {k: v for k, v in params.items() if v is not None}
    r = api.c.get(path, params={**params, "limit": 1})
    assert r.status_code == 200, (path, params, r.text[:200])
    return int(r.json()["total"])


def every(api: Api, path: str, **params: Any) -> list[dict[str, Any]]:
    params = {k: v for k, v in params.items() if v is not None}
    out: list[dict[str, Any]] = []
    while True:
        page = api.c.get(path, params={**params, "limit": 200, "offset": len(out)}).json()
        out += page["items"]
        if len(out) >= page["total"] or not page["items"]:
            return out


@pytest.fixture(scope="module")
def data(spec: dict[str, Any], admin: Api, make_user: Any) -> Any:
    u = make_user("analyst")
    an = Api(spec, token=token_for(u.email, u.password))
    sensor = admin.post("/sensors", json={"name": f"qa-m9-{uuid.uuid4().hex[:6]}"}).json()
    runs: list[str] = []
    run = wait(an, start(an, runs, "multi_stage", speed=20, seed=9)["id"], ("completed", "failed"), timeout=120)
    assert run["status"] == "completed"
    src = "203.0.113.77"
    assert ingest(spec, sensor["key"], {"flows": scan_flows(src, "10.20.0.30", ports=200, ago_s=90)}).status_code == 202
    t0 = datetime.now(UTC) - timedelta(seconds=50)
    auth = [
        {
            "ts": (t0 + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "src_ip": "203.0.113.78",
            "dst_ip": "10.20.0.31",
            "dst_port": 22,
            "service": "ssh",
            "username": "root",
            "outcome": "failure",
        }
        for i in range(25)
    ]
    assert ingest(spec, sensor["key"], {"auth_events": auth}).status_code == 202
    time.sleep(1.5)
    alerts = every(an, "/alerts")
    triage = {"acknowledged": alerts[0:1], "resolved": alerts[1:2], "false_positive": alerts[2:3]}
    for status, items in triage.items():
        for a in items:
            an.c.patch(f"/alerts/{a['id']}", json={"status": status})
    yield {"analyst": an, "run": run}
    admin.c.delete(f"/runs/{run['id']}")
    admin.c.delete(f"/sensors/{sensor['id']}")


@pytest.mark.parametrize("window", WINDOWS)
@pytest.mark.parametrize("origin", ORIGINS, ids=["all", "live", "simulation"])
def test_overview_reconciles(data: Any, origin: str | None, window: str) -> None:
    an: Api = data["analyst"]
    params = {"window": window} | ({"origin": origin} if origin else {})
    o = an.c.get("/overview", params=params).json()
    want_open = {s: total(an, "/alerts", severity=s, status=OPEN_ALERT, origin=origin) for s in SEV}
    assert {s: o["open_alerts"].get(s, 0) for s in SEV} == want_open, "open_alerts (any age) != /alerts"
    assert o["open_incidents"] == total(an, "/incidents", status=OPEN_INCIDENT, origin=origin), "open_incidents"
    assert o["alerts_window"] == total(an, "/alerts", window=window, origin=origin), "alerts_window != /alerts?window"
    flows = total(an, "/flows", window=window, origin=origin)
    auths = total(an, "/auth-events", window=window, origin=origin)
    assert o["events"] == flows + auths, f"events {o['events']} != flows {flows} + auth events {auths}"
    for org in ("live", "simulation", "replay"):
        if origin in (None, org):
            want = total(an, "/flows", window=window, origin=org) + total(an, "/auth-events", window=window, origin=org)
            assert o["origins"].get(org, 0) == want, f"origins[{org}]"
    in_window = {a["id"] for a in every(an, "/alerts", window=window, origin=origin)}
    assert {a["id"] for a in o["recent_alerts"]} <= in_window, "recent_alerts outside the window"
    assert all(i["status"] in OPEN_INCIDENT for i in o["top_incidents"]), "a closed incident in top_incidents"
    crit_inc = total(an, "/incidents", status=OPEN_INCIDENT, severity="critical", origin=origin)
    score = min(100, sum(WEIGHT[s] * n for s, n in want_open.items()) + 5 * o["open_incidents"] + 10 * crit_inc)
    assert round(o["posture"]["score"]) == round(score), f"posture {o['posture']['score']} != formula {score}"
    level = (
        "info"
        if score < 10
        else "low"
        if score < 30
        else "medium"
        if score < 55
        else "high"
        if score < 80
        else "critical"
    )
    assert o["posture"]["level"] == level


@pytest.mark.parametrize("window", WINDOWS)
@pytest.mark.parametrize("origin", ORIGINS, ids=["all", "live", "simulation"])
def test_network_stats_reconcile(data: Any, origin: str | None, window: str) -> None:
    an: Api = data["analyst"]
    params = {"window": window} | ({"origin": origin} if origin else {})
    st = an.c.get("/network/stats", params=params).json()
    flows = every(an, "/flows", window=window, origin=origin)
    assert st["flows"] == len(flows), f"flows {st['flows']} != /flows {len(flows)}"
    assert st["bytes"] == sum(f["bytes_out"] + f["bytes_in"] for f in flows), "bytes"
    assert st["packets"] == sum(f["packets_out"] + f["packets_in"] for f in flows), "packets"
    assert st["unique_sources"] == len({f["src_ip"] for f in flows}), "unique_sources"
    assert st["unique_destinations"] == len({f["dst_ip"] for f in flows}), "unique_destinations"
    assert sum(p["flows"] for p in st["protocols"]) == len(flows), "protocols do not add up to flows"
    assert {p["protocol"]: p["flows"] for p in st["protocols"]} == dict(Counter(f["protocol"] for f in flows))
    assert sum(c["flows"] for c in st["conn_states"]) == len(flows), "conn_states do not add up"
    assert sum(s["flows"] for s in st["series"]) == len(flows), "series does not add up to flows"
    by_port = Counter(f["dst_port"] for f in flows)
    for tp in st["top_ports"]:
        assert tp["flows"] == by_port[tp["port"]], f"top_ports {tp}"
    if st["top_ports"]:
        assert st["top_ports"][0]["flows"] == max(by_port.values()), "top port is not the busiest"


@pytest.mark.parametrize("origin", ORIGINS, ids=["all", "live", "simulation"])
def test_topology_is_consistent(data: Any, origin: str | None) -> None:
    an: Api = data["analyst"]
    topo = an.c.get("/network/topology", params={"window": "24h"} | ({"origin": origin} if origin else {})).json()
    ids = {n["id"] for n in topo["nodes"]}
    assert len(topo["nodes"]) <= 60
    assert all(e["source"] in ids and e["target"] in ids for e in topo["edges"]), "edge to a missing node"
    flows = every(an, "/flows", window="24h", origin=origin)
    assert sum(e["flows"] for e in topo["edges"]) <= len(flows)
    if not topo["truncated"] and not any(n["kind"] == "aggregate" for n in topo["nodes"]):
        assert sum(e["flows"] for e in topo["edges"]) == len(flows), "untruncated topology loses flows"


@pytest.mark.parametrize("window", WINDOWS)
@pytest.mark.parametrize("origin", ORIGINS, ids=["all", "live", "simulation"])
def test_trends_and_detections_reconcile(data: Any, origin: str | None, window: str) -> None:
    an: Api = data["analyst"]
    params = {"window": window} | ({"origin": origin} if origin else {})
    series = an.c.get("/analytics/trends", params=params).json()["series"]
    alerts = every(an, "/alerts", window=window, origin=origin)
    by_sev = Counter(a["severity"] for a in alerts)
    got = {s: sum(p.get(s, 0) for p in series) for s in SEV}
    assert got == {s: by_sev.get(s, 0) for s in SEV}, f"trends {got} != /alerts?window by severity {dict(by_sev)}"
    rules = an.c.get("/analytics/detections", params=params).json()["rules"]
    by_rule = Counter(a["rule_id"] for a in alerts)
    for r in rules:
        mine = [a for a in alerts if a["rule_id"] == r["rule_id"]]
        assert r["alerts"] == by_rule[r["rule_id"]], f"{r['rule_id']} alerts {r['alerts']} != {by_rule[r['rule_id']]}"
        assert r["resolved"] == sum(a["status"] == "resolved" for a in mine), f"{r['rule_id']} resolved"
        assert r["false_positives"] == sum(a["status"] == "false_positive" for a in mine), f"{r['rule_id']} fp"
        triaged = r["resolved"] + r["false_positives"]
        if triaged == 0:
            assert r["false_positive_rate"] is None
        else:
            # the API rounds rates to 4 decimals (0.4667 for 7/15): within half a unit of the 4th
            assert abs(r["false_positive_rate"] - r["false_positives"] / triaged) <= 5e-5
    assert {r["rule_id"] for r in rules if r["alerts"]} == set(by_rule), "rules with alerts missing from detections"

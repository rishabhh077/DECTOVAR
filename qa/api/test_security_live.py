"""A7 security, API side: secret-bearing responses, sensor keys at rest and after deletion, the audit log, recordings
and batch ids across sensors, and object access across users. Live on 127.0.0.1:8001 with dectovar_test.
"""

from __future__ import annotations

import secrets
import subprocess
import uuid
from typing import Any

import httpx
import pytest

from api.conftest import BASE, Api, fresh_ip, token_for
from api.test_ingest_live import ingest
from api.test_m6_live import attacker, scan_flows
from api.test_runs_live import start, wait


def psql(sql: str) -> str:
    return subprocess.run(
        ["psql", "-h", "127.0.0.1", "-d", "dectovar_test", "-Atc", sql], capture_output=True, text=True, check=True
    ).stdout


def new_sensor(admin: Api) -> dict[str, Any]:
    r = admin.post("/sensors", json={"name": f"qa-sec-{uuid.uuid4().hex[:6]}"})
    assert r.status_code == 201
    return dict(r.json())


# ---------------------------------------------------------------- secrets in responses


@pytest.mark.parametrize("what", ["auth/token", "auth/login", "auth/ws-ticket", "sensors"])
def test_secret_responses_are_not_cacheable(admin: Api, admin_creds: tuple[str, str], what: str) -> None:
    email, pw = admin_creds
    h = {"X-Requested-With": "dectovar", "X-Forwarded-For": fresh_ip()}
    if what == "auth/token":
        r = httpx.post(f"{BASE}/auth/token", data={"username": email, "password": pw}, headers=h)
    elif what == "auth/login":
        r = httpx.post(f"{BASE}/auth/login", json={"email": email, "password": pw}, headers=h)
    elif what == "auth/ws-ticket":
        r = admin.c.post("/auth/ws-ticket")
    else:
        r = admin.c.post("/sensors", json={"name": "qa-cache"})
        admin.c.delete(f"/sensors/{r.json()['id']}")
    assert r.status_code in (200, 201)
    cc = r.headers.get("cache-control", "")
    assert "no-store" in cc, f"{what} returns a secret with Cache-Control {cc!r}"


# ---------------------------------------------------------------- sensor keys


def test_sensor_key_shown_once_and_hashed_at_rest(admin: Api, spec: dict[str, Any]) -> None:
    s = new_sensor(admin)
    key = s["key"]
    try:
        assert len(key) >= 32
        listed = admin.get("/sensors").text
        assert key not in listed and key[8:] not in listed, "the sensor key appears in GET /sensors"
        assert key not in psql("select * from sensors"), "the sensor key is stored in plain text"
        assert key not in psql("select detail::text from audit_log"), "the sensor key is in the audit log"
        assert ingest(spec, key, {"flows": scan_flows(attacker(), ports=3)}).status_code == 202
        assert ingest(spec, key[:-1] + ("A" if key[-1] != "A" else "B"), {"flows": []}).status_code == 401
    finally:
        admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")
    assert ingest(spec, key, {"flows": scan_flows(attacker(), ports=3)}).status_code == 401, (
        "deleted sensor's key works"
    )


def test_passwords_never_in_audit_log(admin: Api, make_user: Any, spec: dict[str, Any]) -> None:
    u = make_user("analyst")
    newpw = secrets.token_urlsafe(18)
    t = token_for(u.email, u.password)
    r = httpx.post(
        f"{BASE}/auth/change-password",
        json={"current_password": u.password, "new_password": newpw},
        headers={"Authorization": f"Bearer {t}", "X-Requested-With": "dectovar", "X-Forwarded-For": fresh_ip()},
    )
    assert r.status_code == 204
    httpx.post(
        f"{BASE}/auth/login",
        json={"email": u.email, "password": "wrong-" + newpw},
        headers={"X-Requested-With": "dectovar", "X-Forwarded-For": fresh_ip()},
    )
    dump = psql("select detail::text from audit_log")
    for secret in (u.password, newpw, "wrong-" + newpw):
        assert secret not in dump, "a password is in the audit log"
    shown = admin.get("/audit", params={"limit": 200}).text
    assert u.password not in shown and newpw not in shown


# ---------------------------------------------------------------- recordings and batch ids across sensors


def test_recording_id_cannot_be_used_by_another_sensor(admin: Api, spec: dict[str, Any]) -> None:
    a, b = new_sensor(admin), new_sensor(admin)
    rec = {"id": str(uuid.uuid4()), "name": "qa capture A"}
    try:
        r = ingest(spec, a["key"], {"flows": scan_flows(attacker(), ports=5), "recording": rec})
        assert r.status_code == 202, r.text
        r2 = ingest(spec, b["key"], {"flows": scan_flows(attacker(), ports=5), "recording": rec})
        assert r2.status_code == 409, f"sensor B wrote into sensor A's recording: {r2.status_code}"
        run = admin.get("/runs", params={"limit": 200}).json()["items"]
        mine = [x for x in run if x["scenario_name"] == "qa capture A"]
        assert len(mine) == 1 and mine[0]["kind"] == "replay" and mine[0]["status"] == "completed", mine
        flows = admin.get("/flows", params={"run_id": mine[0]["id"], "limit": 200}).json()
        assert flows["total"] == 5 and {f["origin"] for f in flows["items"]} == {"replay"}
        sensors = {x["id"]: x for x in admin.get("/sensors").json()["items"]}
        assert sensors[a["id"]].get("status") != "online", "a recording made the sensor online"
        admin.c.delete(f"/runs/{mine[0]['id']}")
    finally:
        for s in (a, b):
            admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


def test_recording_cannot_claim_live_origin(admin: Api, spec: dict[str, Any]) -> None:
    s = new_sensor(admin)
    try:
        fl = scan_flows(attacker(), ports=2)
        for f in fl:
            f["origin"] = "live"
        r = ingest(spec, s["key"], {"flows": fl, "recording": {"id": str(uuid.uuid4()), "name": "qa live claim"}})
        body = r.json()
        assert r.status_code == 202 and body["accepted"] == 0, f"a row naming its own origin was stored: {body}"
        assert all("origin" in x["reason"] for x in body["rejected"]) and len(body["rejected"]) == len(fl)
        assert admin.get("/flows", params={"src_ip": fl[0]["src_ip"]}).json()["total"] == 0
    finally:
        admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


def test_batch_id_is_per_sensor(admin: Api, spec: dict[str, Any]) -> None:
    a, b = new_sensor(admin), new_sensor(admin)
    bid = str(uuid.uuid4())
    src_a, src_b = attacker(), attacker()
    try:
        r1 = ingest(spec, a["key"], {"flows": scan_flows(src_a, ports=7), "batch_id": bid})
        r2 = ingest(spec, a["key"], {"flows": scan_flows(src_a, ports=7), "batch_id": bid})
        assert r1.status_code == r2.status_code == 202 and r1.json() == r2.json()
        assert admin.get("/flows", params={"src_ip": src_a}).json()["total"] == 7, "a resend was stored twice"
        r3 = ingest(spec, b["key"], {"flows": scan_flows(src_b, ports=4), "batch_id": bid})
        assert r3.status_code == 202 and r3.json()["accepted"] == 4, f"sensor B got sensor A's answer: {r3.json()}"
        assert admin.get("/flows", params={"src_ip": src_b}).json()["total"] == 4, "B's batch was dropped as A's resend"
    finally:
        for s in (a, b):
            admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


# ---------------------------------------------------------------- objects across users


def test_runs_belong_to_their_starter(spec: dict[str, Any], make_user: Any, admin: Api) -> None:
    ua, ub = make_user("analyst"), make_user("analyst")
    a, b = Api(spec, token=token_for(ua.email, ua.password)), Api(spec, token=token_for(ub.email, ub.password))
    runs: list[str] = []
    run = start(a, runs, "baseline", speed=20, seed=11)
    try:
        assert b.c.post(f"/runs/{run['id']}/stop").status_code == 403, "another analyst stopped my run"
        wait(a, run["id"], ("completed", "failed", "stopped"), timeout=60)
        assert b.c.delete(f"/runs/{run['id']}").status_code == 403, "another analyst deleted my run"
        assert b.c.get(f"/runs/{run['id']}").status_code == 200  # reading is allowed
    finally:
        admin.c.delete(f"/runs/{run['id']}")


def test_ids_from_other_roles(spec: dict[str, Any], make_user: Any, admin: Api) -> None:
    v = make_user("viewer")
    viewer = Api(spec, token=token_for(v.email, v.password))
    target = make_user("analyst")
    assert viewer.c.get(f"/users/{target.id}").status_code in (403, 404, 405)
    assert viewer.c.patch(f"/users/{target.id}", json={"role": "admin"}).status_code == 403
    assert viewer.c.patch(f"/users/{v.id}", json={"role": "admin"}).status_code == 403, "a viewer raised their own role"
    me = viewer.c.patch("/auth/me", json={"role": "admin", "name": "x"})
    assert me.status_code in (200, 422) and viewer.c.get("/auth/me").json()["role"] == "viewer"
    assert viewer.c.get("/incidents/INC-0001").status_code == 422, "an incident ref accepted as an id"
    assert viewer.c.get(f"/alerts/{uuid.uuid4()}").status_code == 404
    assert viewer.c.get("/sensors").status_code == 403 and viewer.c.get("/audit").status_code == 403

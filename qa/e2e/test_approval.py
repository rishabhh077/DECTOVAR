"""A6 step 9, the approval path, in a real browser with real accounts (E8 /response).

An analyst proposes a disruptive action on an incident; the analyst cannot approve it; an admin who proposes a
disruptive action gets no Approve button and the API refuses them (403); a second admin approves both; the analyst
records one as carried out. Every step is a click on the page; the API is used for set-up and to check the result.
Web 127.0.0.1:3001, API 127.0.0.1:8001.
"""

from __future__ import annotations

import re
import secrets
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from playwright.sync_api import Browser, Page, expect

from api.test_m6_live import scan_flows
from e2e.test_login_shell import API, WEB, Watched, admin_token, browser, settled, sign_in  # noqa: F401


def make(h: dict[str, str], role: str, made: list[str]) -> dict[str, str]:
    email, pw = f"qa-appr-{role}-{uuid.uuid4().hex[:6]}@qa.test", secrets.token_urlsafe(18)
    name = f"QA {role.title()} {email[8:14]}"
    r = httpx.post(API + "/users", json={"email": email, "name": name, "role": role, "password": pw}, headers=h)
    assert r.status_code == 201, r.text
    made.append(r.json()["id"])
    return {"id": r.json()["id"], "email": email, "password": pw, "name": name}


@pytest.fixture
def world(admin_token: str) -> Iterator[dict[str, Any]]:  # noqa: F811
    h = {"Authorization": f"Bearer {admin_token}", "X-Requested-With": "dectovar"}
    made: list[str] = []
    people = {"analyst": make(h, "analyst", made), "admin1": make(h, "admin", made), "admin2": make(h, "admin", made)}
    s = httpx.post(API + "/sensors", json={"name": f"qa-appr-{uuid.uuid4().hex[:6]}"}, headers=h).json()
    src = f"203.0.113.{secrets.randbelow(200) + 20}"
    assert (
        httpx.post(API + "/ingest", json={"flows": scan_flows(src)}, headers={"X-Sensor-Key": s["key"]}).status_code
        == 202
    )
    alert = httpx.get(API + "/alerts", params={"src_ip": src, "rule_id": "ares.port_scan.vertical"}, headers=h).json()[
        "items"
    ][0]
    inc = httpx.post(
        API + "/incidents",
        json={"title": f"QA approval path {src}", "severity": "high", "alert_ids": [alert["id"]]},
        headers=h,
    ).json()
    yield {"people": people, "incident": inc, "h": h, "src": src}
    httpx.delete(f"{API}/sensors/{s['id']}", headers=h)
    for uid in made:
        httpx.patch(f"{API}/users/{uid}", json={"is_active": False}, headers=h)


def actions_of(w: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = httpx.get(API + "/actions", params={"limit": 200}, headers=w["h"]).json()["items"]
    return {a["title"]: a for a in items if a["incident_id"] == w["incident"]["id"]}


def propose(p: Page, iid: str, title: str, target: str, disruptive: bool) -> None:
    p.goto(f"{WEB}/incidents/{iid}")
    settled(p)
    p.get_by_role("button", name="Propose action").click()
    p.get_by_label("Action", exact=True).fill(title)
    p.get_by_label("Why", exact=True).fill("Source scanned 300 ports in 15 s; blocking stops the next stage.")
    p.get_by_label("Target (optional)").fill(target)
    if disruptive:
        p.get_by_label(re.compile(r"^Disruptive")).check()
    p.get_by_role("button", name="Propose action").last.click()
    expect(p.get_by_role("heading", name=title).first).to_be_visible(timeout=10_000)


def queue(p: Page, label: str) -> None:
    p.get_by_role("radiogroup", name="Queue").get_by_role("radio", name=re.compile(rf"^{label}")).click()
    p.wait_for_timeout(500)


def card(p: Page, title: str) -> Any:
    return p.get_by_role("article", name=title)


def test_approval_path(browser: Browser, world: dict[str, Any]) -> None:  # noqa: F811
    iid = world["incident"]["id"]
    ppl = world["people"]
    tag = uuid.uuid4().hex[:4]
    by_analyst = f"Block the scanning source at the firewall {tag}"
    by_admin = f"Disable the exposed admin account {tag}"
    tabs = {}
    for who in ("analyst", "admin1", "admin2"):
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        tabs[who] = Watched(ctx)
        sign_in(tabs[who].page, ppl[who])

    # the analyst proposes a disruptive action, through the incident page
    a = tabs["analyst"].page
    propose(a, iid, by_analyst, world["src"], disruptive=True)
    act = actions_of(world)[by_analyst]
    assert act["status"] == "proposed" and act["disruptive"] and act["requested_by"]["id"] == ppl["analyst"]["id"]
    a.goto(WEB + "/response")
    settled(a)
    expect(card(a, by_analyst)).to_be_visible()
    expect(card(a, by_analyst).get_by_role("button", name="Approve")).to_have_count(0)  # analysts never approve

    # an admin proposes a disruptive action: no Approve button for them, and the API says 403
    m1 = tabs["admin1"].page
    propose(m1, iid, by_admin, "svc-backup", disruptive=True)
    own = actions_of(world)[by_admin]
    m1.goto(WEB + "/response")
    settled(m1)
    expect(card(m1, by_admin)).to_be_visible()
    expect(card(m1, by_admin).get_by_role("button", name="Approve")).to_have_count(0)
    expect(card(m1, by_admin)).to_contain_text("a different admin must approve it")
    expect(card(m1, by_admin).get_by_role("button", name="Reject")).to_have_count(1)  # may still withdraw it
    t1 = httpx.post(
        API + "/auth/token",
        data={"username": ppl["admin1"]["email"], "password": ppl["admin1"]["password"]},
        headers={"X-Forwarded-For": f"2001:db8:a99::{secrets.randbits(16):x}"},
    ).json()["access_token"]
    r = httpx.post(
        f"{API}/actions/{own['id']}/decision", json={"decision": "approve"}, headers={"Authorization": f"Bearer {t1}"}
    )
    assert r.status_code == 403, f"requester approved their own disruptive action: {r.status_code}"
    expect(card(m1, by_analyst).get_by_role("button", name="Approve")).to_have_count(1)  # but can approve others'

    # a second admin approves both, through the dialog
    m2 = tabs["admin2"].page
    m2.goto(WEB + "/response")
    settled(m2)
    m2.on("response", lambda r: print("  ", r.request.method, r.status, r.url[-60:]) if "/decision" in r.url else None)
    for title in (by_analyst, by_admin):
        card(m2, title).get_by_role("button", name="Approve").click()
        dialog = m2.get_by_role("dialog", name="Approve this action?")
        expect(dialog).to_contain_text("DECTOVAR will not do it itself")
        dialog.get_by_label("Decision note (optional)").fill("Checked the target; approved.")
        dialog.get_by_role("button", name="Approve action").click()
        expect(dialog).to_have_count(0)
    responses: list[str] = []
    for _ in range(20):
        now = actions_of(world)
        if all(now[t]["status"] == "approved" for t in (by_analyst, by_admin)):
            break
        m2.wait_for_timeout(250)
    shown = m2.locator('[role="alert"], [role="status"]').all_inner_texts()
    print("\npage messages:", [x for x in shown if x.strip()][:6], responses)
    for title in (by_analyst, by_admin):
        assert now[title]["status"] == "approved" and now[title]["decided_by"]["id"] == ppl["admin2"]["id"], now[title]

    # the analyst records one as carried out
    a.reload()
    settled(a)
    queue(a, "To carry out")
    card(a, by_analyst).get_by_role("button", name="Mark as carried out").click()
    dialog = a.get_by_role("dialog", name="Record it as carried out?")
    dialog.get_by_label("What was done (optional)").fill("Firewall rule 4021 added by hand.")
    dialog.get_by_role("button", name="Record as carried out").click()
    expect(dialog).to_have_count(0)
    for _ in range(20):  # the dialog closes as the request goes out; poll until the API has it
        done = actions_of(world)[by_analyst]
        if done["status"] == "completed":
            break
        a.wait_for_timeout(250)
    assert done["status"] == "completed" and done["completed_at"] and done["execution"] == "manual", done
    expect(card(a, by_analyst)).to_have_count(0)  # it left the "To carry out" queue
    queue(a, "Carried out")
    history = card(a, by_analyst).get_by_role("list", name="Action history")
    for name in (ppl["analyst"]["name"], ppl["admin2"]["name"]):
        expect(history).to_contain_text(name)
    expect(card(a, by_analyst).get_by_role("button", name="Mark as carried out")).to_have_count(0)

    # the incident timeline has proposal, decision and completion
    tl = httpx.get(f"{API}/incidents/{iid}", headers=world["h"]).json()["timeline"]
    assert sum(e["kind"] == "action" for e in tl) >= 5, [e["kind"] for e in tl]
    for t in tabs.values():
        assert not t.errors, t.errors
        t.page.context.close()

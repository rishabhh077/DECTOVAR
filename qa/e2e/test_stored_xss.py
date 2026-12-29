"""A7 stored text in the browser: every field a user can type is shown as text on every page that shows it.

Payloads go in through the API (set-up): a user name, incident title and notes, an alert note, an action's title,
rationale and target, a sensor name, a report title, a recording name and an asset hostname. Then an admin opens
each page that shows them. A payload that runs sets `window.__xss`; one that becomes markup leaves an element marked
`data-xss`. Both must be absent, and the text must be visible as text.
"""

from __future__ import annotations

import re
import secrets
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from playwright.sync_api import Browser

from api.test_m6_live import scan_flows
from e2e.test_login_shell import API, WEB, Watched, admin_token, browser, settled, sign_in  # noqa: F401

MARK = uuid.uuid4().hex[:6]


def payload(field: str) -> str:
    """At most about 80 characters, under the 120-character name limits."""
    return f"{field}-{MARK} <img src=x data-xss={field} onerror=window.__xss=1><b data-xss={field}>b</b>"


@pytest.fixture(scope="module")
def planted(admin_token: str) -> Iterator[dict[str, Any]]:  # noqa: F811
    h = {"Authorization": f"Bearer {admin_token}", "X-Requested-With": "dectovar"}
    c = httpx.Client(base_url=API, headers=h, timeout=30)
    pw = secrets.token_urlsafe(18)
    viewer_email = f"qa-xss-{MARK}@qa.test"
    u = c.post("/users", json={"email": viewer_email, "name": payload("user"), "role": "admin", "password": pw}).json()
    s = c.post("/sensors", json={"name": payload("sensor")}).json()
    # a source no other test uses, so the scan makes a new alert instead of joining an earlier open one
    src = f"2001:db8:5e:{secrets.randbelow(65536):x}::{secrets.randbelow(65536):x}"
    k = {"X-Sensor-Key": s["key"]}
    assert httpx.post(API + "/ingest", json={"flows": scan_flows(src)}, headers=k).status_code == 202
    rec_flows = scan_flows(f"198.51.100.{secrets.randbelow(200) + 20}", ports=20)
    rec_name = f"recording-{MARK} <img src=x data-xss=recording onerror=window.__xss=1>"  # no "/": names are file names
    rr = httpx.post(
        API + "/ingest",
        json={"flows": rec_flows, "recording": {"id": str(uuid.uuid4()), "name": rec_name}},
        headers=k,
    )
    assert rr.status_code == 202 and rr.json()["accepted"] == len(rec_flows), rr.text
    found: list[dict] = []
    for _ in range(20):  # the pipeline creates alerts asynchronously
        found = c.get("/alerts", params={"src_ip": src, "limit": 20}).json()["items"]
        if any(not a.get("incident_id") for a in found):
            break
        time.sleep(0.5)
    # correlation may put the scan alert straight into an open incident that earlier tests left for the same
    # target; any alert of this source that is not in an incident will do
    alert = next(a for a in found if not a.get("incident_id"))
    c.post(f"/alerts/{alert['id']}/notes", json={"body": payload("alert_note")})
    inc = c.post(
        "/incidents", json={"title": payload("incident_title"), "severity": "high", "alert_ids": [alert["id"]]}
    ).json()
    assert "id" in inc, inc
    c.post(f"/incidents/{inc['id']}/notes", json={"body": payload("incident_note")})
    c.post(
        f"/incidents/{inc['id']}/actions",
        json={
            "title": payload("action_title"),
            "rationale": payload("action_why"),
            "target": payload("action_target"),
            "disruptive": False,
        },
    )
    rep = c.post(
        "/reports", json={"kind": "incident", "incident_id": inc["id"], "title": payload("report_title")}
    ).json()
    assets = [
        x for x in c.get("/assets", params={"q": "10.20.0.10", "limit": 200}).json()["items"] if x["ip"] == "10.20.0.10"
    ]
    if assets:
        c.patch(f"/assets/{assets[0]['id']}", json={"hostname": payload("asset")})
    yield {
        "user": {"id": u["id"], "email": viewer_email, "password": pw, "name": payload("user")},
        "incident": inc,
        "alert": alert,
        "report": rep,
        "asset": assets[0] if assets else None,
    }
    c.patch(f"/users/{u['id']}", json={"is_active": False})
    c.delete(f"/sensors/{s['id']}")
    for r in c.get("/runs", params={"limit": 200}).json()["items"]:
        if MARK in r["scenario_name"]:
            c.delete(f"/runs/{r['id']}")


PAGES = [
    ("/command", ["incident_title", "user"]),  # it lists only the top incidents; the shell always shows the user
    ("/incidents", ["incident_title"]),
    (
        "/incidents/{incident}",
        ["incident_title", "incident_note", "action_title", "action_why", "action_target", "asset"],
    ),
    ("/alerts/{alert}", ["alert_note", "incident_title"]),
    ("/response?queue=all", ["action_title", "action_why", "action_target", "incident_title"]),
    ("/reports", ["report_title"]),
    ("/reports/{report}", ["report_title", "incident_title", "incident_note"]),
    ("/live", ["recording"]),
    ("/settings", ["user", "sensor"]),
    ("/network", ["asset", "user"]),  # topology labels show hostnames only for its top 60 nodes
    ("/profile", ["user"]),
]


@pytest.mark.parametrize("route, fields", PAGES, ids=[p for p, _ in PAGES])
def test_stored_text_is_text(browser: Browser, planted: dict[str, Any], route: str, fields: list[str]) -> None:  # noqa: F811
    url = route.format(incident=planted["incident"]["id"], alert=planted["alert"]["id"], report=planted["report"]["id"])
    ctx = browser.new_context(viewport={"width": 1440, "height": 1000})
    w = Watched(ctx)
    p = w.page
    sign_in(p, planted["user"])  # an admin whose own name is a payload: the shell shows it on every page
    p.goto(WEB + url)
    settled(p)
    body = ""
    sections = ["Users", "Sensors"] if route == "/settings" else [None]
    for section in sections:  # Settings shows one section at a time ("Settings section" radios)
        if section:
            p.get_by_role("radiogroup", name="Settings section").get_by_role("radio", name=section).click()
        p.wait_for_timeout(1000)
        ran = p.evaluate("window.__xss || null")
        injected = p.locator("[data-xss]").evaluate_all("els => els.map(e => e.tagName + ':' + e.dataset.xss)")
        assert ran is None, f"{url} {section or ''}: stored script ran from {ran}"
        assert not injected, f"{url} {section or ''}: stored text became markup: {injected}"
        body += p.locator("body").inner_text()
    shown = [f for f in fields if f"{f}-{MARK}" in body]
    missing = [f for f in fields if f not in shown]
    print(f"\n{url}: shown as text {shown}; not on this page {missing}")
    assert shown, f"{url}: none of {fields} is on the page, so this page proves nothing"
    assert re.search(r"<img src=x", body), f"{url}: the markup characters are not visible as text"
    assert not [e for e in w.errors if e.startswith("pageerror")], w.errors
    ctx.close()

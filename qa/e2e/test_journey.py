"""A6: the ten-step journey in a real browser.

Every step is driven through the page; the API is used only for set-up, clean-up and to check that what the page
shows equals what the database holds. Expects a clean dectovar_test (qa/e2e/reset_test_db.sh), the API on 8001
and ARMIN's web build on 3001. Fails on any console error or uncaught exception. One screenshot per step in
qa/e2e/shots/ (gitignored).

    DECTOVAR_QA_ADMIN_EMAIL=... DECTOVAR_QA_ADMIN_PASSWORD=... .venv/bin/pytest -q -p no:playwright e2e/test_journey.py
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from playwright.sync_api import Browser, Page, expect

from e2e.test_login_shell import API, WEB, Watched, admin_token, browser, settled  # noqa: F401  (fixtures)

SHOTS = Path(__file__).parent / "shots"
SCENARIO = "Multi-stage intrusion"
NOTE = "Contained at the firewall by hand; checked by ARMIN's journey."
WINDOW_FROM_LABEL = {
    "15 min": "15m",
    "1 hour": "1h",
    "6 hours": "6h",
    "24 hours": "24h",
    "7 days": "7d",
    "30 days": "30d",
}


def num(text: str) -> int:
    digits = re.sub(r"[^\d]", "", text)
    assert digits, f"not a number on the page: {text!r}"
    return int(digits)


class Journey:
    def __init__(self, page: Page, admin: httpx.Client) -> None:
        self.page, self.admin, self.step_no = page, admin, 0
        self.navigations = 0
        self.t0 = time.monotonic()
        SHOTS.mkdir(exist_ok=True)
        for old in SHOTS.glob("*.png"):
            old.unlink()

    def shot(self, name: str) -> None:
        self.step_no += 1
        self.page.screenshot(path=str(SHOTS / f"{self.step_no:02d}-{name}.png"), full_page=False)
        print(f"  step {self.step_no:2d} {name:28} {time.monotonic() - self.t0:5.1f} s")

    def api(self, path: str, **params: Any) -> Any:
        r = self.admin.get(path, params=params)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        return r.json()

    def kpi(self, label: str | re.Pattern[str]) -> str:
        dt = self.page.locator("dt").filter(has_text=label).first
        return str(dt.locator("xpath=following-sibling::dd[1]/span[1]").inner_text())

    def simulated_label_shown(self, where: str) -> None:
        band = self.page.get_by_test_id("origin-band")
        stamp = self.page.locator('[data-origin="simulation"]')
        assert band.count() > 0 or stamp.count() > 0, f"{where}: simulated data shown without a simulation label"


@pytest.fixture
def admin(admin_token: str) -> Any:  # noqa: F811
    with httpx.Client(base_url=API, headers={"Authorization": f"Bearer {admin_token}"}) as c:
        yield c
        for r in c.get("/runs", params={"limit": 200}).json()["items"]:  # clean-up, also after a failure
            if r["status"] in ("queued", "running"):
                c.post(f"/runs/{r['id']}/stop", headers={"X-Requested-With": "dectovar"})
                time.sleep(1)
            c.delete(f"/runs/{r['id']}")


def test_journey(browser: Browser, admin: httpx.Client) -> None:  # noqa: F811
    # ---- set-up: a clean database
    assert admin.get("/runs").json()["total"] == 0 and admin.get("/alerts").json()["total"] == 0, (
        "database not clean: run qa/e2e/reset_test_db.sh with the API stopped"
    )
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    w = Watched(ctx)
    p = w.page
    j = Journey(p, admin)
    p.on("framenavigated", lambda f: setattr(j, "navigations", j.navigations + 1) if f == p.main_frame else None)

    # 1. the application is up
    assert admin.get("/health").json()["status"] == "ok"
    p.goto(WEB + "/")
    expect(p.get_by_role("heading", level=1)).to_be_visible()
    j.shot("landing")

    # 2. sign in through the demo entry
    demo = "Open the interactive demo"
    p.get_by_role("link", name=demo).or_(p.get_by_role("button", name=demo)).first.click()
    p.wait_for_url(re.compile(r"/login"))  # the landing entry leads to /login, whose button signs in
    p.get_by_role("button", name=demo).click()
    p.wait_for_url(re.compile(r"/(command|live)"), timeout=15_000)
    expect(p.get_by_role("button", name=re.compile(r"^Account: "))).to_be_visible()
    if "/command" not in p.url:
        p.get_by_role("navigation", name="Primary").locator('a[href="/command"]').click()
        p.wait_for_url(re.compile(r"/command"))
    settled(p)
    j.shot("signed-in-demo")

    # 3. Command Centre shows the numbers /overview gives
    def command_matches_overview(origin: str) -> None:
        label = p.locator("dt").filter(has_text=re.compile(r"^Alerts in the last ")).first.inner_text()
        win = WINDOW_FROM_LABEL[label.removeprefix("Alerts in the last ").strip()]
        o = j.api("/overview", window=win, origin=origin)
        expect(p.locator("dt").filter(has_text="Open incidents")).to_be_visible()
        page_vals = {
            "Open alerts": num(j.kpi("Open alerts")),
            "Open incidents": num(j.kpi("Open incidents")),
            "Alerts in window": num(j.kpi(re.compile(r"^Alerts in the last "))),
            "Events in window": num(j.kpi("Events in window")),
        }
        api_vals = {
            "Open alerts": sum(o["open_alerts"].values()),
            "Open incidents": o["open_incidents"],
            "Alerts in window": o["alerts_window"],
            "Events in window": o["events"],
        }
        assert page_vals == api_vals, f"Command Centre ({origin}, {win}) {page_vals} != /overview {api_vals}"

    command_matches_overview("live")
    j.shot("command-centre-clean")

    # 4. run a labelled simulation from the Live Threat Monitor
    p.get_by_role("navigation", name="Primary").locator('a[href="/live"]').click()
    p.wait_for_url(re.compile(r"/live"))
    settled(p)
    p.locator("label").filter(has_text=SCENARIO).click()
    p.get_by_role("radiogroup", name="Replay speed").get_by_role("radio", name="20×").click()
    nav_before = j.navigations
    p.get_by_role("button", name="Start run").click()
    run_panel = p.get_by_test_id("active-run")
    expect(run_panel).to_have_attribute("data-origin", "simulation", timeout=10_000)
    j.simulated_label_shown("/live during a run")
    run = j.api("/runs", limit=1)["items"][0]
    assert run["scenario_id"] == "multi_stage" and run["speed"] == 20, run
    expect(p.get_by_role("button", name=f"Account: {run['started_by']['name']}")).to_be_visible()  # started by me

    j.shot("run-started")

    # 5. detections arrive on screen without a reload, labelled simulation
    feed = p.get_by_role("list", name="Alerts, newest first")
    expect(feed.locator("li").first).to_be_visible(timeout=30_000)
    j.shot("first-alert-arrived")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and j.api(f"/runs/{run['id']}")["status"] not in ("completed", "failed"):
        p.wait_for_timeout(500)
    run = j.api(f"/runs/{run['id']}")
    assert run["status"] == "completed", run
    p.wait_for_timeout(1500)
    assert j.navigations == nav_before, "the page navigated or reloaded while alerts arrived"
    rows = feed.locator("li")
    origins = set(rows.evaluate_all("els => els.map(e => e.dataset.origin)"))
    assert origins == {"simulation"}, f"feed rows labelled {origins}"
    api_alerts = j.api("/alerts", run_id=run["id"], limit=200)
    assert rows.count() == api_alerts["total"], f"feed shows {rows.count()} alerts, the run has {api_alerts['total']}"
    j.shot("run-alerts")

    # 3 again, with data: the Command Centre's simulation posture equals /overview
    p.get_by_role("navigation", name="Primary").locator('a[href="/command"]').click()
    p.wait_for_url(re.compile(r"/command"))
    settled(p)
    p.get_by_role("radiogroup", name="Posture for").get_by_role("radio", name="Simulation").click()
    p.wait_for_url(re.compile(r"origin=simulation"))
    p.wait_for_timeout(1500)
    command_matches_overview("simulation")
    j.simulated_label_shown("/command with simulation posture")
    j.shot("command-centre-simulation")

    # 6. open an alert (the highest-risk one, from the Live feed)
    top = max(api_alerts["items"], key=lambda a: a["risk_score"])
    p.get_by_role("navigation", name="Primary").locator('a[href="/live"]').click()
    p.wait_for_url(re.compile(r"/live"))
    p.get_by_role("list", name="Alerts, newest first").locator(f'a[href="/alerts/{top["id"]}"]').first.click()
    p.wait_for_url(re.compile(rf"/alerts/{top['id']}"))
    settled(p)
    detail = j.api(f"/alerts/{top['id']}")
    expect(p.get_by_role("heading", level=1)).to_contain_text(detail["title"])
    j.simulated_label_shown("/alerts/<id>")
    j.shot("alert-detail")

    # 7. evidence: observed against threshold, sample events
    ev = p.get_by_role("region", name="Evidence")
    table = ev.get_by_role("table", name=re.compile("Observed values against the thresholds"))
    body_rows = table.locator("tbody tr")
    obs = detail["evidence"]["observations"]
    assert body_rows.count() == len(obs), f"{body_rows.count()} observation rows, API has {len(obs)}"
    for i, o in enumerate(obs):
        cells = body_rows.nth(i).locator("th, td")
        assert o["label"] in cells.nth(0).inner_text(), (o["label"], cells.nth(0).inner_text())
        if isinstance(o["observed"], (int, float)):
            shown = cells.nth(1).inner_text()
            assert str(round(o["observed"])) in re.sub(r"[,\s]", "", shown) or f"{o['observed']}" in shown, (o, shown)
    samples = ev.get_by_text(re.compile(r"Stored with the alert: [\d,]+ sample flows"))
    assert num(samples.inner_text().split("sample flows")[0]) == len(detail["evidence"]["sample_flow_ids"])
    j.shot("evidence")

    # 8. severity and recommendations
    risk = p.get_by_role("region", name="Severity and risk")
    assert str(round(detail["risk_score"])) in risk.inner_text()
    expect(risk.locator(f'[data-severity="{detail["severity"]}"]').first).to_be_visible()
    recs = p.get_by_role("region", name="Recommendations")
    for r in detail["recommendations"]:
        expect(recs).to_contain_text(r["title"])
    if not detail["recommendations"]:
        expect(recs).to_contain_text("no recommendations")
    j.shot("severity-recommendations")

    # 9. incident status through the workflow
    assert detail["incident_id"], "multi_stage alert not correlated into an incident"
    p.get_by_role("region", name="Incident").locator(f'a[href="/incidents/{detail["incident_id"]}"]').click()
    p.wait_for_url(re.compile(rf"/incidents/{detail['incident_id']}"))
    settled(p)
    j.simulated_label_shown("/incidents/<id>")
    for label, status in (("Investigating", "investigating"), ("Contained", "contained"), ("Resolved", "resolved")):
        p.get_by_role("button", name="Change status").click()
        p.get_by_role("menuitem", name=label).click()
        for _ in range(40):
            if j.api(f"/incidents/{detail['incident_id']}")["status"] == status:
                break
            p.wait_for_timeout(250)
        assert j.api(f"/incidents/{detail['incident_id']}")["status"] == status, f"page set {label}, API disagrees"
    p.get_by_role("textbox", name="Note").fill(NOTE)
    p.get_by_role("button", name="Add note").click()
    expect(p.get_by_text("Contained at the firewall by hand")).to_be_visible()
    for _ in range(20):  # the page shows the note; the API must have stored it
        inc = j.api(f"/incidents/{detail['incident_id']}")
        if any(e["kind"] == "note" for e in inc["timeline"]):
            break
        p.wait_for_timeout(250)
    kinds = [e["kind"] for e in inc["timeline"]]
    assert "note" in kinds, f"note shown on the page but not on the stored timeline after 5 s: {kinds}"
    assert inc["resolved_at"], f"incident resolved on the page but resolved_at is empty: {inc['status']}"
    j.shot("incident-resolved")

    # 10. report generated from the incident, shown, downloaded in every format, listed with its origin
    note = NOTE
    iid = detail["incident_id"]
    p.get_by_role("button", name="Create report").click()
    p.wait_for_url(re.compile(r"/reports/[0-9a-f-]{36}"), timeout=15_000)
    settled(p)
    rid = p.url.rstrip("/").split("/")[-1].split("?")[0]
    rep = j.api(f"/reports/{rid}")
    assert rep["kind"] == "incident" and rep["incident_id"] == iid and rep["origins"] == ["simulation"], rep
    statement = p.get_by_role("note").filter(has_text=re.compile("simulat", re.I)).first
    expect(statement).to_be_visible()
    j.simulated_label_shown("/reports/<id>")
    expect(p.locator("main")).to_contain_text("Resolved")
    expect(p.locator("main")).to_contain_text(note)
    j.shot("report")
    files: dict[str, bytes] = {}
    for fmt in ("PDF", "CSV", "JSON"):
        with p.expect_download(timeout=20_000) as dl:
            p.get_by_role("main").get_by_role("button", name=f"Download {fmt}").or_(
                p.get_by_role("main").get_by_role("link", name=f"Download {fmt}")
            ).first.click()
        path = dl.value.path()
        assert path, f"{fmt} download failed: {dl.value.failure()}"
        files[fmt] = Path(path).read_bytes()
    assert files["PDF"].startswith(b"%PDF-"), "the PDF download is not a PDF"
    import io

    from pypdf import PdfReader

    pdf_text = " ".join((pg.extract_text() or "") for pg in PdfReader(io.BytesIO(files["PDF"])).pages)
    flat = re.sub(r"\s+", " ", pdf_text)
    assert re.search("simulat", flat, re.I), "the PDF does not state its simulated origin"
    assert "Resolved" in flat or "resolved" in flat, "the PDF does not show the incident status"
    assert note[:40] in flat, "the PDF does not contain the note"
    csv_text = files["CSV"].decode("utf-8-sig")
    assert iid in csv_text and "simulation" in csv_text and note[:40] in csv_text, (
        "CSV lacks the incident id, origin or note"
    )
    import json as _json

    js = _json.loads(files["JSON"])
    blob = _json.dumps(js)
    assert iid in blob and note[:40] in blob, "JSON lacks the incident id or the note"
    assert (
        js.get("origins") == ["simulation"]
        or js.get("report", {}).get("origins") == ["simulation"]
        or ('"origins": ["simulation"]' in blob)
    ), "JSON does not state origins [simulation]"
    j.shot("downloads")
    p.get_by_role("navigation", name="Primary").locator('a[href="/reports"]').click()
    p.wait_for_url(re.compile(r"/reports$|/reports\?"))
    settled(p)
    row = p.get_by_role("list", name="Reports").locator("li").filter(has=p.locator(f'a[href="/reports/{rid}"]'))
    expect(row).to_have_count(1)
    expect(row.locator('[data-origin="simulation"]').first).to_be_visible()
    j.shot("reports-list")

    # ---- the whole journey: no console errors, about a minute
    assert not w.errors, w.errors
    print(f"journey took {time.monotonic() - j.t0:.1f} s")
    ctx.close()

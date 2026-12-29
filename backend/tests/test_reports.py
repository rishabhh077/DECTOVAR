"""Reports: summary and incident, stated origins, PDF/CSV/JSON downloads, CSV formula injection."""

from __future__ import annotations

import csv
import io
from typing import Any

from tests.conftest import Api, H
from tests.test_alerts import scan
from tests.test_incidents import fast_run


def test_summary_report_states_origins_and_downloads(api: Api) -> None:
    admin, _ = scan(api)
    fast_run(api, admin, "ssh_brute_force")
    api.make_user("v@x.test", "viewer")
    viewer = api.login("v@x.test")
    assert viewer.post("/api/v1/reports", json={"kind": "summary"}, headers=H).status_code == 403
    r = admin.post("/api/v1/reports", json={"kind": "summary", "window": "1h"}, headers=H)
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["origins"] == ["live", "simulation"] and rep["window"] == "1h" and rep["incident_id"] is None
    assert rep["created_by"]["name"] == "admin"
    d = viewer.get(f"/api/v1/reports/{rep['id']}").json()
    c = d["content"]
    assert "simulated" in c["origin_statement"] and c["alerts"]["total"] >= 2 and c["events"]["flows"] > 0
    assert len(c["incidents"]) == 1

    pdf = viewer.get(f"/api/v1/reports/{rep['id']}/download?format=pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF") and b"%%EOF" in pdf.content[-64:]
    assert "attachment" in pdf.headers["content-disposition"]
    js = viewer.get(f"/api/v1/reports/{rep['id']}/download?format=json")
    assert js.json()["content"]["origins"] == ["live", "simulation"]
    cs = viewer.get(f"/api/v1/reports/{rep['id']}/download?format=csv")
    assert cs.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(cs.content.decode("utf-8-sig"))))
    assert rows[2] == ["origins", "live;simulation"] and "simulated" in rows[3][1]
    assert viewer.get(f"/api/v1/reports/{rep['id']}/download?format=xlsx").status_code == 422

    live = admin.post("/api/v1/reports", json={"kind": "summary", "origin": "live", "window": "1h"}, headers=H).json()
    assert live["origins"] == ["live"]
    lc = admin.get(f"/api/v1/reports/{live['id']}").json()["content"]
    assert "simulated" not in lc["origin_statement"] and not lc["incidents"]
    assert admin.get("/api/v1/reports?origin=simulation").json()["total"] == 1
    assert admin.get("/api/v1/reports").json()["total"] == 2


def test_incident_report_and_csv_injection(api: Api) -> None:
    admin, _ = scan(api)
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    iid = admin.post(f"/api/v1/alerts/{aid}/escalate", json={}, headers=H).json()["id"]
    evil = ['=HYPERLINK("http://198.51.100.1","x")', "+1+1", "-2+3", "@SUM(A1)", "\t=1", " =1"]
    admin.patch(f"/api/v1/incidents/{iid}", json={"title": evil[0]}, headers=H)
    for e in evil:
        admin.post(f"/api/v1/incidents/{iid}/notes", json={"body": e}, headers=H)
    r = admin.post("/api/v1/reports", json={"kind": "incident", "incident_id": iid}, headers=H)
    assert r.status_code == 201 and r.json()["origins"] == ["live"] and r.json()["window"] is None
    rid = r.json()["id"]
    text = admin.get(f"/api/v1/reports/{rid}/download?format=csv").content.decode("utf-8-sig")
    cells = [c for row in csv.reader(io.StringIO(text)) for c in row]
    assert all(not c or c[0] not in "=+-@\t\r" for c in cells), [c for c in cells if c and c[0] in "=+-@\t\r"]
    assert '\'=HYPERLINK("http://198.51.100.1","x")' in cells and "'\t=1" in cells and "' =1" in cells
    pdf = admin.get(f"/api/v1/reports/{rid}/download?format=pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert admin.get(f"/api/v1/reports/{rid}").json()["content"]["incident"]["ref"].startswith("INC-")

    bad = [
        {"kind": "incident"},
        {"kind": "incident", "incident_id": iid, "window": "1h"},
        {"kind": "summary", "incident_id": iid},
        {"kind": "summary", "window": "2h"},
        {"kind": "weekly"},
    ]
    for b in bad:
        assert admin.post("/api/v1/reports", json=b, headers=H).status_code == 422, b
    missing = {"kind": "incident", "incident_id": "00000000-0000-0000-0000-000000000001"}
    assert admin.post("/api/v1/reports", json=missing, headers=H).status_code == 404
    assert admin.get("/api/v1/reports/00000000-0000-0000-0000-000000000001").status_code == 404


def test_empty_summary(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    a = api.login("a@x.test")
    rep = a.post("/api/v1/reports", json={"kind": "summary"}, headers=H).json()
    assert rep["origins"] == [] and rep["window"] == "24h"
    assert (
        a.get(f"/api/v1/reports/{rep['id']}").json()["content"]["origin_statement"] == "This report contains no events."
    )
    assert a.get(f"/api/v1/reports/{rep['id']}/download").content.startswith(b"%PDF")


def test_d10_origins_include_incidents_shown(api: Api) -> None:
    from sqlalchemy import text

    admin, _ = scan(api)
    fast_run(api, admin, "ssh_brute_force")  # gives a simulated incident
    inc = admin.get("/api/v1/incidents?origin=simulation").json()["items"][0]

    async def age(s: Any) -> None:
        await s.execute(text("UPDATE flows SET ts = ts - interval '3 days'"))
        await s.execute(text("UPDATE auth_events SET ts = ts - interval '3 days'"))
        await s.execute(
            text(
                "UPDATE alerts SET created_at = created_at - interval '3 days', "
                "first_seen = first_seen - interval '3 days', last_seen = last_seen - interval '3 days'"
            )
        )
        await s.execute(
            text(
                "UPDATE incidents SET created_at = created_at - interval '3 days', "
                "updated_at = updated_at - interval '3 days'"
            )
        )

    api.db(age)
    # a note today brings last week's simulated incident into today's summary
    admin.post(f"/api/v1/incidents/{inc['id']}/notes", json={"body": "follow-up"}, headers=H)
    rep = admin.post("/api/v1/reports", json={"kind": "summary", "window": "24h"}, headers=H).json()
    c = admin.get(f"/api/v1/reports/{rep['id']}").json()["content"]
    assert [i["id"] for i in c["incidents"]] == [inc["id"]]
    assert rep["origins"] == ["simulation"] == c["origins"]
    assert "simulated" in c["origin_statement"] and "no events" not in c["origin_statement"]


def test_d11_cut_lists_say_how_many(api: Api) -> None:
    import uuid as _uuid

    from sqlalchemy import insert, select

    from dectovar import models

    admin, _ = scan(api)

    async def many(s: Any) -> None:
        a = (await s.execute(select(models.Alert))).scalar_one()
        base = {c.key: getattr(a, c.key) for c in models.Alert.__mapper__.column_attrs}
        rows = [
            {**base, "id": _uuid.uuid4(), "severity": "high", "dedupe_key": f"x|{i}", "risk_score": i % 100}
            for i in range(60)
        ]
        await s.execute(insert(models.Alert), rows)
        for i in range(30):
            s.add(models.Incident(title=f"i{i}", severity="low", created_by="analyst", origin="live", src_ips=[]))

    api.db(many)
    rep = admin.post("/api/v1/reports", json={"kind": "summary", "window": "1h"}, headers=H).json()
    c = admin.get(f"/api/v1/reports/{rep['id']}").json()["content"]
    assert len(c["notable_alerts"]) == 50 and c["notable_alerts_total"] == 60
    assert len(c["incidents"]) == 25 and c["incidents_total"] == 30
    text_csv = admin.get(f"/api/v1/reports/{rep['id']}/download?format=csv").content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text_csv)))
    assert ["section", "notable_alerts", "shown", "50", "of", "60"] in rows
    assert ["section", "incidents", "shown", "25", "of", "30"] in rows
    from dectovar.oracle.reports import render_pdf, shown

    assert shown([1] * 50, 60) == " (50 of 60, highest risk first)" and shown([1], 1) == ""
    assert render_pdf(c).startswith(b"%PDF")

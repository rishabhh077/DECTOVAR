"""Reports: summary and incident, stated origins, PDF/CSV/JSON downloads, CSV formula injection."""

from __future__ import annotations

import csv
import io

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

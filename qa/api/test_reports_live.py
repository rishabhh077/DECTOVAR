"""A3 for reports (M10, contract v1.6): field combinations, roles, formula injection in CSV, origins in every
format, snapshots, cut lists ("50 of 210", D11) and incidents updated in the window (D10).

Live on 127.0.0.1:8001 against dectovar_test. The D10 test ages every row in dectovar_test by three days, so it
runs last and needs a database that may be changed (ARMIN's own).
"""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import uuid
from typing import Any

import pytest

from api.conftest import Api, token_for
from api.test_ingest_live import ingest
from api.test_runs_live import start, wait

PAYLOADS = ['=HYPERLINK("http://example.invalid","x")', "+SUM(1,2)", "-2+3", "@cmd", "\t=1+1", "\r=1+1"]
TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def psql(sql: str) -> str:
    out = subprocess.run(
        ["psql", "-h", "127.0.0.1", "-d", "dectovar_test", "-v", "ON_ERROR_STOP=1", "-Atc", sql],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


@pytest.fixture(scope="module")
def staff(spec: dict[str, Any], make_user: Any) -> dict[str, Api]:
    out = {}
    for role in ("viewer", "analyst"):
        u = make_user(role)
        out[role] = Api(spec, token=token_for(u.email, u.password))
    return out


@pytest.fixture(scope="module")
def sim_incident(staff: dict[str, Api], admin: Api) -> Any:
    an = staff["analyst"]
    runs: list[str] = []
    run = wait(an, start(an, runs, "multi_stage", speed=20, seed=7)["id"], ("completed", "failed"), timeout=120)
    assert run["status"] == "completed", run
    incs = an.get("/incidents", params={"run_id": run["id"]}).json()["items"]
    assert len(incs) == 1
    yield incs[0]
    admin.c.delete(f"/runs/{run['id']}")


def report(api: Api, **body: Any) -> dict[str, Any]:
    r = api.post("/reports", json=body)
    assert r.status_code == 201, (body, r.status_code, r.text[:200])
    return dict(api.get(f"/reports/{r.json()['id']}", template="/reports/{id}").json())


def download(api: Api, rid: str, fmt: str) -> bytes:
    r = api.get(f"/reports/{rid}/download", template="/reports/{id}/download", params={"format": fmt})
    assert r.status_code == 200, (fmt, r.status_code, r.text[:200])
    assert "attachment" in r.headers.get("content-disposition", ""), r.headers
    return bytes(r.content)


def pdf_text(data: bytes) -> str:
    from pypdf import PdfReader

    assert data.startswith(b"%PDF-"), "not a PDF"
    return re.sub(r"\s+", " ", " ".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(data)).pages))


# ---------------------------------------------------------------- combinations and roles


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "summary", "incident_id": "INC"},
        {"kind": "incident"},
        {"kind": "incident", "incident_id": "INC", "window": "24h"},
        {"kind": "incident", "incident_id": "INC", "origin": "live"},
        {"kind": "summary", "window": "2d"},
        {"kind": "summary", "origin": "lab"},
        {"kind": "weekly"},
        {"kind": "summary", "title": "x" * 10_000},
        {"kind": "summary", "extra": 1},
    ],
    ids=[
        "summary+incident_id",
        "incident-no-id",
        "incident+window",
        "incident+origin",
        "bad-window",
        "bad-origin",
        "bad-kind",
        "huge-title",
        "unknown-field",
    ],
)
def test_invalid_combinations_are_422(staff: dict[str, Api], sim_incident: Any, body: dict[str, Any]) -> None:
    body = {k: (sim_incident["id"] if v == "INC" else v) for k, v in body.items()}
    r = staff["analyst"].post("/reports", json=body)
    assert r.status_code == 422, (body, r.status_code, r.text[:200])


def test_unknown_incident(staff: dict[str, Api]) -> None:
    r = staff["analyst"].post("/reports", json={"kind": "incident", "incident_id": str(uuid.uuid4())})
    assert r.status_code in (404, 422), r.text


def test_summary_defaults_and_roles(staff: dict[str, Api]) -> None:
    assert staff["viewer"].post("/reports", json={"kind": "summary"}).status_code == 403
    rep = report(staff["analyst"], kind="summary")
    assert rep["window"] == "24h" and rep["incident_id"] is None and rep["created_by"]["name"]
    assert staff["viewer"].get(f"/reports/{rep['id']}", template="/reports/{id}").status_code == 200
    assert (
        staff["viewer"]
        .get(f"/reports/{rep['id']}/download", template="/reports/{id}/download", params={"format": "csv"})
        .status_code
        == 200
    )
    bad = staff["viewer"].get(
        f"/reports/{rep['id']}/download", template="/reports/{id}/download", params={"format": "xlsx"}
    )
    assert bad.status_code == 422


# ---------------------------------------------------------------- origins in every format


def test_incident_report_states_origin_in_every_format(staff: dict[str, Api], sim_incident: Any) -> None:
    an = staff["analyst"]
    rep = report(an, kind="incident", incident_id=sim_incident["id"])
    assert rep["origins"] == ["simulation"] and rep["window"] is None
    assert re.search("simulat", rep["content"]["origin_statement"], re.I)
    js = json.loads(download(an, rep["id"], "json"))
    assert js["report"]["origins"] == ["simulation"], list(js)
    rows = list(csv.reader(io.StringIO(download(an, rep["id"], "csv").decode("utf-8-sig"))))
    assert ["origins", "simulation"] in [r[:2] for r in rows], rows[:5]
    assert re.search("simulat", pdf_text(download(an, rep["id"], "pdf")), re.I)
    listed = an.get("/reports", params={"origin": "simulation", "limit": 200}).json()["items"]
    assert rep["id"] in {r["id"] for r in listed}
    assert rep["id"] not in {
        r["id"] for r in an.get("/reports", params={"origin": "live", "limit": 200}).json()["items"]
    }


def test_live_only_summary_without_live_data_says_so(staff: dict[str, Api], sim_incident: Any) -> None:
    an = staff["analyst"]
    live_total = an.get("/flows", params={"origin": "live", "window": "24h"}).json()["total"]
    rep = report(an, kind="summary", origin="live")
    if live_total == 0 and not rep["content"]["incidents"] and not rep["content"]["notable_alerts"]:
        assert rep["origins"] == [], rep["origins"]
        for fmt in ("csv", "json"):
            assert re.search("no events", download(an, rep["id"], fmt).decode("utf-8-sig"), re.I), fmt
    assert "simulation" not in rep["origins"], "a live-only summary lists simulated data"
    assert all(i["origin"] == "live" for i in rep["content"]["incidents"])


def test_report_is_a_snapshot(staff: dict[str, Api], sim_incident: Any) -> None:
    an = staff["analyst"]
    rep = report(an, kind="incident", incident_id=sim_incident["id"])
    before = rep["content"]["incident"]["title"]
    an.patch(f"/incidents/{sim_incident['id']}", template="/incidents/{id}", json={"title": "Renamed after the report"})
    again = an.get(f"/reports/{rep['id']}", template="/reports/{id}").json()
    assert again["content"]["incident"]["title"] == before
    assert "Renamed after the report" not in download(an, rep["id"], "csv").decode("utf-8-sig")


# ---------------------------------------------------------------- CSV formula injection


def test_csv_escapes_formulas_from_user_text(staff: dict[str, Api], admin: Api, sim_incident: Any) -> None:
    an = staff["analyst"]
    iid = sim_incident["id"]
    an.patch(f"/incidents/{iid}", template="/incidents/{id}", json={"title": PAYLOADS[0]})
    for p in PAYLOADS[1:]:
        assert an.post(f"/incidents/{iid}/notes", template="/incidents/{id}/notes", json={"body": p}).status_code == 201
    act = an.post(
        f"/incidents/{iid}/actions",
        template="/incidents/{id}/actions",
        json={"title": "=1+1", "rationale": "+cmd|' /C calc'!A0", "target": "@SUM(A1)", "disruptive": False},
    )
    assert act.status_code == 201
    for kind, body in (("incident", {"kind": "incident", "incident_id": iid}), ("summary", {"kind": "summary"})):
        rep = report(an, **body)
        raw = download(an, rep["id"], "csv").decode("utf-8-sig")
        cells = [c for row in csv.reader(io.StringIO(raw)) for c in row]
        dangerous = [c for c in cells if c.startswith(TRIGGERS) and not re.fullmatch(r"-?\d+(\.\d+)?", c)]
        assert not dangerous, f"{kind} CSV cells that a spreadsheet would run: {dangerous[:6]}"
        if kind == "incident":
            flat = "\n".join(cells)
            for p in [PAYLOADS[0], "+SUM(1,2)", "-2+3", "@cmd"]:
                assert p in flat, f"{p!r} lost from the CSV (it must be escaped, not dropped)"
        js = download(an, rep["id"], "json").decode()
        if kind == "incident":
            assert json.loads(js)  # valid JSON
            assert PAYLOADS[0] in json.loads(js).__repr__() or "HYPERLINK" in js, "JSON must keep the text as entered"


# ---------------------------------------------------------------- D11: a cut list says so in every format


def test_d11_cut_list_states_both_numbers(spec: dict[str, Any], admin: Api, staff: dict[str, Api]) -> None:
    an = staff["analyst"]
    s = admin.post("/sensors", json={"name": f"qa-d11-{uuid.uuid4().hex[:6]}"}).json()
    try:
        from datetime import UTC, datetime, timedelta

        t0 = datetime.now(UTC) - timedelta(seconds=60)
        flows = [
            {
                "ts": (t0 + timedelta(milliseconds=100 * i)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "src_ip": "10.20.9.9",
                "dst_ip": f"198.51.{100 + i // 250}.{1 + i % 250}",
                "src_port": 40000 + i,
                "dst_port": 4444,
                "protocol": "tcp",
                "service": None,
                "duration_ms": 300,
                "bytes_out": 300,
                "bytes_in": 200,
                "packets_out": 4,
                "packets_in": 3,
                "conn_state": "SF",
            }
            for i in range(230)
        ]
        assert ingest(spec, s["key"], {"flows": flows}).status_code == 202
        psql("update alerts set severity='high' where rule_id='ares.suspicious_port' and src_ip='10.20.9.9'")
        rep = report(an, kind="summary", origin="live")
        db_total = int(
            psql(
                "select count(*) from alerts where origin='live' and severity in ('high','critical') "
                "and last_seen > now() - interval '24 hours'"
            )
        )
        by_status = psql(
            "select string_agg(status||':'||n, ',') from (select status, count(*) n from alerts where "
            "origin='live' and severity in ('high','critical') and last_seen > now() - interval '24 hours' "
            "group by 1) s"
        )
        assert db_total >= 60, f"only {db_total} alerts to cut"
        c = rep["content"]
        assert len(c["notable_alerts"]) < c["notable_alerts_total"], "nothing was cut"
        assert c["notable_alerts_total"] == db_total, f"report total {c['notable_alerts_total']}, database {by_status}"
        shown, total = len(c["notable_alerts"]), c["notable_alerts_total"]
        phrase = re.compile(rf"\b{shown}(\s+|,)of(\s+|,){total}\b")  # "50 of 210", or CSV cells shown,50,of,210
        for fmt in ("csv", "pdf"):
            data = download(an, rep["id"], fmt)
            text = pdf_text(data) if fmt == "pdf" else data.decode("utf-8-sig")
            assert phrase.search(text), f"{fmt} does not say '{shown} of {total}'"
        js = json.loads(download(an, rep["id"], "json"))
        blob = json.dumps(js)
        assert str(total) in blob and "notable_alerts_total" in blob, "JSON does not carry the full count"
    finally:
        admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}")


# ---------------------------------------------------------------- D10: older incident updated today (runs last)


@pytest.mark.destructive
def test_d10_incident_updated_in_window_sets_origins(staff: dict[str, Api], sim_incident: Any) -> None:
    an = staff["analyst"]
    old = "interval '3 days'"
    psql(
        f"update flows set ts = ts - {old}; update auth_events set ts = ts - {old}; "
        f"update alerts set first_seen = first_seen - {old}, last_seen = last_seen - {old}, "
        f"created_at = created_at - {old};"
        f"update incidents set created_at = created_at - {old}, last_activity = last_activity - {old}"
    )
    an.patch(f"/incidents/{sim_incident['id']}", template="/incidents/{id}", json={"severity": "high"})
    rep = report(an, kind="summary", window="24h")
    shown = rep["content"]["incidents"]
    assert any(i["id"] == sim_incident["id"] for i in shown), "the incident updated today is not in the report"
    assert "simulation" in rep["origins"], f"report shows a simulated incident but origins = {rep['origins']}"
    for fmt in ("csv", "json"):
        assert not re.search("contains no events", download(an, rep["id"], fmt).decode("utf-8-sig"), re.I), fmt
    assert not re.search("contains no events", pdf_text(download(an, rep["id"], "pdf")), re.I)

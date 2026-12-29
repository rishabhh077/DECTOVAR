"""Overview and analytics."""

from __future__ import annotations

from tests.conftest import Api, H
from tests.test_alerts import scan


def test_overview_empty(api: Api) -> None:
    api.make_user("v@x.test", "viewer")
    o = api.login("v@x.test").get("/api/v1/overview").json()
    assert o["window"] == "1h" and o["posture"] == {
        "score": 0,
        "level": "info",
        "drivers": ["No open alerts or incidents"],
    }
    assert o["open_alerts"] == {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    assert o["events"] == 0 and o["origins"] == {"live": 0, "replay": 0, "simulation": 0}
    assert o["mean_time_to_acknowledge_s"] is None and o["recent_alerts"] == [] and o["top_incidents"] == []
    assert {m["module"] for m in o["modules"]} >= {"ghost", "ares", "phantom", "cipher", "titan", "oracle"}


def test_overview_counts_and_analytics(api: Api) -> None:
    admin, _ = scan(api)
    aid = admin.get("/api/v1/alerts").json()["items"][0]["id"]
    admin.patch(f"/api/v1/alerts/{aid}", json={"status": "acknowledged"}, headers=H)
    o = admin.get("/api/v1/overview?window=15m").json()
    assert o["open_alerts"]["medium"] == 1 and o["alerts_window"] == 1 and o["alerts_previous_window"] == 0
    assert o["events"] == 30 and o["origins"]["live"] == 30
    assert o["posture"]["score"] > 0 and "1 open medium alert" in o["posture"]["drivers"]
    assert o["mean_time_to_acknowledge_s"] is not None and o["recent_alerts"][0]["id"] == aid
    ghost = next(m for m in o["modules"] if m["module"] == "ghost")
    assert ghost["state"] == "operational"
    assert admin.get("/api/v1/overview?origin=simulation&window=15m").json()["events"] == 0
    assert admin.get("/api/v1/overview?window=2h").status_code == 422

    t = admin.get("/api/v1/analytics/trends?window=15m").json()["series"]
    assert sum(p["medium"] for p in t) == 1 and t == sorted(t, key=lambda p: p["ts"])
    d = {r["rule_id"]: r for r in admin.get("/api/v1/analytics/detections?window=15m").json()["rules"]}
    assert d["ares.port_scan.vertical"]["alerts"] == 1 and d["ares.port_scan.vertical"]["false_positive_rate"] is None
    admin.patch(f"/api/v1/alerts/{aid}", json={"status": "false_positive"}, headers=H)
    d = {r["rule_id"]: r for r in admin.get("/api/v1/analytics/detections?window=15m").json()["rules"]}
    assert d["ares.port_scan.vertical"]["false_positive_rate"] == 1.0
    assert d["ares.brute_force.auth"]["alerts"] == 0


def test_evaluation_files(api: Api, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from dectovar.core.config import get_settings

    s = get_settings()
    monkeypatch.setattr(s, "rule_evaluation_path", tmp_path / "missing.json")
    monkeypatch.setattr(s, "model_evaluation_path", tmp_path / "bad.json")
    monkeypatch.setattr(s, "bench_results_path", tmp_path / "t.json")
    (tmp_path / "bad.json").write_text("{not json")
    (tmp_path / "t.json").write_text(
        '{"events_per_second": 1234.5, "p50_latency_ms": 2.1, "p95_latency_ms": 9.0,'
        ' "hardware": "test", "measured_at": "2026-12-29T10:00:00Z"}'
    )
    api.make_user("v@x.test", "viewer")
    e = api.login("v@x.test").get("/api/v1/analytics/evaluation").json()
    assert e["rules"] is None and e["model"] is None and e["throughput"]["events_per_second"] == 1234.5


def test_detection_limits_file(api: Api, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Contract v1.10: the limits sweep's file as written; missing or invalid gives null."""
    import json

    from dectovar.core.config import REPO_DIR, get_settings

    s = get_settings()
    api.make_user("v@x.test", "viewer")
    v = api.login("v@x.test")
    real = REPO_DIR / "qa" / "limits" / "results" / "limits.json"
    if real.is_file():  # ARMIN's committed sweep validates against the schema
        monkeypatch.setattr(s, "detection_limits_path", real)
        got = v.get("/api/v1/analytics/evaluation").json()["detection_limits"]
        assert got["rows"] == json.loads(real.read_text())["rows"]
    doc = {
        "generated_at": "2026-12-29T12:00:00Z",
        "note": "n",
        "seeds": [1],
        "rows": [
            {
                "attack": "a",
                "rule": "ares.port_scan.vertical",
                "unit": "ports per minute",
                "value": 0.5,
                "trials": 5,
                "detected": 1,
                "recall": 0.2,
                "other_rules_on_misses": [],
            }
        ],
    }
    (tmp_path / "l.json").write_text(json.dumps(doc))
    monkeypatch.setattr(s, "detection_limits_path", tmp_path / "l.json")
    got = v.get("/api/v1/analytics/evaluation").json()["detection_limits"]
    assert got["rows"] == doc["rows"] and got["seeds"] == [1] and got["generated_at"] == "2026-12-29T12:00:00.000Z"
    (tmp_path / "l.json").write_text('{"rows": "nope"}')
    assert v.get("/api/v1/analytics/evaluation").json()["detection_limits"] is None
    monkeypatch.setattr(s, "detection_limits_path", tmp_path / "missing.json")
    assert v.get("/api/v1/analytics/evaluation").json()["detection_limits"] is None


def test_series_sum_to_totals_with_a_fast_sensor_clock(api: Api) -> None:
    """D32 (ARMIN; LEVI's rule): ingest accepts times up to 5 minutes ahead and totals count them, so the last point
    of every series counts them too, and sum(series) equals the total."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from dectovar import models
    from tests.test_ingest import flow

    admin, key = scan(api)  # flows now, and alerts
    ahead = datetime.now(UTC) + timedelta(minutes=3)
    r = admin.post(
        "/api/v1/ingest",
        json={"flows": [flow(0, ahead, src_ip="203.0.113.50", bytes_out=777, bytes_in=33)]},
        headers={"X-Sensor-Key": key},
    )
    assert r.status_code == 202 and r.json()["accepted"] == 1

    async def push_alert_ahead(s: object) -> None:  # an alert stamped ahead, as from a fast-clock source
        a = (await s.execute(models.Alert.__table__.select().limit(1))).first()  # type: ignore[attr-defined]
        await s.execute(update(models.Alert).where(models.Alert.id == a.id).values(created_at=ahead))  # type: ignore[attr-defined]

    api.db(push_alert_ahead)
    for window in ("15m", "1h", "24h"):
        st = admin.get(f"/api/v1/network/stats?window={window}").json()
        s = st["series"]
        assert sum(p["flows"] for p in s) == st["flows"], window
        assert sum(p["bytes_in"] + p["bytes_out"] for p in s) == st["bytes"], window
        assert s[-1]["flows"] >= 1 and s[-1]["bytes_out"] >= 777, window
        assert datetime.fromisoformat(s[-1]["ts"].replace("Z", "+00:00")) <= datetime.now(UTC), window
        ov = admin.get(f"/api/v1/overview?window={window}").json()
        tr = admin.get(f"/api/v1/analytics/trends?window={window}").json()["series"]
        sev = ("info", "low", "medium", "high", "critical")
        assert sum(p[k] for p in tr for k in sev) == ov["alerts_window"], window
        assert sum(tr[-1][k] for k in sev) >= 1, window


def test_series_survive_the_clock_crossing_a_bucket(api: Api, monkeypatch: object) -> None:
    """D35 (LEVI): the filter and the series read the clock separately, so a bucket boundary passing in between gave
    a row before the first point: KeyError, a 500. Now one reading is used, and series_slot clamps as a guard.
    Here series_points sees a clock two buckets later than the filter's."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    import dectovar.ghost.queries as q
    import dectovar.oracle.analytics as an
    from dectovar import models
    from dectovar.api.common import BUCKET_SECONDS, WINDOW_SECONDS
    from tests.test_ingest import flow

    admin, key = scan(api)
    edge = datetime.now(UTC) - timedelta(seconds=WINDOW_SECONDS["1h"] - 5)  # just inside the 1h window
    r = admin.post(
        "/api/v1/ingest", json={"flows": [flow(0, edge, src_ip="203.0.113.51")]}, headers={"X-Sensor-Key": key}
    )
    assert r.status_code == 202 and r.json()["accepted"] == 1

    async def alert_at_edge(s: object) -> None:
        a = (await s.execute(models.Alert.__table__.select().limit(1))).first()  # type: ignore[attr-defined]
        await s.execute(update(models.Alert).where(models.Alert.id == a.id).values(created_at=edge))  # type: ignore[attr-defined]

    api.db(alert_at_edge)
    real = q.series_points
    seen: list[datetime | None] = []

    def later(window: str, now: datetime | None = None) -> list[datetime]:
        seen.append(now)
        return real(window, (now or datetime.now(UTC)) + timedelta(seconds=2 * BUCKET_SECONDS[window]))

    monkeypatch.setattr(q, "series_points", later)  # type: ignore[attr-defined]
    monkeypatch.setattr(an, "series_points", later)  # type: ignore[attr-defined]
    st = admin.get("/api/v1/network/stats?window=1h")
    assert st.status_code == 200
    assert sum(p["flows"] for p in st.json()["series"]) == st.json()["flows"]
    tr = admin.get("/api/v1/analytics/trends?window=1h")
    assert tr.status_code == 200
    sev = ("info", "low", "medium", "high", "critical")
    total = admin.get("/api/v1/overview?window=1h").json()["alerts_window"]
    assert sum(p[k] for p in tr.json()["series"] for k in sev) == total
    assert seen and all(n is not None for n in seen)  # the request's own clock reading was passed on

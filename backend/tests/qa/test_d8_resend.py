"""D8 review, complementing MIKASA's test_d8_failed_commit_does_not_lose_the_alert (tests/test_ingest.py).

Same fault injection (the next commit fails; that it was the batch commit is shown by only the first
10 flows existing afterwards). Adds: the sensor resends the *same* events, as a real sensor would after a
500; nothing is stored twice; the 500 does not leak internals; and the alert's evidence cites only flows
that exist. Written by ARMIN.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from tests.conftest import Api
from tests.test_ingest import INGEST, count, flow, setup


def test_d8_resend_after_failed_commit(api: Api, monkeypatch: Any) -> None:
    admin, key = setup(api)
    c = api.new_client(raise_server_exceptions=False)
    k = {"X-Sensor-Key": key}
    t0 = datetime.now(UTC) - timedelta(seconds=60)
    assert c.post(INGEST, json={"flows": [flow(i, t0) for i in range(10)]}, headers=k).status_code == 202

    real = AsyncSession.commit
    hits = {"batch_commits_failed": 0}

    async def flaky(self: AsyncSession) -> None:
        if hits["batch_commits_failed"] == 0:
            hits["batch_commits_failed"] += 1
            raise RuntimeError("simulated commit failure")
        await real(self)

    batch = {"flows": [flow(i, t0) for i in range(10, 40)]}
    monkeypatch.setattr(AsyncSession, "commit", flaky)
    r = c.post(INGEST, json=batch, headers=k)
    monkeypatch.setattr(AsyncSession, "commit", real)
    assert hits["batch_commits_failed"] == 1
    assert r.status_code == 500
    body = r.json()["error"]
    assert body["code"] == "internal" and "simulated" not in body["message"].lower(), "500 leaks internals"
    assert count(api, models.Alert) == 0 and count(api, models.Flow) == 10, "the failed commit was not the batch"

    r = c.post(INGEST, json=batch, headers=k)  # the sensor resends the same 30 events
    assert r.status_code == 202 and r.json()["accepted"] == 30
    assert count(api, models.Flow) == 40, "resend stored events twice or lost some"
    assert count(api, models.Alert) == 1

    alerts = admin.get("/api/v1/alerts").json()["items"]
    assert len(alerts) == 1
    detail = admin.get(f"/api/v1/alerts/{alerts[0]['id']}").json()
    ids = detail["evidence"]["sample_flow_ids"]
    assert ids, "the alert cites no flows"
    dangling = [fid for fid in ids if admin.get(f"/api/v1/flows/{fid}").status_code == 404]
    assert not dangling, f"evidence cites {len(dangling)} of {len(ids)} flows that were never stored"
    assert detail["event_count"] <= 40, "event_count includes events from the failed batch twice"


def test_d8_control_no_failure_all_evidence_resolves(api: Api) -> None:
    """Control for the test above: the same 40 events without a failure; every cited flow exists."""
    admin, key = setup(api)
    c = api.new_client()
    k = {"X-Sensor-Key": key}
    t0 = datetime.now(UTC) - timedelta(seconds=60)
    for rng in (range(10), range(10, 40)):
        assert c.post(INGEST, json={"flows": [flow(i, t0) for i in rng]}, headers=k).status_code == 202
    alerts = admin.get("/api/v1/alerts").json()["items"]
    assert len(alerts) == 1
    ids = admin.get(f"/api/v1/alerts/{alerts[0]['id']}").json()["evidence"]["sample_flow_ids"]
    assert ids and all(admin.get(f"/api/v1/flows/{fid}").status_code == 200 for fid in ids)

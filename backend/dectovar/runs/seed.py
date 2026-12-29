"""Demo runs for `seed-demo`: a few scenarios processed at once (not paced) through the normal pipeline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from dectovar import models
from dectovar.core.db import sessionmaker
from dectovar.orchestrator.pipeline import pipeline
from dectovar.runs.engine import manager
from dectovar.runs.scenarios import SCENARIOS

DEMO_SCENARIOS = (("ssh_brute_force", 101), ("data_exfiltration", 102), ("multi_stage", 103))


async def seed_runs(user: models.User) -> int:
    """Returns the number of demo runs that failed."""
    from dectovar.titan import correlate

    correlate.install()
    async with sessionmaker()() as db:
        if (await db.execute(select(models.Run.id).where(models.Run.status == "running"))).first():
            print("a run is in progress; demo runs skipped")
            return 0
        await pipeline.load(db)
    # Stagger the runs a few minutes apart so the timeline reads naturally.
    base = datetime.now(UTC) - timedelta(minutes=5 * len(DEMO_SCENARIOS))
    failed = 0
    for i, (sid, seed) in enumerate(DEMO_SCENARIOS):
        spec = SCENARIOS[sid]
        started = base + timedelta(minutes=5 * i)
        async with sessionmaker()() as db:
            run = models.Run(
                scenario_id=sid,
                scenario_name=spec.name,
                kind=spec.kind,
                status="running",
                speed=20,
                seed=seed,
                started_at=started,
                started_by_id=user.id,
            )
            db.add(run)
            await db.commit()
            rid = run.id
        await manager._run(rid, sid, seed, 10**9, started)
        async with sessionmaker()() as db:
            row = await db.get(models.Run, rid)
            status, error = (row.status, row.error) if row else ("missing", None)
        if status != "completed":
            failed += 1
            print(f"demo run {sid}: {status}: {error}")
        else:
            print(f"demo run {sid}: {manager.alerts_created.get(str(rid), 0)} alerts")
    return failed

"""Run engine API service: scenarios, start, list, stop, delete."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.ares.events import context_of
from dectovar.core import audit
from dectovar.core.errors import conflict, forbidden, not_found
from dectovar.core.paging import paginate
from dectovar.orchestrator.pipeline import pipeline
from dectovar.runs.engine import manager
from dectovar.runs.scenarios import SCENARIOS, SOURCE, event_count
from dectovar.schemas import Run, RunCreate, RunPage, Scenario, ScenarioPage, UserRef


def list_scenarios() -> ScenarioPage:
    items = [
        Scenario(
            id=s.id,
            name=s.name,
            description=s.description,
            kind=s.kind,
            duration_s=s.duration_s,  # type: ignore[arg-type]
            events=event_count(s.id),
            expected_rules=list(s.expected_rules),
            attack=s.attack,
            source=SOURCE,
        )
        for s in SCENARIOS.values()
    ]
    return ScenarioPage(items=items, total=len(items), limit=len(items), offset=0)


def run_out(r: models.Run) -> Run:
    alerts = r.alerts_created
    if r.status == "running":
        alerts = max(alerts, manager.alerts_created.get(str(r.id), 0))
    return Run(
        id=str(r.id),
        scenario_id=r.scenario_id,
        scenario_name=r.scenario_name,
        kind=r.kind,  # type: ignore[arg-type]
        status=r.status,
        speed=r.speed,
        progress=r.progress,
        events_emitted=r.events_emitted,  # type: ignore[arg-type]
        alerts_created=alerts,
        started_at=r.started_at,
        finished_at=r.finished_at,
        started_by=UserRef(id=str(r.started_by.id), name=r.started_by.name)
        if r.started_by
        else UserRef(id="00000000-0000-0000-0000-000000000000", name="(deleted user)"),
        error=r.error,
    )


async def start_run(db: AsyncSession, user: models.User, body: RunCreate) -> Run:
    spec = SCENARIOS.get(body.scenario_id)
    if spec is None:
        raise not_found("scenario")
    if manager.running():
        raise conflict("another run is in progress; stop it or wait for it to finish")
    running = (await db.execute(select(models.Run.id).where(models.Run.status == "running"))).first()
    if running:
        raise conflict("another run is in progress; stop it or wait for it to finish")
    seed = body.seed if body.seed is not None else secrets.randbelow(2**31)
    started = datetime.now(UTC)
    run = models.Run(
        scenario_id=spec.id,
        scenario_name=spec.name,
        kind=spec.kind,
        status="running",
        speed=body.speed,
        seed=seed,
        started_at=started,
        started_by_id=user.id,
    )
    db.add(run)
    await db.flush()
    audit.record(
        db,
        "run.start",
        actor=user,
        target_type="run",
        target_id=run.id,
        detail={"scenario_id": spec.id, "speed": body.speed, "seed": seed},
    )
    await db.commit()
    await db.refresh(run, ["started_by"])
    manager.start(run.id, spec.id, seed, body.speed, started)
    return run_out(run)


async def list_runs(db: AsyncSession, *, limit: int, offset: int) -> RunPage:
    stmt = select(models.Run).order_by(models.Run.started_at.desc(), models.Run.id)
    rows, total = await paginate(db, stmt, limit, offset)
    return RunPage(items=[run_out(r) for r in rows], total=total, limit=limit, offset=offset)


async def _get(db: AsyncSession, run_id: uuid.UUID) -> models.Run:
    r = await db.get(models.Run, run_id)
    if r is None:
        raise not_found("run")
    return r


async def get_run(db: AsyncSession, run_id: uuid.UUID) -> Run:
    return run_out(await _get(db, run_id))


def _may_control(user: models.User, run: models.Run) -> None:
    if user.role != "admin" and run.started_by_id != user.id:
        raise forbidden("only the user who started the run, or an admin, can do this")


async def stop_run(db: AsyncSession, user: models.User, run_id: uuid.UUID) -> Run:
    run = await _get(db, run_id)
    _may_control(user, run)
    if run.status != "running":
        raise conflict(f"the run is {run.status}")
    await manager.stop(run_id)
    audit.record(db, "run.stop", actor=user, target_type="run", target_id=run_id)
    await db.commit()
    db.expire_all()
    return run_out(await _get(db, run_id))


async def delete_run(db: AsyncSession, user: models.User, run_id: uuid.UUID) -> None:
    run = await _get(db, run_id)
    _may_control(user, run)
    if run.status == "running" or manager.tasks.get(run_id) is not None and not manager.tasks[run_id].done():
        raise conflict("the run is still running; stop it first")
    origin = run.kind
    # Everything the run produced carries its run_id and goes with it (ON DELETE CASCADE): events, alerts,
    # incidents with their timeline and actions. Live data never has a run_id, so it cannot be touched.
    await db.execute(delete(models.Incident).where(models.Incident.run_id == run_id))
    await db.execute(delete(models.Alert).where(models.Alert.run_id == run_id))
    await db.execute(delete(models.Run).where(models.Run.id == run_id))
    # Assets of this origin that no remaining event mentions.
    F, A = models.Flow, models.AuthEvent
    orphan = select(models.Asset.id).where(
        models.Asset.origin == origin,
        ~exists().where(F.origin == origin, or_(F.src_ip == models.Asset.ip, F.dst_ip == models.Asset.ip)),
        ~exists().where(A.origin == origin, or_(A.src_ip == models.Asset.ip, A.dst_ip == models.Asset.ip)),
    )
    await db.execute(delete(models.Asset).where(models.Asset.id.in_(orphan)))
    audit.record(
        db, "run.delete", actor=user, target_type="run", target_id=run_id, detail={"scenario_id": run.scenario_id}
    )
    await db.commit()
    pipeline.drop_context(context_of(origin, str(run_id), None))
    manager.alerts_created.pop(str(run_id), None)
    manager.tasks.pop(run_id, None)

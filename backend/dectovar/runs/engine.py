"""Runs a scenario through the live pipeline.

Event times are shifted so the scenario's last event falls at the moment the run started; events are then
released as wall-clock time passes, `speed` times faster. Event times are therefore never in the future,
and because the engine uses event time, a run gives the same alerts at 1x and at 20x.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update

from dectovar import models
from dectovar.core.db import sessionmaker
from dectovar.orchestrator.pipeline import pipeline
from dectovar.runs.scenarios import SCENARIOS, RawEvent, generate

log = logging.getLogger("dectovar.runs")

TICK_S = 0.2
MAX_BATCH = 1000
STATUS_EVERY_S = 1.0


class RunManager:
    def __init__(self) -> None:
        self.tasks: dict[uuid.UUID, asyncio.Task[None]] = {}
        self.alerts_created: dict[str, int] = {}
        self.publish: Any = None  # callable(run_row) set by the API layer
        pipeline.on_alerts.append(self._count)

    def _count(self, created: list[Any]) -> None:
        for a in created:
            if a.run_id:
                self.alerts_created[a.run_id] = self.alerts_created.get(a.run_id, 0) + 1

    def running(self) -> bool:
        return any(not t.done() for t in self.tasks.values())

    def start(self, run_id: uuid.UUID, scenario_id: str, seed: int, speed: int, started_at: datetime) -> None:
        self.tasks[run_id] = asyncio.create_task(self._run(run_id, scenario_id, seed, speed, started_at))

    async def stop(self, run_id: uuid.UUID) -> bool:
        t = self.tasks.get(run_id)
        if t is None or t.done():
            return False
        t.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await t
        return True

    async def shutdown(self) -> None:
        for rid in list(self.tasks):
            await self.stop(rid)

    async def _update(self, run_id: uuid.UUID, **values: Any) -> None:
        async with sessionmaker()() as db:
            values["alerts_created"] = self.alerts_created.get(str(run_id), 0)
            await db.execute(update(models.Run).where(models.Run.id == run_id).values(**values))
            await db.commit()
            row = (await db.execute(select(models.Run).where(models.Run.id == run_id))).scalar_one_or_none()
        if row is not None and self.publish is not None:
            try:
                self.publish(row)
            except Exception:  # noqa: BLE001
                log.exception("run publish failed")

    async def _run(self, run_id: uuid.UUID, scenario_id: str, seed: int, speed: int, started_at: datetime) -> None:
        spec = SCENARIOS[scenario_id]
        origin = spec.kind
        events = generate(scenario_id, seed)
        total = len(events)
        shift = started_at - timedelta(seconds=spec.duration_s)
        loop = asyncio.get_running_loop()
        t_start = loop.time()
        i = 0
        last_status = 0.0
        try:
            while i < total:
                elapsed = (loop.time() - t_start) * speed
                batch: list[RawEvent] = []
                while i < total and events[i].t <= elapsed and len(batch) < MAX_BATCH:
                    batch.append(events[i])
                    i += 1
                if batch:
                    flows = [{**e.data, "ts": shift + timedelta(seconds=e.t)} for e in batch if e.kind == "flow"]
                    auths = [{**e.data, "ts": shift + timedelta(seconds=e.t)} for e in batch if e.kind == "auth"]
                    async with sessionmaker()() as db:
                        await pipeline.process(
                            db, flows, auths, origin=origin, run_id=run_id, received_at=datetime.now(UTC)
                        )
                now = loop.time()
                if now - last_status >= STATUS_EVERY_S:
                    last_status = now
                    await self._update(run_id, progress=round(i / total, 4) if total else 1.0, events_emitted=i)
                if i < total and not (events[i].t <= (loop.time() - t_start) * speed):
                    wait = (events[i].t / speed) - (loop.time() - t_start)
                    await asyncio.sleep(min(TICK_S, max(0.0, wait)))
            await self._update(
                run_id, status="completed", progress=1.0, events_emitted=i, finished_at=datetime.now(UTC)
            )
        except asyncio.CancelledError:
            await asyncio.shield(
                self._update(
                    run_id,
                    status="stopped",
                    events_emitted=i,
                    progress=round(i / total, 4) if total else 0.0,
                    finished_at=datetime.now(UTC),
                )
            )
            raise
        except Exception as e:  # noqa: BLE001 - record any failure on the run
            log.exception("run %s failed", run_id)
            await self._update(
                run_id,
                status="failed",
                events_emitted=i,
                error=f"{type(e).__name__}: {e}"[:500],
                finished_at=datetime.now(UTC),
            )


manager = RunManager()


async def mark_interrupted() -> None:
    """Runs left `running` by a previous process cannot resume: mark them failed."""
    async with sessionmaker()() as db:
        await db.execute(
            update(models.Run)
            .where(models.Run.status == "running")
            .values(
                status="failed", error="interrupted: the API restarted during the run", finished_at=datetime.now(UTC)
            )
        )
        await db.commit()

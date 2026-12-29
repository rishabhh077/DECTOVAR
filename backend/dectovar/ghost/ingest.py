"""POST /ingest: sensor key, batch envelope, row-by-row validation, then the pipeline."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import ApiError, conflict, unauthenticated, validation
from dectovar.core.security import sha256_hex
from dectovar.orchestrator.pipeline import pipeline
from dectovar.schemas import AuthIn, FlowIn, IngestRejection, IngestResult

MAX_EVENTS = 1000
MAX_FUTURE = timedelta(minutes=5)
_flow = TypeAdapter(FlowIn)
_auth = TypeAdapter(AuthIn)


def _reason(e: ValidationError) -> str:
    parts = []
    for err in e.errors()[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ())) or "row"
        parts.append(f"{loc}: {err.get('msg', 'invalid')}")
    return "; ".join(parts)


def validate_rows(
    body: Any, now: datetime | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[IngestRejection]]:
    """Validates the envelope (422 for the whole batch) and each row (rejected individually)."""
    if not isinstance(body, dict):
        raise validation("body must be an object {flows?, auth_events?}")
    unknown = set(body) - {"flows", "auth_events", "recording", "batch_id"}
    if unknown:
        raise validation(f"unknown field(s): {', '.join(sorted(unknown))}")
    flows_raw = body.get("flows")
    auth_raw = body.get("auth_events")
    flows_raw = [] if flows_raw is None else flows_raw
    auth_raw = [] if auth_raw is None else auth_raw
    if not isinstance(flows_raw, list) or not isinstance(auth_raw, list):
        raise validation("flows and auth_events must be lists")
    total = len(flows_raw) + len(auth_raw)
    if total > MAX_EVENTS:
        raise validation(f"at most {MAX_EVENTS} events per batch, got {total}", {"events": total})
    limit = (now or datetime.now(UTC)) + MAX_FUTURE
    rejected: list[IngestRejection] = []
    flows: list[dict[str, Any]] = []
    auths: list[dict[str, Any]] = []
    for kind, raw, adapter, out in (("flow", flows_raw, _flow, flows), ("auth_event", auth_raw, _auth, auths)):
        for i, row in enumerate(raw):
            try:
                m = adapter.validate_python(row)
            except ValidationError as e:
                rejected.append(IngestRejection(index=i, kind=kind, reason=_reason(e)))  # type: ignore[arg-type]
                continue
            if m.ts > limit:
                rejected.append(
                    IngestRejection(
                        index=i,
                        kind=kind,  # type: ignore[arg-type]
                        reason="ts is more than 5 minutes in the future",
                    )
                )
                continue
            out.append(m.model_dump())
    return flows, auths, rejected


class _Recording:
    def __init__(self, rid: uuid.UUID, name: str) -> None:
        self.id, self.name = rid, name


def parse_envelope(body: Any) -> tuple[_Recording | None, str | None]:
    """The optional `recording: {id, name}` and `batch_id` of a batch (422 when malformed)."""
    if not isinstance(body, dict):
        return None, None
    rec = body.get("recording")
    recording = None
    if rec is not None:
        if not isinstance(rec, dict) or set(rec) - {"id", "name"}:
            raise validation("recording must be {id, name}")
        try:
            rid = uuid.UUID(str(rec.get("id")))
        except ValueError:
            raise validation("recording.id must be a UUID") from None
        name = rec.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 120 or "/" in name or "\\" in name:
            raise validation("recording.name must be 1 to 120 characters, a file name without a path")
        recording = _Recording(rid, name.strip())
    bid = body.get("batch_id")
    if bid is not None:
        try:
            bid = str(uuid.UUID(str(bid)))
        except ValueError:
            raise validation("batch_id must be a UUID") from None
    return recording, bid


class _Seen:
    """Batches already accepted per sensor, for `batch_id` retries: a resend returns the first answer and is not
    stored again. In memory for 15 minutes; a restart forgets them (docs/API.md, known limitations)."""

    TTL_S = 900.0
    MAX = 20_000

    def __init__(self) -> None:
        self.done: OrderedDict[tuple[str, str], tuple[float, IngestResult]] = OrderedDict()
        self.busy: dict[tuple[str, str], asyncio.Event] = {}

    def _prune(self, now: float) -> None:
        while self.done and (len(self.done) > self.MAX or now - next(iter(self.done.values()))[0] > self.TTL_S):
            self.done.popitem(last=False)


seen = _Seen()


async def _get_recording(session: AsyncSession, sensor: models.Sensor, rec: _Recording, now: datetime) -> models.Run:
    stmt = (
        pg_insert(models.Run)
        .values(
            id=rec.id,
            scenario_id="recording",
            scenario_name=rec.name,
            kind="replay",
            status="completed",
            speed=1,
            seed=0,
            progress=1.0,
            events_emitted=0,
            alerts_created=0,
            started_at=now,
            finished_at=now,
            started_by_id=sensor.created_by_id,
            sensor_id=sensor.id,
        )
        .on_conflict_do_nothing(index_elements=["id"])
    )
    await session.execute(stmt)
    run = (
        await session.execute(select(models.Run).where(models.Run.id == rec.id).with_for_update(of=models.Run))
    ).scalar_one()
    if run.scenario_id != "recording" or run.sensor_id != sensor.id:
        await session.rollback()
        raise conflict("this recording id belongs to another sensor's import or to another run")
    return run


async def handle_ingest(request: Request, session: AsyncSession, sensor_key: str | None) -> IngestResult:
    received = datetime.now(UTC)
    if not sensor_key:
        raise unauthenticated("missing X-Sensor-Key header")
    sensor = (
        await session.execute(select(models.Sensor).where(models.Sensor.key_hash == sha256_hex(sensor_key)))
    ).scalar_one_or_none()
    if sensor is None or sensor.deleted_at is not None:
        raise unauthenticated("unknown or revoked sensor key")
    try:
        body = json.loads(await request.body() or b"null")
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ApiError(422, "validation_error", "body is not valid JSON") from e
    recording, batch_id = parse_envelope(body)
    flows, auths, rejected = validate_rows(body, received)
    if batch_id is None:
        return await _ingest(session, sensor, recording, flows, auths, rejected, received)
    key = (str(sensor.id), batch_id)
    while key in seen.busy:  # the same batch is still being stored (the client timed out and retried)
        await seen.busy[key].wait()
    hit = seen.done.get(key)
    if hit is not None:
        return hit[1]
    ev = seen.busy[key] = asyncio.Event()
    try:
        result = await _ingest(session, sensor, recording, flows, auths, rejected, received)
        now = time.monotonic()
        seen.done[key] = (now, result)
        seen._prune(now)
        return result
    finally:
        seen.busy.pop(key, None)
        ev.set()


async def _ingest(
    session: AsyncSession,
    sensor: models.Sensor,
    recording: _Recording | None,
    flows: list[dict[str, Any]],
    auths: list[dict[str, Any]],
    rejected: list[IngestRejection],
    received: datetime,
) -> IngestResult:
    accepted = len(flows) + len(auths)
    if recording is None:
        # Live capture. A sensor cannot claim another origin; recordings are replay (below).
        sensor.last_seen_at = received
        if flows or auths:
            await pipeline.process(session, flows, auths, origin="live", sensor_id=sensor.id, received_at=received)
        else:
            await session.commit()
        return IngestResult(accepted=accepted, rejected=rejected)
    # A recording (contract v1.8): its own finished replay run; it does not make the sensor online.
    run = await _get_recording(session, sensor, recording, received)
    run.events_emitted += accepted
    run.finished_at = received
    if flows or auths:
        res = await pipeline.process(session, flows, auths, origin="replay", run_id=run.id, received_at=received)
        if res.created:
            await session.execute(
                update(models.Run)
                .where(models.Run.id == recording.id)
                .values(alerts_created=models.Run.alerts_created + len(res.created))
            )
            await session.commit()
    else:
        await session.commit()
    return IngestResult(accepted=accepted, rejected=rejected)

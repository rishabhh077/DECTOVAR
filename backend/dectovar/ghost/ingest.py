"""POST /ingest: sensor key, batch envelope, row-by-row validation, then the pipeline."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import ApiError, unauthenticated, validation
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
    unknown = set(body) - {"flows", "auth_events"}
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
    flows, auths, rejected = validate_rows(body, received)
    sensor.last_seen_at = received
    if flows or auths:
        # Origin is always live for a sensor; nothing in the body can change it.
        await pipeline.process(session, flows, auths, origin="live", sensor_id=sensor.id, received_at=received)
    else:
        await session.commit()
    return IngestResult(accepted=len(flows) + len(auths), rejected=rejected)

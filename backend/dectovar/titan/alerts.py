"""Alert triage: list, detail, status transitions, notes, escalation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import window_start
from dectovar.core import audit
from dectovar.core.errors import conflict, not_found
from dectovar.core.paging import paginate
from dectovar.orchestrator.pipeline import pipeline
from dectovar.schemas import Alert, AlertDetail, AlertPage, AlertPatch, EscalateIn, Incident, Note, NoteIn
from dectovar.views import user_ref

# from → allowed targets (setting the current status is a no-op, handled before this table)
TRANSITIONS: dict[str, set[str]] = {
    "open": {"acknowledged", "resolved", "false_positive"},
    "acknowledged": {"acknowledged", "resolved", "false_positive"},
    "escalated": {"resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}
SORT = {
    "created_at": models.Alert.created_at,
    "risk_score": models.Alert.risk_score,
    "last_seen": models.Alert.last_seen,
}


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


async def list_alerts(
    session: AsyncSession,
    *,
    window: str | None,
    origin: str | None,
    run_id: uuid.UUID | None,
    severity: list[str] | None,
    status: list[str] | None,
    module: str | None,
    rule_id: str | None,
    src_ip: str | None,
    dst_ip: str | None,
    incident_id: uuid.UUID | None,
    q: str | None,
    sort: str,
    order: str,
    limit: int,
    offset: int,
) -> AlertPage:
    A = models.Alert
    stmt = select(A)
    if window:
        stmt = stmt.where(A.last_seen >= window_start(window))
    if origin:
        stmt = stmt.where(A.origin == origin)
    if run_id:
        stmt = stmt.where(A.run_id == run_id)
    if severity:
        stmt = stmt.where(A.severity.in_(severity))
    if status:
        stmt = stmt.where(A.status.in_(status))
    if module:
        stmt = stmt.where(A.module == module)
    if rule_id:
        stmt = stmt.where(A.rule_id == rule_id)
    if src_ip:
        stmt = stmt.where(A.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(A.dst_ip == dst_ip)
    if incident_id:
        stmt = stmt.where(A.incident_id == incident_id)
    if q and q.strip():
        p = _like(q.strip())
        stmt = stmt.where(
            or_(
                A.title.ilike(p, escape="\\"),
                A.rule_id.ilike(p, escape="\\"),
                A.src_ip.ilike(p, escape="\\"),
                A.dst_ip.ilike(p, escape="\\"),
            )
        )
    col = SORT[sort]
    stmt = stmt.order_by(col.desc() if order == "desc" else col.asc(), A.id.desc() if order == "desc" else A.id)
    rows, total = await paginate(session, stmt, limit, offset)
    return AlertPage(items=[Alert.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


async def _get(session: AsyncSession, alert_id: uuid.UUID, *, lock: bool = False) -> models.Alert:
    stmt = select(models.Alert).where(models.Alert.id == alert_id)
    if lock:
        stmt = stmt.with_for_update()
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise not_found("alert")
    return row


def note_out(n: models.AlertNote) -> Note:
    return Note(
        id=str(n.id),
        author=user_ref(n.author) or {"id": str(uuid.UUID(int=0)), "name": "(deleted user)"},
        body=n.body,
        created_at=n.created_at,
    )


async def _detail(session: AsyncSession, row: models.Alert) -> AlertDetail:
    notes = (
        (
            await session.execute(
                select(models.AlertNote)
                .where(models.AlertNote.alert_id == row.id)
                .order_by(models.AlertNote.created_at, models.AlertNote.id)
            )
        )
        .scalars()
        .all()
    )
    base = Alert.model_validate(row).model_dump()
    return AlertDetail(
        **base, evidence=row.evidence, recommendations=row.recommendations, notes=[note_out(n) for n in notes]
    )


async def get_alert_detail(session: AsyncSession, alert_id: uuid.UUID) -> AlertDetail:
    return await _detail(session, await _get(session, alert_id))


async def patch_alert(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: AlertPatch) -> AlertDetail:
    row = await _get(session, alert_id, lock=True)
    new, old = body.status, row.status
    if new == old:
        return await _detail(session, row)
    if new == "escalated":
        raise conflict("use POST /alerts/{id}/escalate to escalate an alert")
    if new not in TRANSITIONS[old]:
        raise conflict(f"an alert cannot go from {old} to {new}", {"from": old, "to": new})
    now = datetime.now(UTC)
    row.status = new
    row.updated_at = now
    if new == "acknowledged" and row.acknowledged_at is None:
        row.acknowledged_at = now
    if new in ("resolved", "false_positive"):
        row.triaged_at = now
    if new == "open":
        row.triaged_at = None
    audit.record(
        session, "alert.status", actor=user, target_type="alert", target_id=row.id, detail={"from": old, "to": new}
    )
    await session.commit()
    # a resolved or false-positive alert is closed for deduplication: further activity starts a new alert
    pipeline.dedupe.set_status(str(row.id), new)
    await session.refresh(row)
    out = await _detail(session, row)
    _publish("alert.updated", Alert.model_validate(row))
    return out


async def add_note(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: NoteIn) -> Note:
    row = await _get(session, alert_id)
    n = models.AlertNote(alert_id=row.id, author_id=user.id, body=body.body)
    session.add(n)
    audit.record(session, "alert.note", actor=user, target_type="alert", target_id=row.id)
    await session.commit()
    await session.refresh(n, ["author"])
    return note_out(n)


async def escalate(session: AsyncSession, user: models.User, alert_id: uuid.UUID, body: EscalateIn) -> Incident:
    try:
        from dectovar.titan.incidents import escalate_alert
    except ImportError as e:  # until incidents land
        from dectovar.core.errors import not_implemented

        raise not_implemented("escalation") from e

    return await escalate_alert(session, user, await _get(session, alert_id, lock=True), body.incident_id)


def _publish(kind: str, data: Any) -> None:
    from dectovar.core.ws import hub

    if hub.clients:
        hub.publish(kind, data.model_dump(mode="json"))

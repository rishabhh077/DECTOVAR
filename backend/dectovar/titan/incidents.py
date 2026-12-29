"""Incidents, the timeline, escalation and response actions. DECTOVAR executes no action: it records decisions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import window_start
from dectovar.core import audit
from dectovar.core.errors import conflict, forbidden, not_found, validation
from dectovar.core.paging import paginate
from dectovar.schemas import (
    ActionComplete,
    ActionCreate,
    ActionDecision,
    ActionPage,
    Alert,
    Asset,
    Correlation,
    Incident,
    IncidentCreate,
    IncidentDetail,
    IncidentPage,
    IncidentPatch,
    NoteIn,
    RelatedIncident,
    RelatedIncidents,
    ResponseAction,
    TimelineEntry,
    UserRef,
    UserRefList,
)
from dectovar.titan.views import (
    OPEN_INCIDENT,
    action_out,
    add_event,
    counts,
    entity_keys,
    incident_one,
    incident_out,
    ref,
    refresh_rollup,
    summary_out,
    timeline_out,
)

ORDER = ["open", "investigating", "contained", "resolved", "closed"]


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# ---------------------------------------------------------------------- read


async def list_incidents(
    session: AsyncSession,
    *,
    status: list[str] | None,
    severity: list[str] | None,
    assignee_id: uuid.UUID | None,
    origin: str | None,
    run_id: uuid.UUID | None,
    window: str | None,
    q: str | None,
    limit: int,
    offset: int,
) -> IncidentPage:
    Inc = models.Incident
    stmt = select(Inc)
    if status:
        stmt = stmt.where(Inc.status.in_(status))
    if severity:
        stmt = stmt.where(Inc.severity.in_(severity))
    if assignee_id:
        stmt = stmt.where(Inc.assignee_id == assignee_id)
    if origin:
        stmt = stmt.where(Inc.origin == origin)
    if run_id:
        stmt = stmt.where(Inc.run_id == run_id)
    if window:
        stmt = stmt.where(Inc.updated_at >= window_start(window))
    if q and q.strip():
        t = q.strip()
        p = _like(t)
        conds = [
            Inc.title.ilike(p, escape="\\"),
            func.array_to_string(Inc.src_ips, " ").ilike(p, escape="\\"),
            ("INC-" + func.lpad(cast(Inc.number, String), 4, "0")).ilike(p, escape="\\"),
        ]
        stmt = stmt.where(or_(*conds))
    stmt = stmt.order_by(Inc.created_at.desc(), Inc.number.desc())
    rows, total = await paginate(session, stmt, limit, offset)
    n = await counts(session, [r.id for r in rows])
    return IncidentPage(items=[incident_out(r, n[r.id]) for r in rows], total=total, limit=limit, offset=offset)


async def _get(session: AsyncSession, incident_id: uuid.UUID, *, lock: bool = False) -> models.Incident:
    stmt = select(models.Incident).where(models.Incident.id == incident_id)
    if lock:
        stmt = stmt.with_for_update(of=models.Incident)
    row = (await session.execute(stmt)).unique().scalar_one_or_none()
    if row is None:
        raise not_found("incident")
    return row


async def _detail(session: AsyncSession, inc: models.Incident) -> IncidentDetail:
    A = models.Alert
    alerts = list(
        (await session.execute(select(A).where(A.incident_id == inc.id).order_by(A.first_seen, A.id))).scalars()
    )
    ips = {ip for a in alerts for ip in (a.src_ip, a.dst_ip) if ip}
    assets = []
    if ips:
        rows = (
            (
                await session.execute(
                    select(models.Asset)
                    .where(models.Asset.ip.in_(ips), models.Asset.origin == inc.origin)
                    .order_by(models.Asset.criticality.desc(), models.Asset.ip)
                )
            )
            .scalars()
            .all()
        )
        assets = await asset_outs(session, rows)
    timeline = (
        (
            await session.execute(
                select(models.IncidentEvent)
                .where(models.IncidentEvent.incident_id == inc.id)
                .order_by(models.IncidentEvent.ts, models.IncidentEvent.id)
            )
        )
        .scalars()
        .all()
    )
    actions = (
        (
            await session.execute(
                select(models.ResponseAction)
                .where(models.ResponseAction.incident_id == inc.id)
                .order_by(models.ResponseAction.created_at, models.ResponseAction.id)
            )
        )
        .scalars()
        .all()
    )
    base = (await incident_one(session, inc)).model_dump()
    return IncidentDetail(
        **base,
        summary=summary_out(inc),
        correlation=Correlation(**inc.correlation) if inc.correlation and inc.correlation.get("reason") else None,
        alerts=[Alert.model_validate(a) for a in alerts],
        assets=assets,
        timeline=[timeline_out(e) for e in timeline],
        actions=[action_out(a) for a in actions],
    )


async def asset_outs(session: AsyncSession, rows: list[models.Asset]) -> list[Asset]:
    from dectovar.titan.assets import asset_stats

    stats = await asset_stats(session, rows)
    return [
        Asset(
            id=str(r.id),
            ip=r.ip,
            hostname=r.hostname,
            kind=r.kind,  # type: ignore[arg-type]
            criticality=r.criticality,
            first_seen=r.first_seen,
            last_seen=r.last_seen,  # type: ignore[arg-type]
            open_alerts=stats.get(r.id, (0, 0))[0],
            risk_score=stats.get(r.id, (0, 0))[1],
            origin=r.origin,
        )  # type: ignore[arg-type]
        for r in rows
    ]


async def get_incident_detail(session: AsyncSession, incident_id: uuid.UUID) -> IncidentDetail:
    return await _detail(session, await _get(session, incident_id))


# ---------------------------------------------------------------------- write


def _scope_check(alerts: list[models.Alert], inc: models.Incident | None = None) -> None:
    scopes = {(a.origin, a.run_id) for a in alerts}
    if inc is not None:
        scopes.add((inc.origin, inc.run_id))
    if len(scopes) > 1:
        raise conflict(
            "an incident cannot mix origins or runs", {"scopes": sorted(f"{o}:{r or '-'}" for o, r in scopes)}
        )


async def _add_alerts(
    session: AsyncSession, inc: models.Incident, alerts: list[models.Alert], user: models.User | None
) -> None:
    for a in alerts:
        a.incident_id = inc.id
        if a.status in ("open", "acknowledged"):
            a.status = "escalated"
            a.updated_at = datetime.now(UTC)
        add_event(
            session,
            inc.id,
            "alert",
            a.title,
            ts=a.first_seen,
            alert_id=a.id,
            severity=a.severity,
            detail=a.description[:1000],
            actor=user,
        )
    await session.flush()
    _sync_engine(alerts)


def _sync_engine(alerts: list[models.Alert]) -> None:
    from dectovar.orchestrator.pipeline import pipeline

    for a in alerts:
        st = pipeline.dedupe.active.get(a.dedupe_key)
        if st is not None and st.id == str(a.id):
            st.incident_id = str(a.incident_id) if a.incident_id else None
            st.status = a.status


async def create_incident(session: AsyncSession, user: models.User, body: IncidentCreate) -> IncidentDetail:
    ids = list(dict.fromkeys(body.alert_ids))
    if not ids:
        raise validation(
            "alert_ids must name at least one alert",
            [{"loc": ["body", "alert_ids"], "msg": "at least one alert is required"}],
        )
    alerts = list(
        (await session.execute(select(models.Alert).where(models.Alert.id.in_(ids)).with_for_update())).scalars()
    )
    if len(alerts) != len(ids):
        raise not_found("alert")
    _scope_check(alerts)
    taken = [a for a in alerts if a.incident_id is not None]
    if taken:
        raise conflict("some alerts already belong to an incident", {"alert_ids": [str(a.id) for a in taken]})
    first = alerts[0]
    inc = models.Incident(
        title=body.title,
        severity=body.severity,
        risk_score=max(a.risk_score for a in alerts),
        status="open",
        created_by="analyst",
        creator_user_id=user.id,
        origin=first.origin,
        run_id=first.run_id,
        src_ips=[],
        last_activity=max(a.last_seen for a in alerts),
    )
    session.add(inc)
    await session.flush()
    await _add_alerts(session, inc, sorted(alerts, key=lambda a: (a.first_seen, str(a.id))), user)
    await refresh_rollup(session, inc)
    audit.record(
        session, "incident.create", actor=user, target_type="incident", target_id=inc.id, detail={"alerts": len(alerts)}
    )
    await session.commit()
    await session.refresh(inc)
    out = await _detail(session, inc)
    _publish("incident.created", out)
    return out


async def escalate_alert(
    session: AsyncSession, user: models.User, alert: models.Alert, incident_id: uuid.UUID | None
) -> Incident:
    if alert.status in ("resolved", "false_positive"):
        raise conflict(f"a {alert.status} alert cannot be escalated; reopen it first")
    if incident_id is None and alert.incident_id is not None:
        incident_id = alert.incident_id  # already linked (e.g. by correlation): escalating confirms it
    if incident_id is None:
        inc = models.Incident(
            title=alert.title[:200],
            severity=alert.severity,
            risk_score=alert.risk_score,
            status="open",
            created_by="analyst",
            creator_user_id=user.id,
            origin=alert.origin,
            run_id=alert.run_id,
            src_ips=[],
            last_activity=alert.last_seen,
        )
        session.add(inc)
        await session.flush()
        kind = "incident.created"
    else:
        inc = await _get(session, incident_id, lock=True)
        if alert.incident_id is not None and alert.incident_id != inc.id:
            raise conflict(f"the alert already belongs to {ref((await _get(session, alert.incident_id)).number)}")
        _scope_check([alert], inc)
        if inc.status not in OPEN_INCIDENT:
            raise conflict(f"the incident is {inc.status}; reopen it first")
        kind = "incident.updated"
    if alert.incident_id == inc.id:
        alert.status = "escalated"
        alert.updated_at = datetime.now(UTC)
        _sync_engine([alert])
    else:
        await _add_alerts(session, inc, [alert], user)
    await refresh_rollup(session, inc)
    audit.record(
        session,
        "alert.escalate",
        actor=user,
        target_type="alert",
        target_id=alert.id,
        detail={"incident_id": str(inc.id)},
    )
    await session.commit()
    await session.refresh(inc)
    out = await incident_one(session, inc)
    _publish(kind, out)
    from dectovar.titan.alerts import _publish as publish_alert

    await session.refresh(alert)
    publish_alert("alert.updated", Alert.model_validate(alert))
    return out


def _transition_ok(old: str, new: str) -> bool:
    if old == new:
        return True
    if old in ("resolved", "closed") and new == "investigating":
        return True
    return ORDER.index(new) > ORDER.index(old)


async def patch_incident(
    session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: IncidentPatch
) -> IncidentDetail:
    inc = await _get(session, incident_id, lock=True)
    fields = body.model_dump(exclude_unset=True)
    now = datetime.now(UTC)
    changed: dict[str, object] = {}
    if body.status is not None and body.status != inc.status:
        if not _transition_ok(inc.status, body.status):
            raise conflict(
                f"an incident cannot go from {inc.status} to {body.status}", {"from": inc.status, "to": body.status}
            )
        add_event(session, inc.id, "status", f"Status changed from {inc.status} to {body.status}", actor=user)
        changed["status"] = [inc.status, body.status]
        inc.status = body.status
        if body.status in ("resolved", "closed"):
            inc.resolved_at = inc.resolved_at or now
        else:
            inc.resolved_at = None
    if body.severity is not None and body.severity != inc.severity:
        add_event(
            session,
            inc.id,
            "status",
            f"Severity changed from {inc.severity} to {body.severity}",
            actor=user,
            severity=body.severity,
        )
        changed["severity"] = [inc.severity, body.severity]
        inc.severity = body.severity
    if "assignee_id" in fields and fields["assignee_id"] != inc.assignee_id:
        new_id = fields["assignee_id"]
        if new_id is None:
            add_event(session, inc.id, "assignment", "Unassigned", actor=user)
        else:
            target = await session.get(models.User, new_id)
            if target is None or not target.is_active or target.role not in ("analyst", "admin"):
                raise validation(
                    "assignee must be an active analyst or admin",
                    [{"loc": ["body", "assignee_id"], "msg": "not an assignable user"}],
                )
            add_event(session, inc.id, "assignment", f"Assigned to {target.name}", actor=user)
        changed["assignee_id"] = str(new_id) if new_id else None
        inc.assignee_id = new_id
    if body.title is not None and body.title != inc.title:
        changed["title"] = body.title
        inc.title = body.title
        if inc.correlation and inc.correlation.get("auto_title"):
            inc.correlation = {k: v for k, v in inc.correlation.items() if k != "auto_title"}
    if not changed:
        return await _detail(session, inc)
    inc.updated_at = now
    audit.record(session, "incident.update", actor=user, target_type="incident", target_id=inc.id, detail=changed)
    await session.commit()
    session.expire_all()
    inc = await _get(session, incident_id)
    out = await _detail(session, inc)
    _publish("incident.updated", out)
    return out


async def add_note(session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: NoteIn) -> TimelineEntry:
    inc = await _get(session, incident_id)
    e = add_event(session, inc.id, "note", "Note", detail=body.body, actor=user)
    inc.updated_at = datetime.now(UTC)
    audit.record(session, "incident.note", actor=user, target_type="incident", target_id=inc.id)
    await session.commit()
    await session.refresh(e, ["actor"])
    return timeline_out(e)


async def related(session: AsyncSession, incident_id: uuid.UUID) -> RelatedIncidents:
    inc = await _get(session, incident_id)
    A = models.Alert
    mine = set()
    for s, d in (await session.execute(select(A.src_ip, A.dst_ip).where(A.incident_id == inc.id))).all():
        mine |= entity_keys(s, d)
    if not mine:
        return RelatedIncidents(items=[])
    ips = [k.removeprefix("ip:") for k in mine]
    rows = (
        await session.execute(
            select(A.incident_id, A.src_ip, A.dst_ip).where(
                A.incident_id.is_not(None),
                A.incident_id != inc.id,
                A.origin == inc.origin,
                or_(A.src_ip.in_(ips), A.dst_ip.in_(ips)),
            )
        )
    ).all()
    shared: dict[uuid.UUID, set[str]] = {}
    for iid, s, d in rows:
        common = entity_keys(s, d) & mine
        if common:
            shared.setdefault(iid, set()).update(k.removeprefix("ip:") for k in common)
    if not shared:
        return RelatedIncidents(items=[])
    incs = (await session.execute(select(models.Incident).where(models.Incident.id.in_(list(shared))))).scalars().all()
    n = await counts(session, [i.id for i in incs])
    incs = sorted(incs, key=lambda i: (-len(shared[i.id]), -i.updated_at.timestamp()))[:20]
    return RelatedIncidents(
        items=[
            RelatedIncident(incident=incident_out(i, n[i.id]), reason="shares " + ", ".join(sorted(shared[i.id])[:5]))
            for i in incs
        ]
    )


# ---------------------------------------------------------------------- actions


async def _action(session: AsyncSession, action_id: uuid.UUID) -> models.ResponseAction:
    row = (
        (
            await session.execute(
                select(models.ResponseAction)
                .where(models.ResponseAction.id == action_id)
                .with_for_update(of=models.ResponseAction)
            )
        )
        .unique()
        .scalar_one_or_none()
    )
    if row is None:
        raise not_found("action")
    return row


async def propose_action(
    session: AsyncSession, user: models.User, incident_id: uuid.UUID, body: ActionCreate
) -> ResponseAction:
    inc = await _get(session, incident_id)
    a = models.ResponseAction(
        incident_id=inc.id,
        title=body.title,
        rationale=body.rationale,
        target=body.target,
        disruptive=body.disruptive,
        status="proposed",
        requested_by_id=user.id,
    )
    session.add(a)
    await session.flush()
    add_event(session, inc.id, "action", f"Action proposed: {body.title}", detail=body.rationale, actor=user)
    inc.updated_at = datetime.now(UTC)
    audit.record(
        session,
        "action.propose",
        actor=user,
        target_type="action",
        target_id=a.id,
        detail={"incident_id": str(inc.id), "disruptive": body.disruptive},
    )
    await session.commit()
    return await _action_reply(session, a.id, "action.updated")


async def _action_reply(session: AsyncSession, action_id: uuid.UUID, kind: str) -> ResponseAction:
    session.expire_all()
    row = (
        (await session.execute(select(models.ResponseAction).where(models.ResponseAction.id == action_id)))
        .unique()
        .scalar_one()
    )
    out = action_out(row)
    _publish(kind, out)
    return out


async def list_actions(
    session: AsyncSession, *, status: list[str] | None, incident_id: uuid.UUID | None, limit: int, offset: int
) -> ActionPage:
    R = models.ResponseAction
    stmt = select(R)
    if status:
        stmt = stmt.where(R.status.in_(status))
    if incident_id:
        stmt = stmt.where(R.incident_id == incident_id)
    stmt = stmt.order_by(R.created_at.desc(), R.id.desc())
    rows, total = await paginate(session, stmt, limit, offset)
    return ActionPage(items=[action_out(r) for r in rows], total=total, limit=limit, offset=offset)


async def decide_action(
    session: AsyncSession, user: models.User, action_id: uuid.UUID, body: ActionDecision
) -> ResponseAction:
    a = await _action(session, action_id)
    if a.status != "proposed":
        raise conflict(f"the action is {a.status}; only a proposed action can be decided")
    if a.disruptive and body.decision == "approve" and a.requested_by_id == user.id:
        raise forbidden("a disruptive action must be approved by someone other than its requester")
    now = datetime.now(UTC)
    a.status = "approved" if body.decision == "approve" else "rejected"
    a.decided_by_id, a.decided_at, a.decision_note = user.id, now, body.note
    add_event(session, a.incident_id, "action", f"Action {a.status}: {a.title}", detail=body.note, actor=user)
    audit.record(session, f"action.{body.decision}", actor=user, target_type="action", target_id=a.id)
    await session.commit()
    return await _action_reply(session, a.id, "action.updated")


async def complete_action(
    session: AsyncSession, user: models.User, action_id: uuid.UUID, body: ActionComplete
) -> ResponseAction:
    a = await _action(session, action_id)
    if a.status != "approved":
        raise conflict(f"the action is {a.status}; only an approved action can be completed")
    a.status = "completed"
    a.completed_at, a.completed_by_id, a.completion_note = datetime.now(UTC), user.id, body.note
    add_event(
        session, a.incident_id, "action", f"Action completed by a person: {a.title}", detail=body.note, actor=user
    )
    audit.record(session, "action.complete", actor=user, target_type="action", target_id=a.id)
    await session.commit()
    return await _action_reply(session, a.id, "action.updated")


async def assignable(session: AsyncSession) -> UserRefList:
    U = models.User
    rows = (
        await session.execute(
            select(U)
            .where(U.is_active.is_(True), U.role.in_(("analyst", "admin")), U.is_demo.is_(False))
            .order_by(U.name, U.id)
        )
    ).scalars()
    return UserRefList(items=[UserRef(id=str(u.id), name=u.name) for u in rows])


def _publish(kind: str, data: object) -> None:
    from dectovar.core.ws import hub

    if not hub.clients:
        return
    if isinstance(data, Incident):
        data = Incident.model_validate(data.model_dump())
    hub.publish(kind, data.model_dump(mode="json"))  # type: ignore[attr-defined]

"""Correlation: groups alerts into incidents.

Scope: one run, or all live sensors together. Never across origins or runs.
Link: an alert joins an open incident of its scope when they share an entity key (the alert's source, or its
internal target) and the incident saw activity within GAP_S of the alert.
New incident: when an unlinked alert is high or critical, or when two alerts of different rules, both medium
or above, share a key within GAP_S. Correlation sets incident_id only; it never changes an alert's status.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.orchestrator.core import AlertState
from dectovar.schemas import SEVERITY_ORDER
from dectovar.titan.views import (
    OPEN_INCIDENT,
    add_event,
    entity_keys,
    incident_one,
    max_severity,
    refresh_rollup,
)

GAP_S = 1800
STARTS_INCIDENT = ("high", "critical")


def _scope(stmt: Any, model: Any, origin: str, run_id: str | None) -> Any:
    stmt = stmt.where(model.origin == origin)
    return stmt.where(model.run_id == uuid.UUID(run_id)) if run_id else stmt.where(model.run_id.is_(None))


def _keys_of(a: models.Alert | AlertState) -> set[str]:
    return entity_keys(a.src_ip, a.dst_ip)


def _title(a: models.Alert) -> str:
    who = a.src_ip or "multiple sources"
    what = a.dst_ip or "the network"
    return f"{a.title.split(' from ')[0].split(' on ')[0]}: {who} → {what}"[:200]


async def correlate(db: AsyncSession, created: list[AlertState], updated: list[AlertState]) -> list[tuple[str, Any]]:
    touched: dict[uuid.UUID, str] = {}  # incident id → "incident.created" | "incident.updated"
    by_id = {a.id: a for a in (*created, *updated)}
    rows = {
        str(r.id): r
        for r in (
            await db.execute(select(models.Alert).where(models.Alert.id.in_([uuid.UUID(i) for i in by_id])))
        ).scalars()
    }
    for st in sorted(by_id.values(), key=lambda s: (s.first_seen, s.id)):
        row = rows.get(st.id)
        if row is None:
            continue
        if row.incident_id is not None:
            touched.setdefault(row.incident_id, "incident.updated")
            continue
        keys = _keys_of(row)
        if not keys:
            continue
        since = row.first_seen - timedelta(seconds=GAP_S)
        cands = (
            (
                await db.execute(
                    _scope(select(models.Incident), models.Incident, row.origin, st.run_id)
                    .where(models.Incident.status.in_(OPEN_INCIDENT), models.Incident.last_activity >= since)
                    .order_by(models.Incident.last_activity.desc())
                )
            )
            .scalars()
            .all()
        )
        target = next((i for i in cands if keys & set((i.correlation or {}).get("keys") or [])), None)
        if target is not None:
            await _attach(db, target, [row])
            touched.setdefault(target.id, "incident.updated")
            continue
        # unlinked alerts of the same scope that share a key: together they may start an incident
        peers = [
            p
            for p in (
                await db.execute(
                    _scope(select(models.Alert), models.Alert, row.origin, st.run_id).where(
                        models.Alert.incident_id.is_(None),
                        models.Alert.id != row.id,
                        models.Alert.last_seen >= since,
                        models.Alert.first_seen <= row.last_seen + timedelta(seconds=GAP_S),
                        models.Alert.status.not_in(("resolved", "false_positive")),
                    )
                )
            ).scalars()
            if _keys_of(p) & keys
        ]
        # low-severity side effects (e.g. connection_rate during a scan) do not start an incident on their own
        distinct_rules = (
            {p.rule_id for p in peers if SEVERITY_ORDER[p.severity] >= SEVERITY_ORDER["medium"]} - {row.rule_id}
            if SEVERITY_ORDER[row.severity] >= SEVERITY_ORDER["medium"]
            else set()
        )
        if row.severity in STARTS_INCIDENT or distinct_rules:
            inc = models.Incident(
                title=_title(row),
                severity=max_severity(row.severity, *(p.severity for p in peers)),
                risk_score=row.risk_score,
                status="open",
                created_by="correlation",
                origin=row.origin,
                run_id=row.run_id,
                src_ips=[],
                correlation={"reason": "", "keys": sorted(keys)},
                last_activity=row.last_seen,
            )
            db.add(inc)
            await db.flush()
            members = sorted([row, *peers], key=lambda a: (a.first_seen, str(a.id)))
            inc.correlation = {
                "reason": (
                    f"{row.severity.capitalize()} severity alert"
                    if row.severity in STARTS_INCIDENT
                    else "Alerts from different rules"
                )
                + " sharing an address within 30 minutes",
                "keys": sorted(keys),
                "auto_title": True,
            }
            await _attach(db, inc, members)
            touched[inc.id] = "incident.created"
    out: list[tuple[str, Any]] = []
    for iid, kind in touched.items():
        inc = await db.get(models.Incident, iid)
        if inc is None:
            continue
        await refresh_rollup(db, inc)
        await db.flush()
        out.append((kind, (await incident_one(db, inc)).model_dump(mode="json")))
    return out


async def _attach(db: AsyncSession, inc: models.Incident, alerts: list[models.Alert]) -> None:
    for a in alerts:
        a.incident_id = inc.id
        add_event(
            db,
            inc.id,
            "alert",
            a.title,
            ts=a.first_seen,
            alert_id=a.id,
            severity=a.severity,
            detail=a.description[:1000],
        )
        # keep the engine's copy in step so later updates and WS messages carry incident_id
        from dectovar.orchestrator.pipeline import pipeline

        st = pipeline.dedupe.active.get(a.dedupe_key)
        if st is not None and st.id == str(a.id):
            st.incident_id = str(inc.id)
    inc.updated_at = datetime.now(UTC)
    await db.flush()


def install() -> None:
    from dectovar.orchestrator.pipeline import pipeline

    pipeline.correlator = correlate

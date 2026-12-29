"""TITAN rows → contract schemas, and the shared incident helpers."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.ares.events import is_internal
from dectovar.schemas import SEVERITY_ORDER, Incident, IncidentSummary, ResponseAction, TimelineEntry
from dectovar.views import user_ref

OPEN_INCIDENT = ("open", "investigating", "contained")
OPEN_ALERT = ("open", "acknowledged", "escalated")


def ref(number: int) -> str:
    return f"INC-{number:04d}"


def entity_keys(src_ip: str | None, dst_ip: str | None) -> set[str]:
    """What links alerts: the source, and the internal target. An external target alone links nothing."""
    keys = set()
    if src_ip:
        keys.add(f"ip:{src_ip}")
    if dst_ip and (is_internal(dst_ip) or not src_ip):
        keys.add(f"ip:{dst_ip}")
    return keys


async def counts(db: AsyncSession, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, tuple[int, int]]:
    """alert_count and asset_count per incident."""
    ids = list(ids)
    if not ids:
        return {}
    A = models.Alert
    alert_n = dict(
        (
            await db.execute(select(A.incident_id, func.count()).where(A.incident_id.in_(ids)).group_by(A.incident_id))
        ).all()
    )
    ips = (await db.execute(select(A.incident_id, A.src_ip, A.dst_ip, A.origin).where(A.incident_id.in_(ids)))).all()
    want: dict[uuid.UUID, set[tuple[str, str]]] = {}
    for iid, s, d, o in ips:
        for ip in (s, d):
            if ip:
                want.setdefault(iid, set()).add((ip, o))
    all_ips = {ip for v in want.values() for ip, _ in v}
    known: set[tuple[str, str]] = set()
    if all_ips:
        known = {
            (ip, o)
            for ip, o in (
                await db.execute(select(models.Asset.ip, models.Asset.origin).where(models.Asset.ip.in_(all_ips)))
            ).all()
        }
    return {i: (int(alert_n.get(i, 0)), len(want.get(i, set()) & known)) for i in ids}


def incident_out(r: models.Incident, n: tuple[int, int]) -> Incident:
    return Incident(
        id=str(r.id),
        ref=ref(r.number),
        title=r.title,
        severity=r.severity,  # type: ignore[arg-type]
        risk_score=r.risk_score,
        status=r.status,
        assignee=user_ref(r.assignee),  # type: ignore[arg-type]
        alert_count=n[0],
        asset_count=n[1],
        src_ips=list(r.src_ips or []),
        created_at=r.created_at,
        updated_at=r.updated_at,
        resolved_at=r.resolved_at,
        created_by=r.created_by,  # type: ignore[arg-type]
        origin=r.origin,
        run_id=str(r.run_id) if r.run_id else None,  # type: ignore[arg-type]
    )


async def incident_one(db: AsyncSession, r: models.Incident) -> Incident:
    return incident_out(r, (await counts(db, [r.id]))[r.id])


def timeline_out(e: models.IncidentEvent) -> TimelineEntry:
    return TimelineEntry(
        id=str(e.id),
        ts=e.ts,
        kind=e.kind,
        title=e.title,
        detail=e.detail,  # type: ignore[arg-type]
        actor=user_ref(e.actor),
        alert_id=str(e.alert_id) if e.alert_id else None,
        severity=e.severity,  # type: ignore[arg-type]
    )


def action_out(a: models.ResponseAction) -> ResponseAction:
    return ResponseAction(
        id=str(a.id),
        incident_id=str(a.incident_id),
        incident_ref=ref(a.incident.number),
        title=a.title,
        rationale=a.rationale,
        target=a.target,
        disruptive=a.disruptive,
        status=a.status,  # type: ignore[arg-type]
        requested_by=user_ref(a.requested_by),
        decided_by=user_ref(a.decided_by),
        decided_at=a.decided_at,
        decision_note=a.decision_note,
        completed_at=a.completed_at,
        created_at=a.created_at,
        origin=a.incident.origin,  # type: ignore[arg-type]
    )


def max_severity(*sev: str) -> str:
    return max(sev, key=lambda s: SEVERITY_ORDER[s])


async def refresh_rollup(db: AsyncSession, inc: models.Incident) -> None:
    """Recompute severity floor, risk, sources, keys, last activity and the template summary from member alerts."""
    A = models.Alert
    alerts = list((await db.execute(select(A).where(A.incident_id == inc.id).order_by(A.first_seen, A.id))).scalars())
    if not alerts:
        return
    inc.severity = max_severity(inc.severity, *(a.severity for a in alerts))
    inc.risk_score = min(100, max(a.risk_score for a in alerts) + (5 if len({a.rule_id for a in alerts}) >= 3 else 0))
    srcs: list[str] = []
    for a in alerts:
        for s in [a.src_ip] if a.src_ip else list((a.evidence or {}).get("sources") or [])[:5]:
            if s and s not in srcs and not is_internal(s):
                srcs.append(s)
    inc.src_ips = srcs[:50]
    keys = sorted(set().union(*(entity_keys(a.src_ip, a.dst_ip) for a in alerts)))
    corr = dict(inc.correlation or {})
    if inc.created_by == "correlation" or corr:
        corr.setdefault("reason", "alerts share an address within 30 minutes")
        corr["keys"] = keys[:100]
        inc.correlation = corr
    if corr.get("auto_title"):
        inc.title = auto_title(alerts, srcs)
    inc.last_activity = max(a.last_seen for a in alerts)
    inc.updated_at = datetime.now(UTC)
    inc.summary_text = summary_text(inc, alerts)
    inc.summary_generated_at = datetime.now(UTC)


def auto_title(alerts: list[models.Alert], srcs: list[str]) -> str:
    """Correlation titles, kept up to date until an analyst renames the incident."""
    from collections import Counter

    from dectovar.ares.rules import RULES

    rules = list(dict.fromkeys(a.rule_id for a in alerts))
    targets = Counter(ip for a in alerts for ip in (a.dst_ip, a.src_ip) if ip and is_internal(ip))
    target = targets.most_common(1)[0][0] if targets else (alerts[0].dst_ip or "the network")
    who = srcs[0] if len(srcs) == 1 else (f"{len(srcs)} sources" if srcs else "internal activity")
    significant = [r for r in rules if r != "ares.connection_rate"] or rules
    if len(significant) >= 3:
        what = f"Multi-stage activity ({len(significant)} detection types)"
    else:
        what = " and ".join(RULES[r].name if r in RULES else r for r in significant)
    if not srcs:  # outbound: an internal host talking to external destinations
        ext = list(dict.fromkeys(a.dst_ip for a in alerts if a.dst_ip and not is_internal(a.dst_ip)))
        if ext:
            dest = ext[0] if len(ext) == 1 else f"{len(ext)} destinations"
            return f"{what}: {target} → {dest}"[:200]
    return f"{what}: {who} → {target}"[:200]


def _t(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def summary_text(inc: models.Incident, alerts: list[models.Alert]) -> str:
    rules = []
    for a in alerts:
        if a.title not in rules:
            rules.append(a.title)
    targets = sorted(
        {a.dst_ip for a in alerts if a.dst_ip and is_internal(a.dst_ip)}
        | {a.src_ip for a in alerts if a.src_ip and is_internal(a.src_ip)}
    )
    first, last = min(a.first_seen for a in alerts), max(a.last_seen for a in alerts)
    src = ", ".join(inc.src_ips[:3]) + (f" and {len(inc.src_ips) - 3} more" if len(inc.src_ips) > 3 else "")
    parts = [
        f"{len(alerts)} alert{'s' if len(alerts) != 1 else ''} from {_t(first)} to {_t(last)}"
        + (f" involving {src}" if src else "")
        + (f" and internal host{'s' if len(targets) != 1 else ''} {', '.join(targets[:5])}" if targets else "")
        + ".",
        "Detections in order: " + "; ".join(rules[:8]) + ".",
        f"Highest severity {inc.severity}, risk score {inc.risk_score}.",
    ]
    if inc.origin != "live":
        parts.append(f"This incident comes from {inc.origin} data, not from a live sensor.")
    return " ".join(parts)


def summary_out(inc: models.Incident) -> IncidentSummary:
    return IncidentSummary(text=inc.summary_text or "", generated_at=inc.summary_generated_at)


def add_event(
    db: AsyncSession,
    inc_id: uuid.UUID,
    kind: str,
    title: str,
    *,
    ts: datetime | None = None,
    detail: str | None = None,
    actor: models.User | None = None,
    alert_id: uuid.UUID | None = None,
    severity: str | None = None,
) -> models.IncidentEvent:
    e = models.IncidentEvent(
        incident_id=inc_id,
        kind=kind,
        title=title[:300],
        detail=detail,
        ts=ts or datetime.now(UTC),
        actor_id=actor.id if actor else None,
        alert_id=alert_id,
        severity=severity,
    )
    db.add(e)
    return e

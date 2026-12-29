"""CIPHER API service: providers, IP reports, indicators, matches.

Verdicts never invent facts: `no_match` means the sources that could answer did not list the address, and
`unavailable` means no source could answer (no feed synced, no key). Internal addresses are never sent out.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import window_start
from dectovar.ares.events import is_internal
from dectovar.cipher import index as idx
from dectovar.cipher import sync as feed_sync
from dectovar.cipher.feeds import PROVIDERS, USER_AGENT, ProviderSpec
from dectovar.cipher.sync import NotAFeed, TooSoon, provider_row
from dectovar.core.config import get_settings
from dectovar.core.errors import conflict, not_found, validation
from dectovar.schemas import (
    Indicator,
    IndicatorPage,
    IntelMatch,
    IntelMatchPage,
    IpActivity,
    IpReport,
    IpSource,
    Provider,
    ProviderPage,
)
from dectovar.views import alert_out

log = logging.getLogger("dectovar.cipher")

LOOKUP_CACHE_H = 24
MALICIOUS_SCORE = 75
SUSPICIOUS_SCORE = 25


def provider_state(spec: ProviderSpec, row: models.IntelProvider | None, now: datetime | None = None) -> str:
    now = now or datetime.now(UTC)
    if spec.kind == "lookup":
        return "ok" if _key(spec) else "unconfigured"
    if row is None or (row.last_success_at is None and row.last_error is None):
        return "never_synced"
    if row.last_error and (row.last_success_at is None or (row.last_attempt_at or now) >= row.last_success_at):
        return "error"
    if row.last_success_at and now - row.last_success_at > timedelta(hours=spec.stale_after_hours):
        return "stale"
    return "ok"


def _key(spec: ProviderSpec) -> str | None:
    if spec.id == "abuseipdb":
        return get_settings().abuseipdb_api_key or None
    return None


def provider_out(spec: ProviderSpec, row: models.IntelProvider | None, as_of: datetime | None = None) -> Provider:
    return Provider(
        id=spec.id,
        name=spec.name,
        kind=spec.kind,  # type: ignore[arg-type]
        state=provider_state(spec, row),  # type: ignore[arg-type]
        indicators=(row.indicators if row else None) if spec.kind == "feed" else None,
        last_success_at=row.last_success_at if row else None,
        last_error=row.last_error if row else None,
        stale_after_hours=spec.stale_after_hours,
        homepage=spec.homepage,
        attribution=spec.attribution,
        data_as_of=as_of,
    )


async def _as_of(session: AsyncSession) -> dict[str, datetime]:
    """Per feed, the list's own date (DROP's metadata timestamp; otherwise the time it was downloaded)."""
    Ind = models.Indicator
    return dict((await session.execute(select(Ind.provider_id, func.max(Ind.as_of)).group_by(Ind.provider_id))).all())


async def _rows(session: AsyncSession) -> dict[str, models.IntelProvider]:
    return {r.id: r for r in (await session.execute(select(models.IntelProvider))).scalars()}


async def list_providers(session: AsyncSession) -> ProviderPage:
    rows = await _rows(session)
    dates = await _as_of(session)
    items = [provider_out(s, rows.get(s.id), dates.get(s.id)) for s in PROVIDERS.values()]
    return ProviderPage(items=items, total=len(items), limit=len(items), offset=0)


async def sync_provider(session: AsyncSession, user: models.User, provider_id: str) -> Provider:
    if provider_id not in PROVIDERS:
        raise not_found("intelligence provider")
    actor_id = user.id  # read now: a failed store rolls the session back, which expires every loaded object
    try:
        row = await feed_sync.sync_provider(session, provider_id)
    except (TooSoon, NotAFeed) as e:
        raise conflict(str(e)) from None
    session.add(
        models.AuditLog(
            actor_id=actor_id,
            action="intel.sync",
            target_type="intel_provider",
            target_id=provider_id,
            detail={"indicators": row.indicators, "error": row.last_error},
        )
    )
    await session.commit()
    row = await provider_row(session, provider_id)
    return provider_out(PROVIDERS[provider_id], row, (await _as_of(session)).get(provider_id))


# ---------------------------------------------------------------- IP report


async def _abuseipdb(session: AsyncSession, spec: ProviderSpec, ip: str) -> IpSource:
    base = {"provider_id": spec.id, "provider": spec.name}
    key = _key(spec)
    if not key:
        return IpSource(
            **base,
            state="unconfigured",
            listed=None,
            score=None,
            categories=[],
            detail="Set ABUSEIPDB_API_KEY to enable lookups.",
            as_of=None,
        )
    if is_internal(ip):
        return IpSource(
            **base,
            state="ok",
            listed=None,
            score=None,
            categories=[],
            detail="Internal addresses are never sent to external services.",
            as_of=None,
        )
    L = models.IntelLookup
    cached = (await session.execute(select(L).where(L.provider_id == spec.id, L.ip == ip))).scalar_one_or_none()
    now = datetime.now(UTC)
    if cached is not None and now - cached.fetched_at < timedelta(hours=LOOKUP_CACHE_H):
        return IpSource(
            **base,
            state="ok",
            listed=cached.listed,
            score=cached.score,
            categories=list(cached.categories or []),
            detail=cached.detail,
            as_of=cached.fetched_at,
        )
    try:
        import httpx

        async with httpx.AsyncClient(
            timeout=get_settings().intel_http_timeout_s,
            headers={"User-Agent": USER_AGENT, "Key": key, "Accept": "application/json"},
        ) as c:
            r = await c.get(spec.extra["url"], params={"ipAddress": ip, "maxAgeInDays": spec.extra["max_age_days"]})
            r.raise_for_status()
            d = r.json().get("data") or {}
    except Exception as e:  # noqa: BLE001 - an unavailable lookup is reported, never guessed
        log.warning("AbuseIPDB lookup failed: %s", type(e).__name__)
        detail = "The lookup failed; try again later."
        if cached is not None:
            return IpSource(
                **base,
                state="error",
                listed=cached.listed,
                score=cached.score,
                categories=list(cached.categories or []),
                detail=detail + " Showing the last answer.",
                as_of=cached.fetched_at,
            )
        return IpSource(**base, state="error", listed=None, score=None, categories=[], detail=detail, as_of=None)
    score = float(d.get("abuseConfidenceScore") or 0)
    reports = int(d.get("totalReports") or 0)
    listed = reports > 0
    detail = (
        f"{reports} report{'s' if reports != 1 else ''} in {spec.extra['max_age_days']} days, confidence {score:.0f}%"
    )
    if d.get("usageType"):
        detail += f"; usage type {d['usageType']}"
    cats = ["abuse_reports"] if listed else []
    if cached is None:
        cached = L(provider_id=spec.id, ip=ip)
        session.add(cached)
    cached.listed, cached.score, cached.categories, cached.detail, cached.fetched_at = listed, score, cats, detail, now
    await session.commit()
    return IpSource(**base, state="ok", listed=listed, score=score, categories=cats, detail=detail, as_of=now)


async def ip_report(session: AsyncSession, ip: str) -> IpReport:
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise validation("not an IPv4 or IPv6 address", [{"loc": ["path", "ip"], "msg": "invalid address"}]) from None
    rows = await _rows(session)
    hits = idx.index.lookup(ip)
    sources: list[IpSource] = []
    for spec in PROVIDERS.values():
        if spec.kind == "lookup":
            sources.append(await _abuseipdb(session, spec, ip))
            continue
        row = rows.get(spec.id)
        state = provider_state(spec, row)
        have = row is not None and row.last_success_at is not None
        mine = [h for h in hits if h.provider_id == spec.id]
        as_of = None
        if have:  # D34 / contract v1.14: the list's own date, listed or not; the download time only without one
            as_of = (
                await session.execute(
                    select(func.max(models.Indicator.as_of)).where(models.Indicator.provider_id == spec.id)
                )
            ).scalar_one_or_none() or row.last_success_at  # type: ignore[union-attr]
        detail = None
        if mine:
            detail = "Matches " + ", ".join(sorted({h.value for h in mine}))
            if spec.attribution:
                detail += f". {spec.attribution}"
        elif not have:
            detail = "Not synced yet." if state == "never_synced" else f"Last sync failed: {row.last_error}"  # type: ignore[union-attr]
        sources.append(
            IpSource(
                provider_id=spec.id,
                provider=spec.name,
                state=state,  # type: ignore[arg-type]
                listed=bool(mine) if have else None,
                score=None,
                categories=sorted({c for h in mine for c in h.categories}),
                detail=detail,
                as_of=as_of,
            )
        )
    if any(s.listed and (s.score is None or s.score >= MALICIOUS_SCORE) for s in sources):
        verdict = "malicious"
    elif any(s.listed and s.score is not None and s.score >= SUSPICIOUS_SCORE for s in sources):
        verdict = "suspicious"
    elif any(s.listed is not None for s in sources):
        verdict = "no_match"
    else:
        verdict = "unavailable"

    F, A = models.Flow, models.Alert
    n, first, last = (
        await session.execute(
            select(func.count(), func.min(F.ts), func.max(F.ts)).where(or_(F.src_ip == ip, F.dst_ip == ip))
        )
    ).one()
    alert_where = or_(A.src_ip == ip, A.dst_ip == ip, A.evidence["sources"].contains([ip]))
    n_alerts = (await session.execute(select(func.count()).select_from(A).where(alert_where))).scalar_one()
    alerts = list(
        (await session.execute(select(A).where(alert_where).order_by(A.created_at.desc(), A.id).limit(20)))
        .scalars()
        .unique()
    )
    inc_ids = list(dict.fromkeys(a.incident_id for a in alerts if a.incident_id))
    incidents: list[Any] = []
    if inc_ids:
        from dectovar.titan.views import counts, incident_out

        Inc = models.Incident
        rows_i = list((await session.execute(select(Inc).where(Inc.id.in_(inc_ids)))).scalars().unique())
        c = await counts(session, [r.id for r in rows_i])
        order = {i: k for k, i in enumerate(inc_ids)}
        incidents = [incident_out(r, c[r.id]) for r in sorted(rows_i, key=lambda r: order[r.id])]
    return IpReport(
        ip=ip,
        is_internal=is_internal(ip),
        verdict=verdict,  # type: ignore[arg-type]
        sources=sources,
        activity=IpActivity(flows=int(n), alerts=int(n_alerts), first_seen=first, last_seen=last),
        related_alerts=[alert_out(a) for a in alerts],
        related_incidents=incidents,
    )


# ---------------------------------------------------------------- indicators and matches


def _indicator(r: models.Indicator) -> Indicator:
    return Indicator(
        id=str(r.id),
        value=r.value,
        type=r.type,
        provider_id=r.provider_id,  # type: ignore[arg-type]
        categories=list(r.categories or []),
        first_seen=r.first_seen,
        as_of=r.as_of,
    )


async def list_indicators(
    session: AsyncSession, *, q: str | None, provider_id: str | None, limit: int, offset: int
) -> IndicatorPage:
    Ind = models.Indicator
    stmt = select(Ind)
    if provider_id:
        stmt = stmt.where(Ind.provider_id == provider_id)
    if q:
        q = q.strip()
        conds = [Ind.value.startswith(q, autoescape=True)]
        try:  # an address also finds the networks that contain it
            ipaddress.ip_address(q)
            ids = [h.indicator_id for h in idx.index.lookup(q)]
            if ids:
                conds.append(Ind.id.in_(ids))
        except ValueError:
            pass
        stmt = stmt.where(or_(*conds))
    total = (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    rows = (
        await session.execute(stmt.order_by(Ind.provider_id, Ind.value, Ind.id).limit(limit).offset(offset))
    ).scalars()
    return IndicatorPage(items=[_indicator(r) for r in rows], total=int(total), limit=limit, offset=offset)


async def list_matches(
    session: AsyncSession, *, window: str, origin: str | None, limit: int, offset: int
) -> IntelMatchPage:
    if idx.index.size == 0:
        return IntelMatchPage(items=[], total=0, limit=limit, offset=offset)
    F = models.Flow
    since = window_start(window)
    where = [F.ts >= since] + ([F.origin == origin] if origin else [])
    u = union_all(
        select(F.src_ip.label("ip"), F.ts.label("ts")).where(*where),
        select(F.dst_ip.label("ip"), F.ts.label("ts")).where(*where),
    ).subquery()
    seen = (await session.execute(select(u.c.ip, func.count(), func.max(u.c.ts)).group_by(u.c.ip))).all()
    pairs: list[tuple[str, str, int, datetime]] = []  # (indicator id, ip, flows, last_seen)
    for addr, n, last in seen:
        if is_internal(addr):
            continue
        for h in idx.index.lookup(addr):
            pairs.append((h.indicator_id, addr, int(n), last))
    pairs.sort(key=lambda p: (p[3], p[2], p[1]), reverse=True)
    total = len(pairs)
    page = pairs[offset : offset + limit]
    if not page:
        return IntelMatchPage(items=[], total=total, limit=limit, offset=offset)
    import uuid

    Ind, A = models.Indicator, models.Alert
    inds = {
        str(r.id): r
        for r in (await session.execute(select(Ind).where(Ind.id.in_([uuid.UUID(p[0]) for p in page])))).scalars()
    }
    items = []
    for iid, addr, n, last in page:
        aid = (
            await session.execute(
                select(A.id)
                .where(
                    A.rule_id == "cipher.indicator_match",
                    or_(A.src_ip == addr, A.dst_ip == addr),
                    A.created_at >= since,
                    *([A.origin == origin] if origin else []),
                )
                .order_by(A.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if iid in inds:
            items.append(
                IntelMatch(
                    indicator=_indicator(inds[iid]),
                    ip=addr,
                    flows=n,
                    last_seen=last,
                    alert_id=str(aid) if aid else None,
                )
            )
    return IntelMatchPage(items=items, total=total, limit=limit, offset=offset)

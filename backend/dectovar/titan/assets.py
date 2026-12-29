"""Assets: internal addresses seen in traffic, one per (ip, origin)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core import audit
from dectovar.core.errors import not_found
from dectovar.core.paging import paginate
from dectovar.orchestrator.pipeline import pipeline
from dectovar.schemas import Alert, Asset, AssetDetail, AssetPage, AssetPatch
from dectovar.titan.views import OPEN_ALERT


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


async def asset_stats(session: AsyncSession, rows: list[models.Asset]) -> dict[uuid.UUID, tuple[int, int]]:
    """(open alerts, risk score) per asset: open alerts of the same origin that name its address."""
    if not rows:
        return {}
    A = models.Alert
    ips = {r.ip for r in rows}
    origins = {r.origin for r in rows}
    found = (
        await session.execute(
            select(A.src_ip, A.dst_ip, A.origin, A.risk_score).where(
                A.status.in_(OPEN_ALERT), A.origin.in_(origins), or_(A.src_ip.in_(ips), A.dst_ip.in_(ips))
            )
        )
    ).all()
    agg: dict[tuple[str, str], list[int]] = {}
    for s, d, o, rs in found:
        for ip in {s, d} - {None}:
            v = agg.setdefault((ip, o), [0, 0])
            v[0] += 1
            v[1] = max(v[1], int(rs))
    return {r.id: tuple(agg.get((r.ip, r.origin), [0, 0])) for r in rows}  # type: ignore[misc]


def _out(r: models.Asset, st: tuple[int, int]) -> Asset:
    return Asset(
        id=str(r.id),
        ip=r.ip,
        hostname=r.hostname,
        kind=r.kind,  # type: ignore[arg-type]
        criticality=r.criticality,
        first_seen=r.first_seen,
        last_seen=r.last_seen,  # type: ignore[arg-type]
        open_alerts=st[0],
        risk_score=st[1],
        origin=r.origin,
    )  # type: ignore[arg-type]


async def list_assets(
    session: AsyncSession, *, origin: str | None, kind: str | None, q: str | None, sort: str, limit: int, offset: int
) -> AssetPage:
    M = models.Asset
    stmt: Any = select(M)
    if origin:
        stmt = stmt.where(M.origin == origin)
    if kind:
        stmt = stmt.where(M.kind == kind)
    if q and q.strip():
        p = _like(q.strip())
        stmt = stmt.where(or_(M.ip.ilike(p, escape="\\"), M.hostname.ilike(p, escape="\\")))
    if sort == "risk_score":
        A = models.Alert
        risk = (
            select(func.coalesce(func.max(A.risk_score), 0))
            .where(A.status.in_(OPEN_ALERT), A.origin == M.origin, or_(A.src_ip == M.ip, A.dst_ip == M.ip))
            .correlate(M)
            .scalar_subquery()
        )
        stmt = stmt.order_by(risk.desc(), M.criticality.desc(), M.ip)
    elif sort == "last_seen":
        stmt = stmt.order_by(M.last_seen.desc(), M.ip)
    elif sort == "criticality":
        stmt = stmt.order_by(M.criticality.desc(), M.ip)
    else:
        stmt = stmt.order_by(func.inet(M.ip), M.origin)
    rows, total = await paginate(session, stmt, limit, offset)
    st = await asset_stats(session, rows)
    return AssetPage(items=[_out(r, st[r.id]) for r in rows], total=total, limit=limit, offset=offset)


async def _detail(session: AsyncSession, r: models.Asset) -> AssetDetail:
    A = models.Alert
    st = await asset_stats(session, [r])
    recent = (
        (
            await session.execute(
                select(A)
                .where(A.origin == r.origin, or_(A.src_ip == r.ip, A.dst_ip == r.ip))
                .order_by(A.created_at.desc(), A.id.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    return AssetDetail(**_out(r, st[r.id]).model_dump(), recent_alerts=[Alert.model_validate(a) for a in recent])


async def get_asset(session: AsyncSession, asset_id: uuid.UUID) -> AssetDetail:
    r = await session.get(models.Asset, asset_id)
    if r is None:
        raise not_found("asset")
    return await _detail(session, r)


async def patch_asset(session: AsyncSession, user: models.User, asset_id: uuid.UUID, body: AssetPatch) -> AssetDetail:
    r = await session.get(models.Asset, asset_id, with_for_update=True)
    if r is None:
        raise not_found("asset")
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        if k == "kind" and v is None:
            continue
        if k == "criticality" and v is None:
            continue
        setattr(r, k, v)
    audit.record(
        session,
        "asset.update",
        actor=user,
        target_type="asset",
        target_id=r.id,
        detail={k: v for k, v in changes.items()},
    )
    await session.commit()
    # risk scoring reads criticality from memory
    pipeline.criticality[(r.ip, r.origin)] = r.criticality
    return await _detail(session, r)

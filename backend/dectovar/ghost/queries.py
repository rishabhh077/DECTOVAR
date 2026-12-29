"""Read side of GHOST: flows, auth events, network stats, topology."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, literal_column, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.api.common import BUCKET_SECONDS, window_start
from dectovar.ares.events import is_internal
from dectovar.core.errors import not_found
from dectovar.core.paging import paginate
from dectovar.schemas import (
    SEVERITY_ORDER,
    AuthEvent,
    AuthEventPage,
    ConnStateStat,
    Flow,
    FlowPage,
    NetworkStats,
    PortStat,
    ProtocolStat,
    SeriesPoint,
    Talker,
    Topology,
    TopologyEdge,
    TopologyNode,
)

MAX_NODES = 60
OPEN_ALERT = ("open", "acknowledged", "escalated")


def _flow_filters(
    stmt: Select[Any], window: str | None, origin: str | None, now: datetime | None = None
) -> Select[Any]:
    if window:
        stmt = stmt.where(models.Flow.ts >= window_start(window, now))
    if origin:
        stmt = stmt.where(models.Flow.origin == origin)
    return stmt


async def list_flows(
    session: AsyncSession,
    *,
    window: str,
    origin: str | None,
    run_id: uuid.UUID | None,
    src_ip: str | None,
    dst_ip: str | None,
    ip: str | None,
    dst_port: int | None,
    protocol: str | None,
    conn_state: str | None,
    min_anomaly: float | None,
    limit: int,
    offset: int,
) -> FlowPage:
    F = models.Flow
    stmt = _flow_filters(select(F), window, origin)
    if run_id:
        stmt = stmt.where(F.run_id == run_id)
    if src_ip:
        stmt = stmt.where(F.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(F.dst_ip == dst_ip)
    if ip:
        stmt = stmt.where(or_(F.src_ip == ip, F.dst_ip == ip))
    if dst_port is not None:
        stmt = stmt.where(F.dst_port == dst_port)
    if protocol:
        stmt = stmt.where(F.protocol == protocol)
    if conn_state:
        stmt = stmt.where(F.conn_state == conn_state)
    if min_anomaly is not None:
        stmt = stmt.where(F.anomaly_score >= min_anomaly)
    stmt = stmt.order_by(F.ts.desc(), F.id)
    rows, total = await paginate(session, stmt, limit, offset)
    return FlowPage(items=[Flow.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


async def get_flow(session: AsyncSession, flow_id: uuid.UUID) -> Flow:
    row = await session.get(models.Flow, flow_id)
    if row is None:
        raise not_found("flow")
    return Flow.model_validate(row)


async def list_auth_events(
    session: AsyncSession,
    *,
    window: str,
    origin: str | None,
    src_ip: str | None,
    dst_ip: str | None,
    outcome: str | None,
    limit: int,
    offset: int,
) -> AuthEventPage:
    A = models.AuthEvent
    stmt = select(A).where(A.ts >= window_start(window))
    if origin:
        stmt = stmt.where(A.origin == origin)
    if src_ip:
        stmt = stmt.where(A.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(A.dst_ip == dst_ip)
    if outcome:
        stmt = stmt.where(A.outcome == outcome)
    stmt = stmt.order_by(A.ts.desc(), A.id)
    rows, total = await paginate(session, stmt, limit, offset)
    return AuthEventPage(items=[AuthEvent.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


# ---------------------------------------------------------------------- statistics


def bucket_expr(col: Any, seconds: int) -> Any:
    epoch = func.extract("epoch", col)
    return func.to_timestamp(func.floor(epoch / seconds) * seconds)


def series_points(window: str, now: datetime | None = None) -> list[datetime]:
    now = now or datetime.now(UTC)
    b = BUCKET_SECONDS[window]
    start = window_start(window, now)
    first = datetime.fromtimestamp((int(start.timestamp()) // b) * b, UTC)
    out = []
    t = first
    while t <= now:
        out.append(t)
        t += timedelta(seconds=b)
    return out


def series_slot(bucket: datetime, points: list[datetime]) -> datetime:
    """The series point a bucket counts in. Ingest accepts times up to 5 minutes ahead and totals count them, so a
    bucket after the last point counts in the last point: the series always sums to the total (D32). One before
    the first point counts in the first, as a guard: callers read the clock once, so it should not happen (D35)."""
    return max(points[0], min(bucket.astimezone(UTC), points[-1]))


async def network_stats(
    session: AsyncSession, window: str, origin: str | None, now: datetime | None = None
) -> NetworkStats:
    F = models.Flow
    now = now or datetime.now(UTC)  # D35: one clock reading for the filter and the series
    base = _flow_filters(select(), window, origin, now).select_from(F)

    tot = (
        await session.execute(
            base.add_columns(
                func.count(),
                func.coalesce(func.sum(F.bytes_in + F.bytes_out), 0),
                func.coalesce(func.sum(F.packets_in + F.packets_out), 0),
                func.count(func.distinct(F.src_ip)),
                func.count(func.distinct(F.dst_ip)),
            )
        )
    ).one()

    b = BUCKET_SECONDS[window]
    bk = bucket_expr(F.ts, b).label("bk")
    srows = (
        await session.execute(
            base.add_columns(
                bk, func.count(), func.coalesce(func.sum(F.bytes_in), 0), func.coalesce(func.sum(F.bytes_out), 0)
            ).group_by(literal_column("bk"))
        )
    ).all()
    points = series_points(window, now)
    by_bucket: dict[datetime, list[int]] = {t: [0, 0, 0] for t in points}
    for t, n, b_in, b_out in srows:
        acc = by_bucket[series_slot(t, points)]
        acc[0] += int(n)
        acc[1] += int(b_in)
        acc[2] += int(b_out)
    series = [SeriesPoint(ts=t, flows=v[0], bytes_in=v[1], bytes_out=v[2]) for t, v in by_bucket.items()]

    prot = (
        await session.execute(
            base.add_columns(F.protocol, func.count(), func.coalesce(func.sum(F.bytes_in + F.bytes_out), 0))
            .group_by(F.protocol)
            .order_by(func.count().desc())
        )
    ).all()
    ports = (
        await session.execute(
            base.add_columns(F.dst_port, func.max(F.service), func.count())
            .where(F.dst_port.is_not(None))
            .group_by(F.dst_port)
            .order_by(func.count().desc(), F.dst_port)
            .limit(10)
        )
    ).all()
    talkers = (
        await session.execute(
            base.add_columns(F.src_ip, func.count(), func.coalesce(func.sum(F.bytes_in + F.bytes_out), 0))
            .group_by(F.src_ip)
            .order_by(func.sum(F.bytes_in + F.bytes_out).desc(), F.src_ip)
            .limit(10)
        )
    ).all()
    states = (
        await session.execute(
            base.add_columns(F.conn_state, func.count()).group_by(F.conn_state).order_by(func.count().desc())
        )
    ).all()
    return NetworkStats(
        window=window,
        flows=int(tot[0]),
        bytes=int(tot[1]),
        packets=int(tot[2]),
        unique_sources=int(tot[3]),
        unique_destinations=int(tot[4]),
        series=series,
        protocols=[ProtocolStat(protocol=p, flows=int(n), bytes=int(by)) for p, n, by in prot],
        top_ports=[PortStat(port=int(p), service=s, flows=int(n)) for p, s, n in ports],
        top_talkers=[Talker(ip=ip, is_internal=is_internal(ip), flows=int(n), bytes=int(by)) for ip, n, by in talkers],
        conn_states=[ConnStateStat(state=s, flows=int(n)) for s, n in states],
    )


async def topology(session: AsyncSession, window: str, origin: str | None) -> Topology:
    F = models.Flow
    base = _flow_filters(select(), window, origin).select_from(F)
    edges_raw = (
        await session.execute(
            base.add_columns(
                F.src_ip,
                F.dst_ip,
                func.count(),
                func.coalesce(func.sum(F.bytes_in + F.bytes_out), 0),
                func.array_agg(func.distinct(F.protocol)),
            ).group_by(F.src_ip, F.dst_ip)
        )
    ).all()

    # alerts per address and per pair, for risk and edge severity
    A = models.Alert
    astmt = select(A.src_ip, A.dst_ip, A.severity, A.risk_score).where(
        A.status.in_(OPEN_ALERT), A.last_seen >= window_start(window)
    )
    if origin:
        astmt = astmt.where(A.origin == origin)
    alerts = (await session.execute(astmt)).all()
    open_alerts: dict[str, int] = defaultdict(int)
    risk: dict[str, int] = defaultdict(int)
    pair_sev: dict[tuple[str, str], str] = {}
    for src, dst, sev, rs in alerts:
        for ip in {src, dst} - {None}:
            open_alerts[ip] += 1
            risk[ip] = max(risk[ip], int(rs))
        if src and dst:
            cur = pair_sev.get((src, dst))
            if cur is None or SEVERITY_ORDER[sev] > SEVERITY_ORDER[cur]:
                pair_sev[(src, dst)] = sev

    node_flows: dict[str, int] = defaultdict(int)
    node_bytes: dict[str, int] = defaultdict(int)
    for src, dst, n, by, _ in edges_raw:
        for ip in (src, dst):
            node_flows[ip] += int(n)
            node_bytes[ip] += int(by)

    ranked = sorted(node_bytes, key=lambda ip: (-risk.get(ip, 0), -node_bytes[ip], ip))
    keep = set(ranked[: MAX_NODES - 2]) if len(ranked) > MAX_NODES else set(ranked)
    truncated = len(ranked) > len(keep)

    assets: dict[str, tuple[str, str | None]] = {}
    if keep:
        astm = select(models.Asset.ip, models.Asset.id, models.Asset.hostname).where(models.Asset.ip.in_(keep))
        if origin:
            astm = astm.where(models.Asset.origin == origin)
        for ip, aid, host in (await session.execute(astm)).all():
            assets.setdefault(ip, (str(aid), host))

    def node_id(ip: str) -> str:
        if ip in keep:
            return f"ip:{ip}"
        return "agg:internal" if is_internal(ip) else "agg:external"

    nodes: dict[str, TopologyNode] = {}
    for ip in keep:
        aid, host = assets.get(ip, (None, None))
        nodes[f"ip:{ip}"] = TopologyNode(
            id=f"ip:{ip}",
            ip=ip,
            label=host,
            kind="internal" if is_internal(ip) else "external",
            asset_id=aid,
            flows=node_flows[ip],
            bytes=node_bytes[ip],
            open_alerts=open_alerts.get(ip, 0),
            risk_score=risk.get(ip, 0),
        )
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for src, dst, n, by, protos in edges_raw:
        a, b = node_id(src), node_id(dst)
        for nid, ip in ((a, src), (b, dst)):
            if nid.startswith("agg:") and nid not in nodes:
                internal = nid == "agg:internal"
                nodes[nid] = TopologyNode(
                    id=nid,
                    ip="",
                    label="Other internal hosts" if internal else "Other external hosts",
                    kind="aggregate",
                    asset_id=None,
                    flows=0,
                    bytes=0,
                    open_alerts=0,
                    risk_score=0,
                )
            if nid.startswith("agg:"):
                agg = nodes[nid]
                agg.flows += int(n)
                agg.bytes += int(by)
                agg.open_alerts += open_alerts.get(ip, 0)
                agg.risk_score = max(agg.risk_score, risk.get(ip, 0))
        e = edges.setdefault((a, b), {"flows": 0, "bytes": 0, "protocols": set(), "sev": None})
        e["flows"] += int(n)
        e["bytes"] += int(by)
        e["protocols"].update(p for p in protos if p)
        sev = pair_sev.get((src, dst))
        if sev and (e["sev"] is None or SEVERITY_ORDER[sev] > SEVERITY_ORDER[e["sev"]]):
            e["sev"] = sev
    out_edges = [
        TopologyEdge(
            id=f"{a}->{b}",
            source=a,
            target=b,
            flows=e["flows"],
            bytes=e["bytes"],
            protocols=sorted(e["protocols"]),
            max_severity=e["sev"],
        )
        for (a, b), e in sorted(edges.items(), key=lambda kv: -kv[1]["bytes"])
    ]
    return Topology(
        nodes=sorted(nodes.values(), key=lambda n: (-n.risk_score, -n.bytes, n.id)),
        edges=out_edges,
        truncated=truncated,
    )

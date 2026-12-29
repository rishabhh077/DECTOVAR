"""The live pipeline. Sensor, simulation and replay events all enter through `Pipeline.process`.

    validate → persist events and assets → ARES / PHANTOM / CIPHER → dedupe and score → persist alerts
    → correlate into incidents → commit → notify WebSocket clients

Batches are processed one at a time under a lock, sorted by event time (flows before authentication
events on ties), so the engine sees the same order as `offline.evaluate`. Nothing here waits on a
WebSocket client or on an external service: notifications are queued, and intelligence matching uses
the local indicator set.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.ares.engine import Candidate, Engine
from dectovar.ares.events import Event, is_internal
from dectovar.ares.rules import RuleSettings, merge_settings
from dectovar.orchestrator.core import CLOSED_STATUSES, AlertState, Deduper, Lookups

log = logging.getLogger("dectovar.pipeline")

_KIND_ORDER = {"flow": 0, "auth": 1}


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


class EventRate:
    """Events per second by origin over the last minute (wall clock)."""

    def __init__(self, seconds: int = 60) -> None:
        self.seconds = seconds
        self.buckets: deque[tuple[int, dict[str, int], int]] = deque()

    def add(self, origin: str, n: int, nbytes: int = 0) -> None:
        sec = int(time.time())
        if not self.buckets or self.buckets[-1][0] != sec:
            self.buckets.append((sec, {}, 0))
        s, counts, b = self.buckets[-1]
        counts[origin] = counts.get(origin, 0) + n
        self.buckets[-1] = (s, counts, b + nbytes)
        self._trim(sec)

    def _trim(self, sec: int) -> None:
        while self.buckets and self.buckets[0][0] <= sec - self.seconds:
            self.buckets.popleft()

    def rate(self, window_s: int = 10) -> tuple[float, float]:
        sec = int(time.time())
        self._trim(sec)
        ev = sum(sum(c.values()) for s, c, _ in self.buckets if s > sec - window_s)
        by = sum(b for s, _, b in self.buckets if s > sec - window_s)
        return ev / window_s, by / window_s


@dataclass
class BatchResult:
    accepted: int
    created: list[AlertState] = field(default_factory=list)
    updated: list[AlertState] = field(default_factory=list)
    flow_rows: list[dict[str, Any]] = field(default_factory=list)


Scorer = Callable[[list[dict[str, Any]]], list[tuple[float, list[dict[str, Any]], bool] | None]]
IntelMatcher = Callable[[Event], Candidate | None]
Correlator = Callable[[AsyncSession, list[AlertState], list[AlertState]], Awaitable[list[Any]]]
Notifier = Callable[[BatchResult, list[Any]], None]


class Pipeline:
    def __init__(self) -> None:
        self.engine = Engine()
        self.criticality: dict[tuple[str, str], int] = {}
        self.intel_listed: Callable[[str], bool] = lambda ip: False
        self.dedupe = Deduper(Lookups(asset_criticality=self._crit, intel_listed=lambda ip: self.intel_listed(ip)))
        self.lock = asyncio.Lock()
        self.rate = EventRate()
        self.scorer: Scorer | None = None  # PHANTOM
        self.intel_matcher: IntelMatcher | None = None  # CIPHER
        self.correlator: Correlator | None = None  # TITAN
        self.notifier: Notifier | None = None  # WebSocket
        self.on_alerts: list[Callable[[list[AlertState]], None]] = []  # e.g. run counters
        self.events_total = 0

    def reset(self) -> None:
        """Forget all in-memory engine and dedupe state (tests, and after a database reset)."""
        self.engine = Engine(self.engine.settings)
        self.dedupe.active.clear()
        self.criticality.clear()

    async def _undo_batch(self, db: AsyncSession, events: list[Event], result: BatchResult) -> None:
        """After a failed write: memory must hold only what the database holds.

        The batch's events are removed from the rule windows (stored events keep counting), so evidence never
        cites an unstored event and a resend is not counted twice. Alerts the batch created are forgotten;
        alerts it updated are reloaded from their stored rows.
        """
        with contextlib.suppress(Exception):
            await db.rollback()
        by_ctx: dict[str, set[str]] = {}
        for e in events:
            by_ctx.setdefault(e.context, set()).add(e.id)
        for ctx, ids in by_ctx.items():
            self.engine.forget_events(ctx, ids)
        for a in (*result.created, *result.updated):
            if self.dedupe.active.get(a.dedupe_key) is a:
                del self.dedupe.active[a.dedupe_key]
        if result.updated:
            try:
                ids = [uuid.UUID(a.id) for a in result.updated]
                rows = (await db.execute(select(models.Alert).where(models.Alert.id.in_(ids)))).scalars().all()
                for r in rows:
                    if r.status not in ("resolved", "false_positive"):
                        st = state_from_row(r)
                        self.dedupe.active[st.dedupe_key] = st
                await db.rollback()
            except Exception:  # noqa: BLE001 - the database is unavailable: the next activity creates new alerts
                log.exception("could not reload alerts after a failed batch")

    def _crit(self, ip: str, origin: str) -> int | None:
        return self.criticality.get((ip, origin))

    # ------------------------------------------------------------------ state

    async def load(self, db: AsyncSession) -> None:
        """Rule configuration from the database, open alerts into the deduplicator, asset criticality."""
        await self.reload_rules(db)
        rows = (
            (
                await db.execute(
                    select(models.Alert)
                    .where(models.Alert.status.not_in(tuple(CLOSED_STATUSES)))
                    .order_by(models.Alert.last_seen.desc())
                    .limit(20_000)
                )
            )
            .scalars()
            .all()
        )
        for a in reversed(rows):
            st = state_from_row(a)
            self.dedupe.active[a.dedupe_key] = st
        crit = (await db.execute(select(models.Asset.ip, models.Asset.origin, models.Asset.criticality))).all()
        self.criticality = {(ip, o): c for ip, o, c in crit}

    async def reload_rules(self, db: AsyncSession) -> None:
        rows = (await db.execute(select(models.RuleConfig))).scalars().all()
        overrides = {
            r.id: {"enabled": r.enabled, "severity": r.severity, "params": r.params, "allowlist": r.allowlist}
            for r in rows
        }
        self.engine.settings = merge_settings(overrides)

    def configure(self, rule_id: str, settings: RuleSettings) -> None:
        self.engine.configure(rule_id, settings)

    def drop_context(self, context: str) -> None:
        self.engine.drop_context(context)
        self.dedupe.drop_context(context)

    # ------------------------------------------------------------------ main entry

    async def process(
        self,
        db: AsyncSession,
        flows: list[dict[str, Any]],
        auth_events: list[dict[str, Any]],
        *,
        origin: str,
        run_id: uuid.UUID | None = None,
        sensor_id: uuid.UUID | None = None,
        received_at: datetime | None = None,
    ) -> BatchResult:
        """`flows` and `auth_events` are validated FlowIn/AuthIn dicts with timezone-aware `ts`."""
        recv = received_at or datetime.now(UTC)
        recv_ts = recv.timestamp()
        rid = str(run_id) if run_id else None
        sid = str(sensor_id) if sensor_id else None

        flow_rows: list[dict[str, Any]] = []
        for f in flows:
            flow_rows.append(
                {
                    **f,
                    "id": uuid.uuid4(),
                    "origin": origin,
                    "run_id": run_id,
                    "sensor_id": sensor_id,
                    "received_at": recv,
                    "anomaly_score": None,
                }
            )
        auth_rows = [
            {**a, "id": uuid.uuid4(), "origin": origin, "run_id": run_id, "sensor_id": sensor_id, "received_at": recv}
            for a in auth_events
        ]

        async with self.lock:
            phantom_out = self.scorer(flow_rows) if (self.scorer and flow_rows) else None
            events: list[Event] = []
            for i, r in enumerate(flow_rows):
                if phantom_out is not None and phantom_out[i] is not None:
                    r["anomaly_score"] = round(phantom_out[i][0], 6)
                events.append(_flow_event(r, origin, rid, sid, recv_ts))
            events.extend(_auth_event(r, origin, rid, sid, recv_ts) for r in auth_rows)
            events.sort(key=lambda e: (e.ts, _KIND_ORDER[e.kind]))
            phantom_by_id = (
                {str(flow_rows[i]["id"]): p for i, p in enumerate(phantom_out) if p is not None} if phantom_out else {}
            )

            result = BatchResult(accepted=len(flow_rows) + len(auth_rows), flow_rows=flow_rows)
            created: dict[str, AlertState] = {}
            updated: dict[str, AlertState] = {}
            for ev in events:
                cands = self.engine.process(ev)
                if ev.kind == "flow":
                    if self.intel_matcher is not None:
                        c = self.intel_matcher(ev)
                        if c is not None:
                            cands.append(c)
                    p = phantom_by_id.get(ev.id)
                    ps = self.engine.settings.get("phantom.flow_anomaly")
                    if (
                        p is not None
                        and p[2]
                        and ps is not None
                        and ps.enabled
                        and p[0] >= ps.params.get("min_score", 0.0)
                        and not ps.allowed(ev.src_ip)
                    ):
                        cands.append(phantom_candidate(ev, p, self.engine.settings))
                for c in cands:
                    res = self.dedupe.apply(c)
                    if res is None:
                        continue
                    kind, st = res
                    if kind == "create":
                        created[st.id] = st
                    elif st.id not in created:
                        updated[st.id] = st
            result.created = list(created.values())
            result.updated = list(updated.values())

            # D8: engine and dedupe state already reflect this batch; if persisting fails, _undo_batch puts
            # memory back in line with the database.
            try:
                if flow_rows:
                    await db.execute(insert(models.Flow), flow_rows)
                if auth_rows:
                    await db.execute(insert(models.AuthEvent), auth_rows)
                await _upsert_assets(db, flow_rows, auth_rows, origin, self.criticality)
                if result.created:
                    await db.execute(insert(models.Alert), [row_from_state(a) for a in result.created])
                for a in result.updated:
                    await db.execute(
                        update(models.Alert).where(models.Alert.id == uuid.UUID(a.id)).values(**update_values(a))
                    )
                for a in (*result.created, *result.updated):
                    a.dirty = False
                incidents: list[Any] = []
                if self.correlator is not None and (result.created or result.updated):
                    incidents = await self.correlator(db, result.created, result.updated)
                await db.commit()
            except BaseException:
                await self._undo_batch(db, events, result)
                raise

        nbytes = sum(int(r["bytes_in"]) + int(r["bytes_out"]) for r in flow_rows)
        self.rate.add(origin, result.accepted, nbytes)
        self.events_total += result.accepted
        for cb in self.on_alerts:
            cb(result.created)
        if self.notifier is not None:
            try:
                self.notifier(result, incidents)
            except Exception:  # noqa: BLE001 - notification is best effort; the data is committed
                log.exception("notifier failed")
        return result


# ---------------------------------------------------------------------- helpers


def _flow_event(r: dict[str, Any], origin: str, rid: str | None, sid: str | None, recv: float) -> Event:
    return Event(
        kind="flow",
        id=str(r["id"]),
        ts=r["ts"].timestamp(),
        src_ip=r["src_ip"],
        dst_ip=r["dst_ip"],
        dst_port=r["dst_port"],
        origin=origin,
        run_id=rid,
        sensor_id=sid,
        received_at=recv,
        src_port=r["src_port"],
        protocol=r["protocol"],
        service=r.get("service"),
        duration_ms=float(r["duration_ms"]),
        bytes_out=int(r["bytes_out"]),
        bytes_in=int(r["bytes_in"]),
        packets_out=int(r["packets_out"]),
        packets_in=int(r["packets_in"]),
        conn_state=r["conn_state"],
    )


def _auth_event(r: dict[str, Any], origin: str, rid: str | None, sid: str | None, recv: float) -> Event:
    return Event(
        kind="auth",
        id=str(r["id"]),
        ts=r["ts"].timestamp(),
        src_ip=r["src_ip"],
        dst_ip=r["dst_ip"],
        dst_port=r["dst_port"],
        origin=origin,
        run_id=rid,
        sensor_id=sid,
        received_at=recv,
        service=r["service"],
        username=r.get("username"),
        outcome=r["outcome"],
    )


def phantom_candidate(
    ev: Event, p: tuple[float, list[dict[str, Any]], bool], settings: dict[str, RuleSettings]
) -> Candidate:
    from dectovar.ares.engine import confidence_for, obs

    score, features, _ = p
    s = settings["phantom.flow_anomaly"]
    thr = float(features[0].get("threshold", 0.0)) if features else 0.0
    top = sorted(features, key=lambda f: -abs(f["contribution"]))[:3]
    names = ", ".join(f["name"] for f in top)
    ratio = score / thr if thr else 1.0
    return Candidate(
        rule_id="phantom.flow_anomaly",
        module="phantom",
        severity=s.severity,
        crossing=True,
        context=ev.context,
        origin=ev.origin,
        run_id=ev.run_id,
        src_ip=ev.src_ip,
        dst_ip=ev.dst_ip,
        dst_port=ev.dst_port,
        first_seen=ev.ts,
        last_seen=ev.ts,
        event_count=1,
        title=f"Unusual flow from {ev.src_ip} to {ev.dst_ip}",
        description=f"The behavioural model scored this flow {score:.3f} (threshold {thr:.3f}). "
        f"Furthest from the normal median (a distance, not the model's reasoning): {names}.",
        summary=f"Anomaly score {score:.3f} above the model threshold {thr:.3f}.",
        observations=[obs("anomaly_score", "Anomaly score", round(score, 4), round(thr, 4), None)],
        ratio=ratio,
        confidence=confidence_for(ratio, base=0.5),
        sample_flow_ids=[ev.id],
        sample_auth_event_ids=[],
        trigger_id=ev.id,
        trigger_received_at=ev.received_at,
        trigger_ts=ev.ts,
        dedupe_key=f"phantom.flow_anomaly|{ev.context}|{ev.src_ip}|{ev.dst_ip}",
        extra={"features": [{k: f[k] for k in ("name", "value", "baseline_median", "contribution")} for f in features]},
    )


async def _upsert_assets(
    db: AsyncSession,
    flows: list[dict[str, Any]],
    auths: list[dict[str, Any]],
    origin: str,
    crit: dict[tuple[str, str], int],
) -> None:
    seen: dict[str, tuple[datetime, datetime]] = {}
    for r in (*flows, *auths):
        t = r["ts"]
        for ip in (r["src_ip"], r["dst_ip"]):
            if is_internal(ip):
                lo, hi = seen.get(ip, (t, t))
                seen[ip] = (min(lo, t), max(hi, t))
    if not seen:
        return
    rows = [
        {
            "id": uuid.uuid4(),
            "ip": ip,
            "origin": origin,
            "first_seen": lo,
            "last_seen": hi,
            "kind": "unknown",
            "criticality": 3,
        }
        for ip, (lo, hi) in sorted(seen.items())
    ]
    stmt = pg_insert(models.Asset).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_assets_ip_origin",
        set_={
            "first_seen": func.least(models.Asset.first_seen, stmt.excluded.first_seen),
            "last_seen": func.greatest(models.Asset.last_seen, stmt.excluded.last_seen),
        },
    )
    await db.execute(stmt)
    for ip in seen:
        crit.setdefault((ip, origin), 3)


def row_from_state(a: AlertState) -> dict[str, Any]:
    return {
        "id": uuid.UUID(a.id),
        "rule_id": a.rule_id,
        "module": a.module,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "risk_score": a.risk_score,
        "confidence": a.confidence,
        "status": a.status,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "dst_port": a.dst_port,
        "first_seen": _dt(a.first_seen),
        "last_seen": _dt(a.last_seen),
        "created_at": _dt(a.created_at),
        "updated_at": _dt(a.created_at),
        "event_count": a.event_count,
        "detection_latency_ms": a.detection_latency_ms,
        "mitre": a.mitre,
        "incident_id": uuid.UUID(a.incident_id) if a.incident_id else None,
        "origin": a.origin,
        "run_id": uuid.UUID(a.run_id) if a.run_id else None,
        "dedupe_key": a.dedupe_key,
        "evidence": a.evidence,
        "recommendations": a.recommendations,
    }


def update_values(a: AlertState) -> dict[str, Any]:
    return {
        "description": a.description,
        "risk_score": a.risk_score,
        "confidence": a.confidence,
        "first_seen": _dt(a.first_seen),
        "last_seen": _dt(a.last_seen),
        "event_count": a.event_count,
        "evidence": a.evidence,
        "updated_at": datetime.now(UTC),
    }


def state_from_row(a: models.Alert) -> AlertState:
    ev = a.evidence or {}
    ratio = 1.0
    for o in ev.get("observations", []):
        if (
            isinstance(o.get("observed"), (int, float))
            and isinstance(o.get("threshold"), (int, float))
            and o["threshold"]
        ):
            ratio = o["observed"] / o["threshold"]
            break
    context = f"run:{a.run_id}" if a.run_id else (a.dedupe_key.split("|")[1] if "|" in a.dedupe_key else "")
    return AlertState(
        id=str(a.id),
        rule_id=a.rule_id,
        module=a.module,
        title=a.title,
        description=a.description,
        severity=a.severity,
        risk_score=a.risk_score,
        confidence=a.confidence,
        status=a.status,
        src_ip=a.src_ip,
        dst_ip=a.dst_ip,
        dst_port=a.dst_port,
        first_seen=a.first_seen.timestamp(),
        last_seen=a.last_seen.timestamp(),
        created_at=a.created_at.timestamp(),
        event_count=a.event_count,
        detection_latency_ms=a.detection_latency_ms,
        mitre=a.mitre,
        origin=a.origin,
        run_id=str(a.run_id) if a.run_id else None,
        context=context,
        dedupe_key=a.dedupe_key,
        evidence=ev,
        recommendations=a.recommendations or [],
        peak_ratio=ratio,
        incident_id=str(a.incident_id) if a.incident_id else None,
        dirty=False,
    )


pipeline = Pipeline()

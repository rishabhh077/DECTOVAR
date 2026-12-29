"""ARES: the rule engine. Pure Python, no I/O, event time, bounded memory.

Windows are anchored at the newest event time seen for each key, so a replay at 20x gives the
same results as at 1x, and an event that arrives late still counts if it falls inside the window
of the newest event. State is kept per *context* (a run, or a live sensor) and never mixes them.

Memory is bounded three ways: keys idle for longer than their window plus the quiet period are
evicted; each rule keeps at most `max_keys` keys per context (least recently used goes first, so a
spoofed-source flood cannot grow the table); each key keeps at most `max_entries` window entries.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from dectovar.ares.events import Event, is_internal
from dectovar.ares.rules import (
    AUTH_PORTS,
    QUIET_PERIOD_S,
    RULES,
    SUSPICIOUS_PORTS,
    RuleSettings,
    default_settings,
)

PROBE_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "OTH"})
SESSION_STATES = frozenset({"SF", "RSTO", "RSTR"})
ESTABLISHED_STATES = frozenset({"SF", "RSTO", "RSTR", "OTH"})
SAMPLE_IDS = 50


@dataclass
class Candidate:
    """A detection before deduplication. `crossing` is True when the threshold is met by this event."""

    rule_id: str
    module: str
    severity: str
    crossing: bool
    context: str
    origin: str
    run_id: str | None
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    first_seen: float
    last_seen: float
    event_count: int
    title: str
    description: str
    summary: str
    observations: list[dict[str, Any]]
    ratio: float  # observed / threshold of the main measure, for scoring
    confidence: float
    sample_flow_ids: list[str]
    sample_auth_event_ids: list[str]
    trigger_id: str
    trigger_received_at: float
    trigger_ts: float
    dedupe_key: str
    extra: dict[str, Any] = field(default_factory=dict)


def obs(
    key: str,
    label: str,
    observed: float | str,
    threshold: float | str | None,
    unit: str | None,
    comparison: str | None = "at_least",
) -> dict[str, Any]:
    """`comparison` says which way the threshold works: the rule fires when observed is at least, or at most, it."""
    return {
        "key": key,
        "label": label,
        "observed": observed,
        "threshold": threshold,
        "unit": unit,
        "comparison": comparison if threshold is not None else None,
    }


def confidence_for(ratio: float, base: float = 0.6) -> float:
    return round(min(0.97, base + 0.35 * min(1.0, max(0.0, ratio - 1.0) / 4.0)), 3)


class Win:
    """Event-time window for one key: entries sorted by time, with running aggregates."""

    __slots__ = ("entries", "latest", "counter", "total", "total2", "armed_until")

    def __init__(self) -> None:
        self.entries: deque[tuple[float, Any, str, float, float, str]] = deque()
        self.latest = float("-inf")
        self.counter: dict[Any, int] = {}
        self.total = 0.0
        self.total2 = 0.0
        self.armed_until = float("-inf")

    def add(
        self,
        ts: float,
        value: Any,
        eid: str,
        window: float,
        cap: int,
        w1: float = 1.0,
        w2: float = 0.0,
        kind: str = "flow",
    ) -> None:
        e = (ts, value, eid, w1, w2, kind)
        ent = self.entries
        if not ent or ts >= ent[-1][0]:
            ent.append(e)
        else:  # late event: insert in order (late events are usually close to the end)
            i = len(ent) - 1
            while i >= 0 and ent[i][0] > ts:
                i -= 1
            ent.insert(i + 1, e)
        if value is not None:
            self.counter[value] = self.counter.get(value, 0) + 1
        self.total += w1
        self.total2 += w2
        if ts > self.latest:
            self.latest = ts
        cutoff = self.latest - window
        while ent and (ent[0][0] < cutoff or len(ent) > cap):
            self._pop()

    def _pop(self) -> None:
        ts, value, _, w1, w2, _ = self.entries.popleft()
        if value is not None:
            n = self.counter[value] - 1
            if n:
                self.counter[value] = n
            else:
                del self.counter[value]
        self.total -= w1
        self.total2 -= w2

    def forget(self, ids: set[str]) -> bool:
        """Remove the entries of these event ids and recompute the aggregates. True when anything changed."""
        if not any(e[2] in ids for e in self.entries):
            return False
        kept = [e for e in self.entries if e[2] not in ids]
        self.entries = deque(kept)
        self.counter = {}
        self.total = self.total2 = 0.0
        for _, value, _, w1, w2, _ in kept:
            if value is not None:
                self.counter[value] = self.counter.get(value, 0) + 1
            self.total += w1
            self.total2 += w2
        self.latest = kept[-1][0] if kept else float("-inf")
        # the crossing may have come from the removed events: let the next event decide afresh
        self.armed_until = float("-inf")
        return True

    @property
    def distinct(self) -> int:
        return len(self.counter)

    @property
    def count(self) -> int:
        return len(self.entries)

    @property
    def first(self) -> float:
        return self.entries[0][0] if self.entries else self.latest

    def ids(self, kind: str) -> list[str]:
        out: list[str] = []
        for e in reversed(self.entries):
            if e[5] == kind:
                out.append(e[2])
                if len(out) >= SAMPLE_IDS:
                    break
        out.reverse()
        return out


class Ctx:
    __slots__ = ("keys", "crossed", "auth_seen", "auth_seen_dst", "watermark", "since_sweep")

    def __init__(self) -> None:
        self.keys: dict[str, OrderedDict[Any, Win]] = {}
        self.crossed: OrderedDict[str, float] = OrderedDict()
        self.auth_seen: OrderedDict[tuple[str, str], float] = OrderedDict()
        self.auth_seen_dst: OrderedDict[str, float] = OrderedDict()
        self.watermark = float("-inf")
        self.since_sweep = 0


def _touch(od: OrderedDict[Any, float], key: Any, ts: float, cap: int) -> None:
    prev = od.get(key)
    od[key] = ts if prev is None else max(prev, ts)
    od.move_to_end(key)
    while len(od) > cap:
        od.popitem(last=False)


DISTRIBUTED_RULES = frozenset({"ares.brute_force.auth", "ares.brute_force.flow"})


class Engine:
    def __init__(
        self,
        settings: dict[str, RuleSettings] | None = None,
        *,
        max_contexts: int = 256,
        max_keys: int = 50_000,
        max_entries: int = 20_000,
        sweep_every: int = 2048,
    ) -> None:
        self.settings = settings or default_settings()
        self.max_contexts = max_contexts
        self.max_keys = max_keys
        self.max_entries = max_entries
        self.sweep_every = sweep_every
        self._ctxs: OrderedDict[str, Ctx] = OrderedDict()

    # ------------------------------------------------------------------ configuration

    def configure(self, rule_id: str, settings: RuleSettings) -> None:
        self.settings[rule_id] = settings

    def drop_context(self, context: str) -> None:
        self._ctxs.pop(context, None)

    def forget_events(self, context: str, ids: set[str]) -> int:
        """Undo events that were processed but never stored (a failed batch). Returns windows changed."""
        ctx = self._ctxs.get(context)
        if ctx is None or not ids:
            return 0
        changed = 0
        for od in ctx.keys.values():
            for w in od.values():
                changed += w.forget(ids)
        return changed

    def stats(self) -> dict[str, int]:
        keys = sum(len(od) for c in self._ctxs.values() for od in c.keys.values())
        return {"contexts": len(self._ctxs), "keys": keys}

    # ------------------------------------------------------------------ state

    def _ctx(self, name: str) -> Ctx:
        c = self._ctxs.get(name)
        if c is None:
            c = Ctx()
            self._ctxs[name] = c
            while len(self._ctxs) > self.max_contexts:
                self._ctxs.popitem(last=False)
        else:
            self._ctxs.move_to_end(name)
        return c

    def _win(self, ctx: Ctx, rule: str, key: Any) -> Win:
        od = ctx.keys.get(rule)
        if od is None:
            od = ctx.keys[rule] = OrderedDict()
        w = od.get(key)
        if w is None:
            w = od[key] = Win()
            while len(od) > self.max_keys:
                od.popitem(last=False)
        else:
            od.move_to_end(key)
        return w

    def _peek(self, ctx: Ctx, rule: str, key: Any) -> Win | None:
        od = ctx.keys.get(rule)
        return od.get(key) if od is not None else None

    def _horizon(self, rule: str) -> float:
        p = self.settings[RULES_FOR_STATE.get(rule, rule)].params
        w = max(p.get("window_s", 0.0), p.get("distributed_window_s", 0.0))
        return w + QUIET_PERIOD_S

    def _sweep(self, ctx: Ctx) -> None:
        wm = ctx.watermark
        for rule, od in ctx.keys.items():
            horizon = self._horizon(rule)
            while od:
                k, w = next(iter(od.items()))
                if w.latest >= wm - horizon:
                    break
                od.popitem(last=False)
        lookback = self.settings["ares.brute_force.success"].params["lookback_s"]
        for od2, h in ((ctx.crossed, lookback), (ctx.auth_seen, 3600.0), (ctx.auth_seen_dst, 3600.0)):
            while od2:
                k2, t = next(iter(od2.items()))
                if t >= wm - h:
                    break
                od2.popitem(last=False)

    # ------------------------------------------------------------------ main entry

    def process(self, ev: Event) -> list[Candidate]:
        ctx = self._ctx(ev.context)
        if ev.ts > ctx.watermark:
            ctx.watermark = ev.ts
        ctx.since_sweep += 1
        if ctx.since_sweep >= self.sweep_every:
            ctx.since_sweep = 0
            self._sweep(ctx)
        out: list[Candidate] = []
        if ev.kind == "flow":
            self._vertical(ctx, ev, out)
            self._horizontal(ctx, ev, out)
            self._bf_flow(ctx, ev, out)
            self._conn_rate(ctx, ev, out)
            self._suspicious(ctx, ev, out)
            self._exfil(ctx, ev, out)
        else:
            self._bf_auth(ctx, ev, out)
            self._bf_success(ctx, ev, out)
        return out

    # ------------------------------------------------------------------ helpers

    def _active(self, rule: str, ev: Event) -> RuleSettings | None:
        """The rule's settings, or None when it is disabled or the event is exempt by its allowlist.

        The allowlist exempts the source address (contract v1.3), except for exfiltration, where it exempts the
        external destination. Rules with a distributed path check the source themselves, because the allowlist
        never applies to a distributed alert.
        """
        s = self.settings.get(rule)
        if s is None or not s.enabled:
            return None
        if rule in DISTRIBUTED_RULES:
            return s
        if rule == "ares.data_exfiltration":
            return None if s.allowed(ev.dst_ip) else s
        return None if s.allowed(ev.src_ip) else s

    def _emit(
        self,
        out: list[Candidate],
        ev: Event,
        rule: str,
        s: RuleSettings,
        w: Win,
        crossing: bool,
        *,
        src: str | None,
        dst: str | None,
        port: int | None,
        title: str,
        description: str,
        summary: str,
        observations: list[dict[str, Any]],
        ratio: float,
        confidence: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        spec = RULES[rule]
        dk = f"{rule}|{ev.context}|{src or ''}|{(dst or '') if spec.per_target or src is None else ''}"
        out.append(
            Candidate(
                rule_id=rule,
                module=spec.module,
                severity=s.severity,
                crossing=crossing,
                context=ev.context,
                origin=ev.origin,
                run_id=ev.run_id,
                src_ip=src,
                dst_ip=dst,
                dst_port=port,
                first_seen=w.first,
                last_seen=max(w.latest, ev.ts),
                event_count=w.count,
                title=title,
                description=description,
                summary=summary,
                observations=observations,
                ratio=ratio,
                confidence=confidence if confidence is not None else confidence_for(ratio),
                sample_flow_ids=w.ids("flow"),
                sample_auth_event_ids=w.ids("auth"),
                trigger_id=ev.id,
                trigger_received_at=ev.received_at,
                trigger_ts=ev.ts,
                dedupe_key=dk,
                extra=extra or {},
            )
        )

    def _decide(self, w: Win, ev: Event, met: bool) -> bool | None:
        """True: threshold met. False: below it, but the key is still active (an update). None: nothing."""
        if met:
            w.armed_until = max(w.armed_until, ev.ts + QUIET_PERIOD_S)
            return True
        if ev.ts <= w.armed_until:
            w.armed_until = ev.ts + QUIET_PERIOD_S
            return False
        return None

    # ------------------------------------------------------------------ rules

    def _vertical(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.port_scan.vertical"
        s = self._active(rule, ev)
        if s is None or ev.dst_port is None or ev.protocol not in ("tcp", "udp"):
            return
        if not (ev.conn_state in PROBE_STATES or ev.bytes_in == 0):
            return
        thr, win_s = s.params["distinct_ports"], s.params["window_s"]
        w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip))
        w.add(ev.ts, ev.dst_port, ev.id, win_s, self.max_entries)
        d = self._decide(w, ev, w.distinct >= thr)
        if d is None:
            return
        n = w.distinct
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            d,
            src=ev.src_ip,
            dst=ev.dst_ip,
            port=None,
            title=f"Vertical port scan of {ev.dst_ip} from {ev.src_ip}",
            description=f"{ev.src_ip} probed {n} distinct ports on {ev.dst_ip} within {int(win_s)} s.",
            summary=f"{n} distinct ports probed on one host (threshold {int(thr)} in {int(win_s)} s).",
            observations=[
                obs("distinct_ports", "Distinct destination ports", n, thr, "ports"),
                obs("probe_connections", "Probe-like connections in window", w.count, None, "connections"),
                obs("window_s", "Window", win_s, None, "s"),
            ],
            ratio=n / thr,
            extra={"ports_sample": sorted(w.counter)[:50]},
        )

    def _horizontal(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.port_scan.horizontal"
        s = self._active(rule, ev)
        if s is None or ev.dst_port is None or ev.protocol not in ("tcp", "udp"):
            return
        if not (ev.conn_state in PROBE_STATES or ev.bytes_in == 0):
            return
        thr, win_s = s.params["distinct_hosts"], s.params["window_s"]
        w = self._win(ctx, rule, (ev.src_ip, ev.dst_port, ev.protocol))
        w.add(ev.ts, ev.dst_ip, ev.id, win_s, self.max_entries)
        d = self._decide(w, ev, w.distinct >= thr)
        if d is None:
            return
        n = w.distinct
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            d,
            src=ev.src_ip,
            dst=None,
            port=ev.dst_port,
            title=f"Horizontal sweep of port {ev.dst_port}/{ev.protocol} from {ev.src_ip}",
            description=f"{ev.src_ip} probed port {ev.dst_port}/{ev.protocol} on {n} hosts within {int(win_s)} s.",
            summary=f"{n} hosts probed on one port (threshold {int(thr)} in {int(win_s)} s).",
            observations=[
                obs("distinct_hosts", "Distinct destination hosts", n, thr, "hosts"),
                obs("port", "Port", f"{ev.dst_port}/{ev.protocol}", None, None),
                obs("window_s", "Window", win_s, None, "s"),
            ],
            ratio=n / thr,
            extra={"targets_sample": sorted(w.counter)[:50]},
        )

    def _mark_crossed(self, ctx: Ctx, src: str, ts: float) -> None:
        _touch(ctx.crossed, src, ts, self.max_keys)

    def _bf_auth(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.brute_force.auth"
        _touch(ctx.auth_seen, (ev.src_ip, ev.dst_ip), ev.ts, self.max_keys)
        _touch(ctx.auth_seen_dst, ev.dst_ip, ev.ts, self.max_keys)
        s = self._active(rule, ev)
        if s is None or ev.outcome != "failure":
            return
        p = s.params
        svc = ev.service or "?"
        # per source
        thr, win_s = p["failures"], p["window_s"]
        d: bool | None = None
        if not s.allowed(ev.src_ip):
            w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip, svc))
            w.add(ev.ts, ev.username, ev.id, win_s, self.max_entries, kind="auth")
            d = self._decide(w, ev, w.count >= thr)
        if d is not None:
            if d:
                self._mark_crossed(ctx, ev.src_ip, ev.ts)
            n = w.count
            self._emit(
                out,
                ev,
                rule,
                s,
                w,
                d,
                src=ev.src_ip,
                dst=ev.dst_ip,
                port=ev.dst_port,
                title=f"{svc.upper()} brute force against {ev.dst_ip} from {ev.src_ip}",
                description=f"{n} failed {svc} logins from {ev.src_ip} to {ev.dst_ip} within {int(win_s)} s, "
                f"for {w.distinct} account name(s).",
                summary=f"{n} failed logins from one source (threshold {int(thr)} in {int(win_s)} s).",
                observations=[
                    obs("failures", "Failed logins", n, thr, "failures"),
                    obs("usernames", "Distinct usernames", w.distinct, None, "accounts"),
                    obs("window_s", "Window", win_s, None, "s"),
                ],
                ratio=n / thr,
                extra={"usernames_sample": sorted(str(u) for u in w.counter)[:20]},
            )
        # distributed: many sources against one service on one host
        dthr_s, dthr_f, dwin = p["distributed_sources"], p["distributed_failures"], p["distributed_window_s"]
        wd = self._win(ctx, rule + "#dist", (ev.dst_ip, svc))
        wd.add(ev.ts, ev.src_ip, ev.id, dwin, self.max_entries, kind="auth")
        dd = self._decide(wd, ev, wd.distinct >= dthr_s and wd.count >= dthr_f)
        if dd is None:
            return
        if dd:
            # Only external sources join the attack: an internal user who mistyped a password during a
            # distributed attack on the same server must not be flagged when they then log in.
            for src in wd.counter:
                if not is_internal(src):
                    self._mark_crossed(ctx, src, ev.ts)
        srcs = sorted(wd.counter, key=lambda x: (-wd.counter[x], x))
        self._emit(
            out,
            ev,
            rule,
            s,
            wd,
            dd,
            src=None,
            dst=ev.dst_ip,
            port=ev.dst_port,
            title=f"Distributed {svc.upper()} brute force against {ev.dst_ip}",
            description=f"{wd.count} failed {svc} logins from {wd.distinct} sources against {ev.dst_ip} "
            f"within {int(dwin)} s.",
            summary=f"{wd.distinct} sources, {wd.count} failures against one target "
            f"(thresholds {int(dthr_s)} sources and {int(dthr_f)} failures in {int(dwin)} s).",
            observations=[
                obs("sources", "Distinct sources", wd.distinct, dthr_s, "sources"),
                obs("failures", "Failed logins", wd.count, dthr_f, "failures"),
                obs("window_s", "Window", dwin, None, "s"),
            ],
            ratio=min(wd.distinct / dthr_s, wd.count / dthr_f),
            extra={"sources": srcs[:200], "distributed": True},
        )

    def _bf_flow(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.brute_force.flow"
        s = self._active(rule, ev)
        if s is None or ev.protocol != "tcp" or ev.dst_port not in AUTH_PORTS:
            return
        p = s.params
        if ev.conn_state not in SESSION_STATES or ev.bytes_in + ev.bytes_out > p["max_session_bytes"]:
            return
        thr, win_s = p["attempts"], p["window_s"]
        seen = ctx.auth_seen.get((ev.src_ip, ev.dst_ip))
        # skipped when authentication logs exist for the pair (the auth rule covers it) or the source is allowlisted
        if (seen is None or seen < ev.ts - win_s) and not s.allowed(ev.src_ip):
            w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip, ev.dst_port))
            w.add(ev.ts, None, ev.id, win_s, self.max_entries)
            d = self._decide(w, ev, w.count >= thr)
            if d is not None:
                if d:
                    self._mark_crossed(ctx, ev.src_ip, ev.ts)
                n = w.count
                self._emit(
                    out,
                    ev,
                    rule,
                    s,
                    w,
                    d,
                    src=ev.src_ip,
                    dst=ev.dst_ip,
                    port=ev.dst_port,
                    title=f"Repeated short sessions to {ev.dst_ip}:{ev.dst_port} from {ev.src_ip}",
                    description=f"{n} short completed sessions from {ev.src_ip} to {ev.dst_ip} port "
                    f"{ev.dst_port} within {int(win_s)} s, a password-guessing pattern.",
                    summary=f"{n} short sessions to a login service (threshold {int(thr)} in {int(win_s)} s).",
                    observations=[
                        obs("sessions", "Short sessions", n, thr, "sessions"),
                        obs("max_session_bytes", "Max bytes per session", p["max_session_bytes"], None, "bytes"),
                        obs("window_s", "Window", win_s, None, "s"),
                    ],
                    ratio=n / thr,
                )
        seen_dst = ctx.auth_seen_dst.get(ev.dst_ip)
        dwin = p["distributed_window_s"]
        if seen_dst is not None and seen_dst >= ev.ts - dwin:
            return
        dthr_s, dthr_n = p["distributed_sources"], p["distributed_attempts"]
        wd = self._win(ctx, rule + "#dist", (ev.dst_ip, ev.dst_port))
        wd.add(ev.ts, ev.src_ip, ev.id, dwin, self.max_entries)
        dd = self._decide(wd, ev, wd.distinct >= dthr_s and wd.count >= dthr_n)
        if dd is None:
            return
        if dd:
            for src in wd.counter:
                if not is_internal(src):
                    self._mark_crossed(ctx, src, ev.ts)
        srcs = sorted(wd.counter, key=lambda x: (-wd.counter[x], x))
        self._emit(
            out,
            ev,
            rule,
            s,
            wd,
            dd,
            src=None,
            dst=ev.dst_ip,
            port=ev.dst_port,
            title=f"Distributed short sessions to {ev.dst_ip}:{ev.dst_port}",
            description=f"{wd.count} short sessions from {wd.distinct} sources to {ev.dst_ip} port {ev.dst_port} "
            f"within {int(dwin)} s.",
            summary=f"{wd.distinct} sources, {wd.count} sessions against one target "
            f"(thresholds {int(dthr_s)} sources and {int(dthr_n)} sessions in {int(dwin)} s).",
            observations=[
                obs("sources", "Distinct sources", wd.distinct, dthr_s, "sources"),
                obs("sessions", "Short sessions", wd.count, dthr_n, "sessions"),
                obs("window_s", "Window", dwin, None, "s"),
            ],
            ratio=min(wd.distinct / dthr_s, wd.count / dthr_n),
            extra={"sources": srcs[:200], "distributed": True},
        )

    def _bf_success(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.brute_force.success"
        s = self._active(rule, ev)
        if s is None or ev.outcome != "success":
            return
        crossed = ctx.crossed.get(ev.src_ip)
        lookback = s.params["lookback_s"]
        if crossed is None or not (crossed - 60.0 <= ev.ts <= crossed + lookback):
            return
        svc = ev.service or "?"
        w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip, svc))
        w.add(ev.ts, ev.username, ev.id, lookback, self.max_entries, kind="auth")
        prior = self._peek(ctx, "ares.brute_force.auth", (ev.src_ip, ev.dst_ip, svc))
        failures = prior.count if prior is not None else None
        bf = self.settings["ares.brute_force.auth"].params["failures"]
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            self._decide(w, ev, True) or True,
            src=ev.src_ip,
            dst=ev.dst_ip,
            port=ev.dst_port,
            title=f"Successful {svc.upper()} login to {ev.dst_ip} after brute force from {ev.src_ip}",
            description=f"{ev.src_ip} logged in to {ev.dst_ip} as {ev.username or 'an unknown user'} "
            f"{int(ev.ts - crossed)} s after crossing the brute-force threshold. The account may be compromised.",
            summary="A login succeeded from a source that had just crossed the brute-force threshold.",
            observations=[
                obs(
                    "failures_before",
                    "Failures from this source in the window",
                    failures if failures is not None else "unknown",
                    bf,
                    "failures",
                ),
                obs(
                    "seconds_after_threshold",
                    "Time since the threshold was crossed",
                    round(ev.ts - crossed, 1),
                    lookback,
                    "s",
                    "at_most",
                ),
                obs("username", "Account", ev.username or "unknown", None, None),
            ],
            ratio=2.0,
            confidence=0.9,
            extra={"username": ev.username},
        )

    def _conn_rate(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.connection_rate"
        s = self._active(rule, ev)
        if s is None:
            return
        thr, win_s = s.params["connections"], s.params["window_s"]
        w = self._win(ctx, rule, ev.src_ip)
        w.add(ev.ts, None, ev.id, win_s, self.max_entries)
        d = self._decide(w, ev, w.count >= thr)
        if d is None:
            return
        n = w.count
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            d,
            src=ev.src_ip,
            dst=None,
            port=None,
            title=f"High connection rate from {ev.src_ip}",
            description=f"{ev.src_ip} opened {n} connections within {int(win_s)} s.",
            summary=f"{n} connections from one source (threshold {int(thr)} in {int(win_s)} s).",
            observations=[
                obs("connections", "Connections", n, thr, "connections"),
                obs("rate_per_s", "Rate", round(n / win_s, 2), round(thr / win_s, 2), "per s"),
                obs("window_s", "Window", win_s, None, "s"),
            ],
            ratio=n / thr,
        )

    def _suspicious(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.suspicious_port"
        if ev.dst_port not in SUSPICIOUS_PORTS:
            return
        s = self._active(rule, ev)
        if s is None:
            return
        if s.params["established_only"] >= 0.5 and not (ev.conn_state in ESTABLISHED_STATES and ev.bytes_in > 0):
            return
        w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip, ev.dst_port))
        w.add(ev.ts, None, ev.id, QUIET_PERIOD_S, self.max_entries)
        self._decide(w, ev, True)
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            True,
            src=ev.src_ip,
            dst=ev.dst_ip,
            port=ev.dst_port,
            title=f"Connection to suspicious port {ev.dst_port} on {ev.dst_ip} from {ev.src_ip}",
            description=f"{ev.src_ip} has an established connection to {ev.dst_ip} on port {ev.dst_port}, "
            "a port associated with backdoors or botnet command channels.",
            summary=f"Established connection to port {ev.dst_port}.",
            observations=[
                obs("port", "Destination port", ev.dst_port or 0, None, None),
                obs("connections", "Connections in the last 10 minutes", w.count, 1, "connections"),
                obs("bytes_in", "Bytes received", ev.bytes_in, None, "bytes"),
            ],
            ratio=1.0 + min(4.0, (w.count - 1) / 5.0),
            confidence=confidence_for(1.0 + min(4.0, (w.count - 1) / 5.0), base=0.7),
        )

    def _exfil(self, ctx: Ctx, ev: Event, out: list[Candidate]) -> None:
        rule = "ares.data_exfiltration"
        if not (is_internal(ev.src_ip) and not is_internal(ev.dst_ip)):
            return
        s = self._active(rule, ev)
        if s is None:
            return
        p = s.params
        thr_b, win_s, ratio_min = p["bytes_mb"] * 1_000_000, p["window_s"], p["min_ratio"]
        w = self._win(ctx, rule, (ev.src_ip, ev.dst_ip))
        w.add(ev.ts, None, ev.id, win_s, self.max_entries, w1=float(ev.bytes_out), w2=float(ev.bytes_in))
        out_b, in_b = w.total, w.total2
        ratio = out_b / max(in_b, 1.0)
        d = self._decide(w, ev, out_b >= thr_b and ratio >= ratio_min)
        if d is None:
            return
        self._emit(
            out,
            ev,
            rule,
            s,
            w,
            d,
            src=ev.src_ip,
            dst=ev.dst_ip,
            port=ev.dst_port,
            title=f"Large upload from {ev.src_ip} to {ev.dst_ip}",
            description=f"{ev.src_ip} sent {out_b / 1e6:.1f} MB to external host {ev.dst_ip} within {int(win_s)} s "
            f"and received {in_b / 1e6:.1f} MB.",
            summary=f"{out_b / 1e6:.1f} MB out to one external host (threshold {p['bytes_mb']:.0f} MB in "
            f"{int(win_s)} s, ratio at least {ratio_min:g}).",
            observations=[
                obs("bytes_out_mb", "Sent", round(out_b / 1e6, 1), p["bytes_mb"], "MB"),
                obs("out_in_ratio", "Sent / received", round(ratio, 1), ratio_min, None),
                obs("flows", "Flows in window", w.count, None, "flows"),
                obs("window_s", "Window", win_s, None, "s"),
            ],
            ratio=out_b / thr_b,
        )


# windows kept under derived names use the parameters of their rule
RULES_FOR_STATE = {
    "ares.brute_force.auth#dist": "ares.brute_force.auth",
    "ares.brute_force.flow#dist": "ares.brute_force.flow",
}

"""ARES rule engine: both sides of every threshold, out-of-order events, isolation, bounded memory."""

from __future__ import annotations

import random
from typing import Any

from dectovar.ares.engine import Engine
from dectovar.ares.events import Event
from dectovar.ares.rules import RuleSettings, default_settings, merge_settings
from dectovar.orchestrator.core import Deduper
from dectovar.orchestrator.offline import evaluate

T0 = 1_800_000_000.0
EXT = "198.51.100.7"
SRV = "10.0.0.10"
WS = "10.0.1.20"
_n = 0


def flow(
    ts: float,
    src: str = EXT,
    dst: str = SRV,
    dport: int | None = 22,
    state: str = "S0",
    bout: int = 60,
    bin_: int = 0,
    ctx: str = "run:r1",
    proto: str = "tcp",
) -> Event:
    global _n
    _n += 1
    return Event(
        kind="flow",
        id=f"f{_n}",
        ts=T0 + ts,
        src_ip=src,
        dst_ip=dst,
        dst_port=dport,
        src_port=40000,
        protocol=proto,
        conn_state=state,
        bytes_out=bout,
        bytes_in=bin_,
        packets_out=1,
        packets_in=1 if bin_ else 0,
        run_id=ctx.split(":", 1)[1],
        origin="simulation",
        context=ctx,
        received_at=T0 + ts,
    )


def auth(
    ts: float, src: str = EXT, dst: str = SRV, outcome: str = "failure", user: str = "root", ctx: str = "run:r1"
) -> Event:
    global _n
    _n += 1
    return Event(
        kind="auth",
        id=f"a{_n}",
        ts=T0 + ts,
        src_ip=src,
        dst_ip=dst,
        dst_port=22,
        service="ssh",
        username=user,
        outcome=outcome,
        run_id=ctx.split(":", 1)[1],
        origin="simulation",
        context=ctx,
        received_at=T0 + ts,
    )


def run(
    events: list[Event], settings: dict[str, RuleSettings] | None = None, engine: Engine | None = None
) -> list[Any]:
    eng = engine or Engine(settings)
    dd = Deduper()
    alerts: dict[str, Any] = {}
    for e in events:
        for c in eng.process(e):
            r = dd.apply(c)
            if r:
                alerts[r[1].id] = r[1]
    return list(alerts.values())


def rules(alerts: list[Any]) -> list[str]:
    return sorted(a.rule_id for a in alerts)


# ---------------------------------------------------------------- thresholds


def test_vertical_scan_threshold_both_sides() -> None:
    assert rules(run([flow(i, dport=1000 + i) for i in range(14)])) == []
    a = run([flow(i, dport=1000 + i) for i in range(15)])
    assert rules(a) == ["ares.port_scan.vertical"]
    o = {x["key"]: x for x in a[0].evidence["observations"]}
    assert o["distinct_ports"]["observed"] == 15 and o["distinct_ports"]["threshold"] == 15


def test_vertical_scan_ignores_busy_client_on_one_port() -> None:
    evs = [flow(i * 0.1, dport=443, state="REJ") for i in range(2000)]
    assert "ares.port_scan.vertical" not in rules(run(evs))


def test_vertical_scan_ignores_answered_connections() -> None:
    evs = [flow(i, dport=1000 + i, state="SF", bin_=500) for i in range(50)]
    assert rules(run(evs)) == []


def test_vertical_scan_window_edge() -> None:
    # 15 ports spread over more than the 900 s window: never 15 inside one window
    assert rules(run([flow(i * 70.0, dport=1000 + i) for i in range(15)])) == []
    assert rules(run([flow(i * 60.0, dport=1000 + i) for i in range(15)])) == ["ares.port_scan.vertical"]


def test_horizontal_sweep_threshold_both_sides() -> None:
    assert rules(run([flow(i, src=WS, dst=f"10.0.3.{i}", dport=445) for i in range(19)])) == []
    assert rules(run([flow(i, src=WS, dst=f"10.0.3.{i}", dport=445) for i in range(20)])) == [
        "ares.port_scan.horizontal"
    ]


def test_horizontal_ignores_answered_monitoring() -> None:
    evs = [
        flow(r * 60 + i * 0.5, src="10.0.0.5", dst=f"10.0.3.{i}", dport=161, proto="udp", state="SF", bin_=200)
        for r in range(5)
        for i in range(40)
    ]
    assert rules(run(evs)) == []


def test_brute_force_auth_threshold_both_sides() -> None:
    assert rules(run([auth(i) for i in range(9)])) == []
    assert rules(run([auth(i) for i in range(10)])) == ["ares.brute_force.auth"]


def test_brute_force_auth_outside_window() -> None:
    assert rules(run([auth(i * 40.0) for i in range(10)])) == []  # 360 s > 300 s


def test_distributed_brute_force_has_null_source() -> None:
    srcs = [f"192.0.2.{i}" for i in range(1, 11)]
    evs = [auth(i * 10.0 + k, src=s) for i, s in enumerate(srcs) for k in range(3)]
    a = run(evs)
    assert rules(a) == ["ares.brute_force.auth"]
    assert a[0].src_ip is None and a[0].dst_ip == SRV and len(a[0].evidence["sources"]) == 10
    # nine sources is below the source threshold
    evs9 = [auth(i * 10.0 + k, src=s) for i, s in enumerate(srcs[:9]) for k in range(4)]
    assert rules(run(evs9)) == []


def test_brute_force_flow_both_sides_and_suppressed_by_auth_logs() -> None:
    sess = [flow(i * 2, dport=3389, state="SF", bout=2000, bin_=3000) for i in range(15)]
    assert rules(run(sess[:14])) == []
    assert rules(run(sess)) == ["ares.brute_force.flow"]
    mixed: list[Event] = []
    for i in range(15):
        mixed.append(flow(i * 2, dport=22, state="SF", bout=2000, bin_=3000))
        mixed.append(auth(i * 2 + 0.1))
    assert rules(run(mixed)) == ["ares.brute_force.auth"]


def test_success_after_brute_force_outranks_plain_rule() -> None:
    evs = [auth(i) for i in range(12)] + [auth(30, outcome="success")]
    a = {x.rule_id: x for x in run(evs)}
    assert set(a) == {"ares.brute_force.auth", "ares.brute_force.success"}
    assert a["ares.brute_force.success"].severity == "critical"
    assert a["ares.brute_force.success"].risk_score > a["ares.brute_force.auth"].risk_score


def test_typos_then_success_is_not_compromise() -> None:
    evs = [auth(i * 5, src=WS) for i in range(4)] + [auth(25, src=WS, outcome="success")]
    assert rules(run(evs)) == []


def test_connection_rate_both_sides() -> None:
    def evs(n: int) -> list[Event]:
        return [flow(i * 0.15, src=WS, dst=f"203.0.113.{i % 250}", dport=443, state="SF", bin_=900) for i in range(n)]

    assert rules(run(evs(299))) == []
    assert rules(run(evs(300))) == ["ares.connection_rate"]


def test_suspicious_port_established_only() -> None:
    assert rules(run([flow(0, src=WS, dst=EXT, dport=4444, state="S0")])) == []
    assert rules(run([flow(0, src=WS, dst=EXT, dport=4444, state="SF", bin_=100)])) == ["ares.suspicious_port"]
    assert rules(run([flow(0, src=WS, dst=EXT, dport=4443, state="SF", bin_=100)])) == []


def test_exfiltration_both_sides_and_direction() -> None:
    def evs(mb: float, src: str = WS, dst: str = EXT, bin_: int = 1000) -> list[Event]:
        per = int(mb * 1e6 / 10)
        return [flow(i * 60, src=src, dst=dst, dport=443, state="SF", bout=per, bin_=bin_) for i in range(10)]

    assert rules(run(evs(199))) == []
    assert rules(run(evs(201))) == ["ares.data_exfiltration"]
    assert rules(run(evs(500, dst="10.0.0.99"))) == []  # internal to internal
    assert rules(run(evs(300, bin_=5_000_000))) == []  # ratio below 10


# ---------------------------------------------------------------- event time


def test_out_of_order_gives_same_alerts() -> None:
    base = (
        [flow(i, dport=1000 + i) for i in range(20)]
        + [auth(i) for i in range(12)]
        + [flow(i, src=WS, dst=f"10.0.3.{i}", dport=445) for i in range(25)]
    )
    shuffled = base[:]
    random.Random(7).shuffle(shuffled)
    a, b = run(base), run(shuffled)
    assert rules(a) == rules(b)
    assert {(x.rule_id, x.src_ip, x.first_seen) for x in a} == {(x.rule_id, x.src_ip, x.first_seen) for x in b}


def test_late_event_outside_window_is_ignored() -> None:
    evs = [flow(1000 + i, dport=1000 + i) for i in range(14)] + [flow(0, dport=5)]
    assert rules(run(evs)) == []


def test_speed_independent() -> None:
    """Rule windows use event time: the wall clock (received_at) has no influence."""
    evs = [flow(i, dport=1000 + i) for i in range(20)]
    for e in evs:
        e.received_at = 0.0
    assert rules(run(evs)) == ["ares.port_scan.vertical"]


# ---------------------------------------------------------------- isolation and memory


def test_contexts_never_mix() -> None:
    evs = [flow(i, dport=1000 + i, ctx="run:a" if i % 2 else "run:b") for i in range(20)]
    assert rules(run(evs)) == []
    evs = [flow(i, dport=1000 + i, ctx="sensor:s1" if i % 2 else "sensor:s2") for i in range(20)]
    assert rules(run(evs)) == []


def test_spoofed_source_flood_is_bounded() -> None:
    eng = Engine(max_keys=1000, sweep_every=500)
    for i in range(30_000):
        src = f"100.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
        eng.process(flow(i * 0.001, src=src, dport=80))
    per_rule = max(len(od) for c in eng._ctxs.values() for od in c.keys.values())
    assert per_rule <= 1000


def test_idle_keys_are_evicted() -> None:
    eng = Engine(sweep_every=10)
    for i in range(100):
        eng.process(flow(i, src=f"203.0.113.{i}", dport=80))
    before = eng.stats()["keys"]
    for i in range(20):  # much later: everything above is idle
        eng.process(flow(100_000 + i, src="192.0.2.1", dport=80))
    assert eng.stats()["keys"] < before


def test_context_cap() -> None:
    eng = Engine(max_contexts=8)
    for i in range(50):
        eng.process(flow(0, ctx=f"run:{i}"))
    assert eng.stats()["contexts"] == 8


# ---------------------------------------------------------------- configuration and evidence


def test_allowlist_applies_per_rule() -> None:
    s = merge_settings(
        {
            "ares.port_scan.vertical": {"allowlist": ["198.51.100.0/24"]},
            "ares.connection_rate": {"params": {"connections": 50}},
        }
    )
    evs = [flow(i * 0.1, dport=1000 + i) for i in range(60)]
    assert rules(run(evs, s)) == ["ares.connection_rate"]


def test_disabled_rule_and_new_params_apply_without_restart() -> None:
    eng = Engine()
    s = default_settings()["ares.port_scan.vertical"]
    eng.configure("ares.port_scan.vertical", RuleSettings(True, "high", {**s.params, "distinct_ports": 5}))
    a = run([flow(i, dport=1000 + i) for i in range(5)], engine=eng)
    assert rules(a) == ["ares.port_scan.vertical"] and a[0].severity == "high"
    o = {x["key"]: x for x in a[0].evidence["observations"]}
    assert o["distinct_ports"]["threshold"] == 5  # copied at fire time
    eng.configure("ares.port_scan.vertical", RuleSettings(False, "high", s.params))
    assert run([flow(i, src="192.0.2.9", dport=1000 + i) for i in range(30)], engine=eng) == []


def test_risk_factors_sum_to_score() -> None:
    a = run([flow(i, dport=1000 + i) for i in range(200)])[0]
    assert sum(f["points"] for f in a.evidence["risk_factors"]) == a.risk_score
    assert 0 <= a.risk_score <= 100 and 0 <= a.confidence <= 1
    assert a.mitre == {"tactic": "Discovery", "technique_id": "T1046", "technique": "Network Service Discovery"}


# ---------------------------------------------------------------- deduplication


def test_dedupe_updates_then_quiet_period_starts_new_alert() -> None:
    evs = [auth(i) for i in range(30)]
    a = run(evs)
    assert len(a) == 1 and a[0].event_count == 30
    evs2 = evs + [auth(30 + 700 + i) for i in range(10)]  # > 10 min of event time later
    assert len(run(evs2)) == 2


def test_dedupe_after_resolve_starts_new_alert() -> None:
    eng, dd = Engine(), Deduper()
    first = None
    for i in range(12):
        for c in eng.process(auth(i)):
            r = dd.apply(c)
            first = first or (r[1] if r else None)
    assert first is not None
    dd.set_status(first.id, "resolved")
    created = [r for i in range(12, 14) for c in eng.process(auth(i)) if (r := dd.apply(c)) and r[0] == "create"]
    assert len(created) == 1


def test_latency_measured_from_triggering_event() -> None:
    eng = Engine()
    dd = Deduper(clock=lambda: T0 + 9 + 0.25)
    created = None
    for i in range(10):
        for c in eng.process(auth(i)):
            r = dd.apply(c)
            if r and r[0] == "create":
                created = r[1]
    assert created is not None and abs(created.detection_latency_ms - 250.0) < 1e-6


# ---------------------------------------------------------------- offline entry point


def _dict_flow(i: int) -> dict[str, Any]:
    return {
        "ts": f"2026-01-05T08:00:{i:02d}.000Z",
        "src_ip": EXT,
        "dst_ip": SRV,
        "src_port": 40000 + i,
        "dst_port": 1000 + i,
        "protocol": "tcp",
        "duration_ms": 1.0,
        "bytes_out": 60,
        "bytes_in": 0,
        "packets_out": 1,
        "packets_in": 0,
        "conn_state": "S0",
    }


def test_offline_evaluate_contract_shape_and_determinism() -> None:
    flows = [_dict_flow(i) for i in range(20)]
    a1 = evaluate(flows, [])
    a2 = evaluate(list(reversed(flows)), [])
    assert [(a["rule_id"], a["first_seen"], a["event_count"]) for a in a1] == [
        (a["rule_id"], a["first_seen"], a["event_count"]) for a in a2
    ]
    a = a1[0]
    assert a["rule_id"] == "ares.port_scan.vertical" and a["first_seen"].endswith("Z") and a["incident_id"] is None
    assert len(a["evidence"]["sample_flow_ids"]) <= 50
    assert evaluate(flows, [], {"ares.port_scan.vertical": {"enabled": False}}) == []


def test_d9_allowlist_exempts_source_not_target() -> None:
    # the monitoring host 10.0.0.10 is allowlisted: its own scans are ignored ...
    s = merge_settings({"ares.port_scan.vertical": {"allowlist": ["10.0.0.10/32"]}})
    own = [flow(i * 0.1, src=SRV, dst=WS, dport=1000 + i) for i in range(40)]
    assert rules(run(own, s)) == []
    # ... but a scan against it is still detected
    assert rules(run([flow(i * 0.1, dport=1000 + i) for i in range(40)], s)) == ["ares.port_scan.vertical"]


def test_d9_exfiltration_allowlist_is_the_external_destination() -> None:
    def up(dst: str) -> list[Event]:
        return [flow(i, src=WS, dst=dst, dport=443, state="SF", bout=20_000_000, bin_=10_000) for i in range(15)]

    by_dst = merge_settings({"ares.data_exfiltration": {"allowlist": ["203.0.113.0/24"]}})
    assert rules(run(up("203.0.113.9"), by_dst)) == []
    assert rules(run(up("192.0.2.9"), by_dst)) == ["ares.data_exfiltration"]
    by_src = merge_settings({"ares.data_exfiltration": {"allowlist": [f"{WS}/32"]}})
    assert rules(run(up("192.0.2.9"), by_src)) == ["ares.data_exfiltration"]  # the internal source is not exempt


def test_d9_allowlist_never_hides_distributed_attack() -> None:
    srcs = [f"198.51.100.{i}" for i in range(1, 13)]
    s = merge_settings({"ares.brute_force.auth": {"allowlist": ["198.51.100.0/24"]}})
    evs = [auth(i * 2.0, src=srcs[i % 12], user=f"u{i}") for i in range(40)]
    a = run(evs, s)
    assert rules(a) == ["ares.brute_force.auth"] and a[0].src_ip is None
    # a single allowlisted source alone is exempt
    assert run([auth(i, src=srcs[0]) for i in range(30)], s) == []


def test_observations_state_their_direction() -> None:
    evs = [auth(i, user="deploy") for i in range(12)] + [auth(20, outcome="success", user="deploy")]
    a = {x.rule_id: x for x in run(evs)}
    succ = {o["key"]: o for o in a["ares.brute_force.success"].evidence["observations"]}
    assert succ["seconds_after_threshold"]["comparison"] == "at_most"
    assert succ["username"]["comparison"] is None  # no threshold
    auth_obs = {o["key"]: o for o in a["ares.brute_force.auth"].evidence["observations"]}
    assert auth_obs["failures"]["comparison"] == "at_least"


def test_d8_forget_events_undoes_a_batch() -> None:
    eng = Engine()
    first = [flow(i * 0.1, dport=1000 + i) for i in range(10)]
    failed = [flow(1 + i * 0.1, dport=2000 + i) for i in range(30)]
    assert run(first, engine=eng) == []
    assert rules(run(failed, engine=eng)) == ["ares.port_scan.vertical"]
    assert eng.forget_events("run:r1", {e.id for e in failed}) > 0
    more = [flow(5 + i * 0.1, dport=3000 + i) for i in range(5)]
    a = run(more, engine=eng)
    assert rules(a) == ["ares.port_scan.vertical"]  # 10 stored + 5 new = 15 distinct ports
    cited = set(a[0].evidence["sample_flow_ids"])
    assert cited and not cited & {e.id for e in failed}
    o = {x["key"]: x for x in a[0].evidence["observations"]}
    assert o["distinct_ports"]["observed"] == 15

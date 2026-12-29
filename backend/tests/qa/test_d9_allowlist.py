"""D9 and contract v1.3 "Allowlist", black box through the documented offline entry point.

The allowlist exempts the *source*: an allowlisted scanner is ignored, but an attack on it is not.
Exceptions: ares.data_exfiltration matches the external destination; a distributed alert is never
allowlisted. Written by ARMIN without reading dectovar.ares.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from dectovar.orchestrator.offline import evaluate

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
SCANNER = "10.20.5.5"  # e.g. an authorised vulnerability scanner
TARGET = "10.20.0.10"
OUTSIDER = "198.51.100.200"


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def scan(src: str, dst: str, start: datetime, ports: int = 400, span_s: float = 20) -> list[dict[str, Any]]:
    return [
        {
            "ts": iso(start + timedelta(seconds=span_s * i / ports)),
            "src_ip": src,
            "dst_ip": dst,
            "src_port": 50000 + i,
            "dst_port": 1 + i,
            "protocol": "tcp",
            "service": None,
            "duration_ms": 1,
            "bytes_out": 44,
            "bytes_in": 40,
            "packets_out": 1,
            "packets_in": 1,
            "conn_state": "REJ",
        }
        for i in range(ports)
    ]


def upload(src: str, dst: str, start: datetime, total: int = 4_000_000_000, n: int = 20) -> list[dict[str, Any]]:
    return [
        {
            "ts": iso(start + timedelta(seconds=30 * i)),
            "src_ip": src,
            "dst_ip": dst,
            "src_port": 51000 + i,
            "dst_port": 443,
            "protocol": "tcp",
            "service": "ssl",
            "duration_ms": 28_000,
            "bytes_out": total // n,
            "bytes_in": 50_000,
            "packets_out": total // n // 1400,
            "packets_in": 2000,
            "conn_state": "SF",
        }
        for i in range(n)
    ]


def spray(target: str, start: datetime, sources: int = 40, per: int = 3) -> tuple[list[Any], list[Any]]:
    flows, auths = [], []
    for s in range(sources):
        for k in range(per):
            t = iso(start + timedelta(seconds=20 * s + 5 * k))
            src = f"192.0.2.{s + 1}"
            flows.append(
                {
                    "ts": t,
                    "src_ip": src,
                    "dst_ip": target,
                    "src_port": 52000 + s * 10 + k,
                    "dst_port": 22,
                    "protocol": "tcp",
                    "service": "ssh",
                    "duration_ms": 1500,
                    "bytes_out": 2500,
                    "bytes_in": 3000,
                    "packets_out": 12,
                    "packets_in": 12,
                    "conn_state": "SF",
                }
            )
            auths.append(
                {
                    "ts": t,
                    "src_ip": src,
                    "dst_ip": target,
                    "dst_port": 22,
                    "service": "ssh",
                    "username": "alice",
                    "outcome": "failure",
                }
            )
    return flows, auths


def fired(alerts: list[dict[str, Any]], rule: str, **match: Any) -> list[dict[str, Any]]:
    return [a for a in alerts if a["rule_id"] == rule and all(a.get(k) == v for k, v in match.items())]


def allow(rule: str, *cidrs: str) -> dict[str, Any]:
    return {rule: {"allowlist": list(cidrs)}}


V = "ares.port_scan.vertical"


def test_sanity_scans_fire_without_allowlist() -> None:
    alerts = evaluate(scan(SCANNER, TARGET, T0) + scan(OUTSIDER, SCANNER, T0 + timedelta(minutes=30)), [], rules=None)
    assert fired(alerts, V, src_ip=SCANNER), "the scan from SCANNER must alert when nothing is allowlisted"
    assert fired(alerts, V, src_ip=OUTSIDER, dst_ip=SCANNER)


def test_allowlisted_source_is_ignored() -> None:
    alerts = evaluate(scan(SCANNER, TARGET, T0), [], rules=allow(V, f"{SCANNER}/32"))
    assert not fired(alerts, V, src_ip=SCANNER)


def test_attack_on_allowlisted_host_still_alerts() -> None:
    """D9: allowlisting a host must not hide attacks against it."""
    alerts = evaluate(scan(OUTSIDER, SCANNER, T0), [], rules=allow(V, f"{SCANNER}/32"))
    assert fired(alerts, V, src_ip=OUTSIDER, dst_ip=SCANNER), "attack against the allowlisted host was hidden"


def test_allowlist_by_cidr() -> None:
    alerts = evaluate(
        scan(SCANNER, TARGET, T0) + scan("10.20.6.6", TARGET, T0 + timedelta(minutes=30)),
        [],
        rules=allow(V, "10.20.5.0/24"),
    )
    assert not fired(alerts, V, src_ip=SCANNER)
    assert fired(alerts, V, src_ip="10.20.6.6"), "an address outside the CIDR was exempted"


def test_allowlist_is_per_rule() -> None:
    alerts = evaluate(scan(SCANNER, TARGET, T0), [], rules=allow("ares.brute_force.auth", f"{SCANNER}/32"))
    assert fired(alerts, V, src_ip=SCANNER), "allowlisting on one rule exempted another"


def test_exfiltration_matches_external_destination() -> None:
    ws, backup = "10.20.1.50", "203.0.113.200"
    rule = "ares.data_exfiltration"
    assert fired(evaluate(upload(ws, backup, T0), [], rules=None), rule, src_ip=ws), "sanity: exfil must alert"
    assert not fired(evaluate(upload(ws, backup, T0), [], rules=allow(rule, f"{backup}/32")), rule)
    kept = evaluate(upload(ws, backup, T0), [], rules=allow(rule, f"{ws}/32"))
    assert fired(kept, rule, src_ip=ws), "exfil allowlist must match the external destination, not the source"


def test_distributed_alert_is_never_allowlisted() -> None:
    flows, auths = spray(SCANNER, T0)
    base = evaluate(flows, auths, rules=None)
    dist = [a for a in base if a["src_ip"] is None and a["dst_ip"] == SCANNER]
    assert dist, "sanity: 40 sources x 3 failures must raise a per-target alert with src_ip null"
    rule = dist[0]["rule_id"]
    for cidrs in ([f"{SCANNER}/32"], ["192.0.2.0/24"]):
        got = evaluate(flows, auths, rules=allow(rule, *cidrs))
        assert [a for a in got if a["src_ip"] is None and a["dst_ip"] == SCANNER], f"hidden by allowlist {cidrs}"

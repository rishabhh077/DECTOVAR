from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scenarios.generate import HELDOUT_SEED, TUNING_SEED, build, write
from scenarios.matching import evaluation, score
from scenarios.model import AuthEvent, FlowEvent

DOC_RANGES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
INTERNAL = ipaddress.ip_network("10.20.0.0/16")
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
CONTRACT_RULES = {
    "ares.port_scan.vertical", "ares.port_scan.horizontal", "ares.brute_force.auth", "ares.brute_force.flow",
    "ares.brute_force.success", "ares.connection_rate", "ares.suspicious_port", "ares.data_exfiltration",
    "phantom.flow_anomaly", "cipher.indicator_match",
}
FLOW_KEYS = {"ts", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "service", "duration_ms",
             "bytes_out", "bytes_in", "packets_out", "packets_in", "conn_state"}
AUTH_KEYS = {"ts", "src_ip", "dst_ip", "dst_port", "service", "username", "outcome"}


@pytest.fixture(scope="module")
def small(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    out = tmp_path_factory.mktemp("tuning")
    write(build(TUNING_SEED, rounds=1), out, TUNING_SEED)
    return out, json.loads((out / "labels.json").read_text())


def test_same_seed_same_bytes(tmp_path: Path) -> None:
    write(build(7, rounds=1), tmp_path / "a", 7)
    write(build(7, rounds=1), tmp_path / "b", 7)
    assert (tmp_path / "a/events.jsonl").read_bytes() == (tmp_path / "b/events.jsonl").read_bytes()
    assert (tmp_path / "a/labels.json").read_bytes() == (tmp_path / "b/labels.json").read_bytes()


def test_tuning_and_heldout_differ() -> None:
    a = {e.id: e.params for e in build(TUNING_SEED, rounds=1)}
    b = {e.id: e.params for e in build(HELDOUT_SEED, rounds=1)}
    assert a.keys() == b.keys()
    assert sum(a[k] != b[k] for k in a if a[k]) >= 8


def test_events_follow_contract(small: tuple[Path, dict[str, Any]]) -> None:
    out, _ = small
    for line in (out / "events.jsonl").read_text().splitlines():
        row = json.loads(line)
        ev = row["event"]
        assert TS.match(ev["ts"])
        if row["kind"] == "flow":
            assert set(ev) == FLOW_KEYS
            assert ev["protocol"] in {"tcp", "udp", "icmp", "other"}
            assert ev["conn_state"] in {"S0", "SF", "REJ", "RSTO", "RSTR", "OTH"}
            for k in ("duration_ms", "bytes_out", "bytes_in", "packets_out", "packets_in"):
                assert isinstance(ev[k], int) and ev[k] >= 0, k
            for k in ("src_port", "dst_port"):
                assert ev[k] is None or 0 <= ev[k] <= 65535
        else:
            assert row["kind"] == "auth" and set(ev) == AUTH_KEYS
            assert ev["outcome"] in {"success", "failure"}
        for k in ("src_ip", "dst_ip"):
            ip = ipaddress.ip_address(ev[k])
            assert ip in INTERNAL or any(ip in n for n in DOC_RANGES), ev[k]


def test_events_sorted_and_all_labelled(small: tuple[Path, dict[str, Any]]) -> None:
    out, labels = small
    ids = {e["id"] for e in labels["episodes"]}
    prev = ""
    n = 0
    for line in (out / "events.jsonl").read_text().splitlines():
        row = json.loads(line)
        assert row["episode"] in ids
        assert row["event"]["ts"] >= prev
        prev = row["event"]["ts"]
        n += 1
    assert n == labels["meta"]["events"]
    assert labels["meta"]["synthetic"] is True


def test_labels_name_contract_rules(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    cats = set()
    for ep in labels["episodes"]:
        assert set(ep["expected_rules"] + ep["tolerated_rules"]) <= CONTRACT_RULES
        assert bool(ep["expected_rules"]) == ep["attack"]
        cats.add(ep["category"])
    for c in ("benign_monitoring", "benign_typos", "benign_nat", "benign_backup", "benign_browser",
              "port_scan_slow", "brute_force_distributed"):
        assert c in cats


def _alert(i: int, rule: str, src: str | None, dst: str | None, t0: str, t1: str) -> dict[str, Any]:
    return {"id": f"a{i}", "rule_id": rule, "src_ip": src, "dst_ip": dst, "first_seen": t0, "last_seen": t1,
            "detection_latency_ms": 100 + i}


def _perfect(labels: dict[str, Any]) -> list[dict[str, Any]]:
    return [_alert(i, ep["expected_rules"][0], ep["src_ips"][0], ep["dst_ips"][0] if ep["dst_ips"] else None,
                   ep["start"], ep["end"]) for i, ep in enumerate(labels["episodes"]) if ep["attack"]]


def test_perfect_detector_scores_one(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    s = score(labels, _perfect(labels))
    ev = evaluation(labels, s, split="test", evaluated_at=datetime(2026, 12, 29, tzinfo=UTC))
    assert ev["precision"] == ev["recall"] == ev["f1"] == 1.0
    assert ev["false_positive_rate"] == 0.0 and s.unattributed == []
    assert ev["rows"] == len(labels["episodes"]) and ev["positives"] == labels["meta"]["attack_episodes"]


def test_silent_detector_scores_zero_recall(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ev = evaluation(labels, score(labels, []), split="test", evaluated_at=datetime(2026, 12, 29, tzinfo=UTC))
    assert ev["recall"] == 0.0 and ev["false_negative_rate"] == 1.0 and ev["confusion"]["fp"] == 0


def test_benign_alert_is_false_positive(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ep = next(e for e in labels["episodes"] if e["category"] == "benign_backup")
    s = score(labels, [_alert(1, "ares.data_exfiltration", ep["src_ips"][0], ep["dst_ips"][0], ep["start"], ep["end"])])
    assert s.confusion["fp"] == 1 and s.confusion["tp"] == 0


def test_wrong_source_or_time_or_rule_does_not_match(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ep = next(e for e in labels["episodes"] if e["category"] == "port_scan_vertical")
    late = (datetime.fromisoformat(ep["end"].replace("Z", "+00:00")) + timedelta(minutes=10)).isoformat()
    cases = [
        _alert(1, "ares.port_scan.vertical", "192.0.2.250", None, ep["start"], ep["end"]),
        _alert(2, "ares.port_scan.vertical", ep["src_ips"][0], None, late, late),
        _alert(3, "ares.data_exfiltration", ep["src_ips"][0], None, ep["start"], ep["end"]),
    ]
    for a in cases:
        assert score(labels, [a]).confusion["tp"] == 0, a["id"]


def test_tolerated_rule_is_neutral(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ep = next(e for e in labels["episodes"] if e["category"] == "port_scan_vertical")
    s = score(labels, [_alert(1, "ares.connection_rate", ep["src_ips"][0], None, ep["start"], ep["end"])])
    assert s.confusion["fp"] == 0 and s.confusion["tp"] == 0


def test_distributed_matches_per_target_alert(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ep = next(e for e in labels["episodes"] if e["category"] == "brute_force_distributed")
    s = score(labels, [_alert(1, "ares.brute_force.auth", None, ep["dst_ips"][0], ep["start"], ep["end"])])
    assert s.confusion["tp"] == 1


def test_shift_is_applied(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    ep = next(e for e in labels["episodes"] if e["category"] == "data_exfiltration")
    d = timedelta(days=300)

    def mv(s: str) -> str:
        return (datetime.fromisoformat(s.replace("Z", "+00:00")) + d).isoformat()

    a = _alert(1, "ares.data_exfiltration", ep["src_ips"][0], None, mv(ep["start"]), mv(ep["end"]))
    assert score(labels, [a], shift=d).confusion["tp"] == 1
    assert score(labels, [a]).confusion["tp"] == 0


def test_model_serialises() -> None:
    t = datetime(2026, 1, 1, 0, 0, 0, 123456, tzinfo=UTC)
    f = FlowEvent(t, "10.20.1.1", "203.0.113.1", 1, 2, "tcp", None, 0, 0, 0, 0, 0, "S0").to_contract()
    assert f["ts"] == "2026-01-01T00:00:00.123Z"
    assert AuthEvent(t, "10.20.1.1", "10.20.0.10", 22, "ssh", None, "failure").to_contract()["username"] is None


# ---- charging rules (LEVI's review of A2, contract v1.1): one alert is charged at most once,
# the attack episode takes an alert before a benign episode with the same source and time,
# and false_positive_rate counts benign units only.


def _infected(labels: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """An attack from a workstation that also has a background episode at the same time."""
    atk = next(e for e in labels["episodes"] if e["category"] == "port_scan_horizontal")
    bg = next(e for e in labels["episodes"] if e["id"] == f"bg-{atk['src_ips'][0]}")
    assert bg["start"] <= atk["start"] and bg["end"] >= atk["end"]
    return atk, bg


def test_tolerated_alert_on_infected_host_is_neutral(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    atk, _ = _infected(labels)
    s = score(labels, [
        _alert(1, "ares.port_scan.horizontal", atk["src_ips"][0], None, atk["start"], atk["end"]),
        _alert(2, "ares.connection_rate", atk["src_ips"][0], None, atk["start"], atk["end"]),
    ])
    assert s.confusion == {"tp": s.confusion["tp"], "fp": 0, "tn": s.benign_total, "fn": s.confusion["fn"]}
    assert s.confusion["tp"] == 1 and s.benign_alerted == 0


def test_wrong_rule_alert_on_infected_host_is_charged_once(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    atk, _ = _infected(labels)
    s = score(labels, [
        _alert(1, "ares.port_scan.horizontal", atk["src_ips"][0], None, atk["start"], atk["end"]),
        _alert(2, "ares.data_exfiltration", atk["src_ips"][0], None, atk["start"], atk["end"]),
    ])
    assert s.confusion["fp"] == 1 and s.benign_alerted == 0 and s.wrong_rule == ["a2"]


def test_unattributed_alerts_are_not_in_false_positive_rate(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    far = "2030-01-01T00:00:00Z"
    alerts = [_alert(i, "ares.port_scan.vertical", "192.0.2.254", None, far, far) for i in range(3)]
    s = score(labels, alerts)
    ev = evaluation(labels, s, split="test", evaluated_at=datetime(2026, 12, 29, tzinfo=UTC))
    assert ev["confusion"]["fp"] == 3 and len(s.unattributed) == 3
    assert ev["false_positive_rate"] == 0.0 and ev["precision"] == 0.0


def test_benign_alert_overlapping_two_units_is_charged_once(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    typo = next(e for e in labels["episodes"] if e["category"] == "benign_typos")
    s = score(labels, [_alert(1, "ares.brute_force.success", typo["src_ips"][0], None, typo["start"], typo["end"])])
    assert s.benign_alerted == 1 and s.confusion["fp"] == 1
    assert next(r for r in s.episodes if r.label["id"] == typo["id"]).attributed == ["a1"]


def test_latency_and_per_rule_fields(small: tuple[Path, dict[str, Any]]) -> None:
    _, labels = small
    alerts = _perfect(labels)
    ev = evaluation(labels, score(labels, alerts, client_latency_ms={a["id"]: 250.0 for a in alerts}),
                    split="test", evaluated_at=datetime(2026, 12, 29, tzinfo=UTC))
    assert ev["latency_ms"] == {"p50": 250.0, "p95": 250.0, "n": labels["meta"]["attack_episodes"]}
    rows = {r["rule_id"]: r for r in ev["per_rule"]}
    assert sum(r["fn"] for r in rows.values()) == 0 and sum(r["fp"] for r in rows.values()) == 0
    assert rows["ares.port_scan.vertical"]["tp"] >= 1


def test_engine_decision_time_is_never_detection_latency(small: tuple[Path, dict[str, Any]]) -> None:
    """Contract v1.3: detection_latency_ms is the engine's decision time, not detection latency."""
    _, labels = small
    ev = evaluation(labels, score(labels, _perfect(labels)), split="test",
                    evaluated_at=datetime(2026, 12, 29, tzinfo=UTC))
    assert ev["latency_ms"] is None
    assert any("not measured" in x for x in ev["limitations"])

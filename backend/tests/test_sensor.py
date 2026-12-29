"""Sensor: flows from a pcap written by the test, Zeek conn.log parsing, sending, and pcap → alerts end to end.
No root and no capture: the pcap is generated with scapy. Live capture is not tested."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Api

T0 = datetime.now(UTC).timestamp() - 120  # two minutes ago: inside the dashboard windows, not in the future


def make_pcap(path: Path, *, scan_ports: int = 0) -> None:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    pk: list[Any] = []

    def add(t: float, p: Any) -> None:
        p = Ether() / p
        p.time = T0 + t
        pk.append(p)

    c, s = "10.0.1.5", "10.0.0.10"
    # an established HTTPS connection with data, closed with FIN: SF
    add(0.00, IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="S"))
    add(0.01, IP(src=s, dst=c) / TCP(sport=443, dport=50000, flags="SA"))
    add(0.02, IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="A"))
    add(0.03, IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="PA") / Raw(b"x" * 500))
    add(0.04, IP(src=s, dst=c) / TCP(sport=443, dport=50000, flags="PA") / Raw(b"y" * 1400))
    add(0.05, IP(src=c, dst=s) / TCP(sport=50000, dport=443, flags="FA"))
    add(0.06, IP(src=s, dst=c) / TCP(sport=443, dport=50000, flags="FA"))
    # a SYN answered with RST: REJ
    add(0.10, IP(src=c, dst=s) / TCP(sport=50001, dport=23, flags="S"))
    add(0.11, IP(src=s, dst=c) / TCP(sport=23, dport=50001, flags="RA"))
    # DNS both ways: SF; ICMP echo one way: S0
    add(0.20, IP(src=c, dst="10.0.0.53") / UDP(sport=53000, dport=53) / Raw(b"q" * 30))
    add(0.21, IP(src="10.0.0.53", dst=c) / UDP(sport=53, dport=53000) / Raw(b"a" * 90))
    add(0.30, IP(src=c, dst="198.51.100.1") / ICMP())
    # a vertical scan from outside: unanswered SYNs, S0
    for i in range(scan_ports):
        add(1.0 + i * 0.01, IP(src="198.51.100.9", dst=s) / TCP(sport=41000, dport=1 + i, flags="S"))
    wrpcap(str(path), pk)


def test_pcap_flows(tmp_path: Path) -> None:
    from dectovar.schemas import FlowIn
    from dectovar.sensor.flows import pcap_flows

    make_pcap(tmp_path / "c.pcap", scan_ports=3)
    flows = list(pcap_flows(str(tmp_path / "c.pcap")))
    for f in flows:
        FlowIn.model_validate(f)  # exactly what /ingest accepts
    by = {(f["protocol"], f["dst_port"]): f for f in flows}
    https = by[("tcp", 443)]
    assert https["conn_state"] == "SF" and https["src_ip"] == "10.0.1.5" and https["service"] == "https"
    assert https["packets_out"] == 4 and https["packets_in"] == 3
    assert https["bytes_out"] == 40 * 4 + 500 and https["bytes_in"] == 40 * 3 + 1400  # IP bytes
    assert 50 <= https["duration_ms"] <= 70
    assert by[("tcp", 23)]["conn_state"] == "REJ"
    dns = by[("udp", 53)]
    assert dns["conn_state"] == "SF" and dns["packets_in"] == 1 and dns["service"] == "dns"
    icmp = by[("icmp", None)]
    assert icmp["conn_state"] == "S0" and icmp["src_port"] is None
    assert [by[("tcp", p)]["conn_state"] for p in (1, 2, 3)] == ["S0"] * 3
    assert len(flows) == 7


def test_tracker_states_and_bounds() -> None:
    from dectovar.sensor.flows import ACK, RST, SYN, FlowTracker, Packet

    tr = FlowTracker(max_flows=10)
    # mid-stream pickup: OTH; established then reset by the responder: RSTR
    tr.add(Packet(0, "10.0.0.1", "10.0.0.2", "tcp", 1000, 80, 52, ACK))
    tr.add(Packet(0, "10.0.0.3", "10.0.0.2", "tcp", 1001, 80, 60, SYN))
    tr.add(Packet(0.1, "10.0.0.2", "10.0.0.3", "tcp", 80, 1001, 60, SYN | ACK))
    tr.add(Packet(0.2, "10.0.0.2", "10.0.0.3", "tcp", 80, 1001, 40, RST))
    st = {f["src_ip"]: f["conn_state"] for f in tr.flush()}
    assert st == {"10.0.0.1": "OTH", "10.0.0.3": "RSTR"}
    # a spoofed flood cannot grow memory past the cap
    for i in range(100):
        tr.add(Packet(float(i), f"203.0.113.{i}", "10.0.0.2", "udp", 5000, 53, 60))
    assert len(tr.flows) <= 10
    # idle flows expire on event time
    assert tr.expire(1000.0) and not tr.flows


ZEEK_TSV = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]
{t:.6f}\tC1\t10.0.1.5\t50000\t10.0.0.10\t443\ttcp\tssl\t1.250000\t500\t1400\tSF\tT\tT\t0\tShADadFf\t4\t660\t3\t1520\t-
{t:.6f}\tC2\t198.51.100.9\t41000\t10.0.0.10\t22\ttcp\t-\t-\t-\t-\tS0\tF\tT\t0\tS\t1\t60\t0\t0\t-
{t:.6f}\tC3\t10.0.1.5\t53000\t10.0.0.53\t53\tudp\tdns\t0.010000\t30\t90\tSF\tT\tT\t0\tDd\t1\t58\t1\t118\t-
{t:.6f}\tC4\t10.0.1.5\t50002\t10.0.0.10\t80\ttcp\t-\t0.5\t10\t0\tRSTOS0\tT\tT\t0\tSR\t2\t100\t0\t0\t-
#close\t2026-12-29-10-00-00
"""


def test_zeek_conn_log(tmp_path: Path) -> None:
    from dectovar.schemas import FlowIn
    from dectovar.sensor.zeek import conn_log_flows

    p = tmp_path / "conn.log"
    p.write_text(ZEEK_TSV.format(t=T0))
    flows = list(conn_log_flows(p))
    for f in flows:
        FlowIn.model_validate(f)
    assert [f["conn_state"] for f in flows] == ["SF", "S0", "SF", "S0"]
    assert flows[0]["bytes_out"] == 660 and flows[0]["duration_ms"] == 1250.0 and flows[0]["service"] == "ssl"
    assert flows[1]["duration_ms"] == 0.0 and flows[1]["service"] is None
    j = tmp_path / "conn.json"
    j.write_text(
        json.dumps(
            {
                "ts": T0,
                "id.orig_h": "10.0.1.5",
                "id.orig_p": 1,
                "id.resp_h": "10.0.0.10",
                "id.resp_p": 22,
                "proto": "tcp",
                "conn_state": "S1",
                "orig_pkts": 3,
            }
        )
        + "\n"
    )
    (f,) = conn_log_flows(j)
    assert f["conn_state"] == "SF" and f["packets_out"] == 3 and f["bytes_out"] == 0


def test_sender_batches_and_retries() -> None:
    from dectovar.sensor.send import Sender, SendError

    calls: list[int] = []
    fail = {"n": 2}

    def post(batch: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
        if fail["n"]:
            fail["n"] -= 1
            return 503, {}
        calls.append(len(batch))
        return 202, {"accepted": len(batch), "rejected": []}

    s = Sender(post, backoff_s=0)
    s.add({"i": i} for i in range(2500))
    s.flush()
    assert calls == [1000, 1000, 500] and s.accepted == 2500
    with pytest.raises(SendError, match="401"):
        Sender(lambda b: (401, {}), backoff_s=0).add([{}] * 1000)


def test_pcap_to_alerts_end_to_end(api: Api, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    """The whole route without root: a pcap file → the sensor CLI → /ingest → ARES → an alert in the API."""
    import dectovar.sensor.__main__ as cli
    import dectovar.sensor.send as send

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    make_pcap(tmp_path / "scan.pcap", scan_ports=40)

    def poster(base: str, k: str, timeout_s: float = 20.0) -> Any:  # the same request, through the test client
        c = api.new_client()

        def post(flows: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
            r = c.post("/api/v1/ingest", json={"flows": flows}, headers={"X-Sensor-Key": k})
            return r.status_code, r.json()

        return post

    monkeypatch.setattr(send, "http_poster", poster)
    monkeypatch.setattr(cli, "http_poster", poster)
    monkeypatch.delenv("DECTOVAR_SENSOR_KEY", raising=False)
    assert cli.main(["pcap", str(tmp_path / "scan.pcap")]) == 2  # no key: refused
    monkeypatch.setenv("DECTOVAR_SENSOR_KEY", key)
    assert cli.main(["pcap", str(tmp_path / "scan.pcap")]) == 0
    assert "sent 44 flows in 1 batches: 44 accepted, 0 rejected" in capsys.readouterr().out
    alerts = admin.get("/api/v1/alerts?rule_id=ares.port_scan.vertical").json()["items"]
    assert len(alerts) == 1 and alerts[0]["src_ip"] == "198.51.100.9" and alerts[0]["origin"] == "live"
    flows = admin.get("/api/v1/flows?window=15m&limit=200").json()
    assert flows["total"] == 44 and all(f["sensor_id"] for f in flows["items"])
    sensors = admin.get("/api/v1/sensors").json()["items"]
    assert sensors[0]["state"] == "online"


def test_rebase_and_dry_run(tmp_path: Path, capsys: Any) -> None:
    import dectovar.sensor.__main__ as cli
    from dectovar.sensor.send import capture_span, rebase

    flows = [
        {"ts": "2020-01-01T00:00:00.000Z", "duration_ms": 1000.0},
        {"ts": "2020-01-01T00:10:00.000Z", "duration_ms": 0.0},
    ]
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    first, end = capture_span(flows)
    out = list(rebase(flows, first, now=now, end_ts=end))
    assert out[1]["ts"] == "2026-12-29T12:00:00.000Z" and out[0]["ts"] == "2026-12-29T11:50:00.000Z"
    make_pcap(tmp_path / "c.pcap")
    assert cli.main(["--dry-run", "pcap", str(tmp_path / "c.pcap")]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 4 and json.loads(lines[0])["protocol"] in ("tcp", "udp", "icmp")
    assert cli.main(["live", "--interface", "lo0"]) == 2  # no key; and nothing here ever runs as root

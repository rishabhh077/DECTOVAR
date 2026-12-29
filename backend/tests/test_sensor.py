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


def make_pcap(path: Path, *, scan_ports: int = 0, sweep_hosts: int = 0, t0: float = T0) -> None:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    pk: list[Any] = []

    def add(t: float, p: Any) -> None:
        p = Ether() / p
        p.time = t0 + t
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
    # a horizontal sweep from the same source: SSH on many hosts
    for i in range(sweep_hosts):
        add(2.0 + i * 0.01, IP(src="198.51.100.9", dst=f"10.0.2.{i + 1}") / TCP(sport=42000, dport=22, flags="S"))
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
    ids: list[str] = []
    fail = {"n": 2}

    def post(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ids.append(body["batch_id"])
        if fail["n"]:
            fail["n"] -= 1
            return 503, {}
        calls.append(len(body["flows"]))
        assert body["recording"] == {"id": "r", "name": "x.pcap"}
        return 202, {"accepted": len(body["flows"]), "rejected": []}

    s = Sender(post, recording={"id": "r", "name": "x.pcap"}, backoff_s=0)
    s.add({"i": i} for i in range(2500))
    s.flush()
    assert calls == [1000, 1000, 500] and s.accepted == 2500
    assert ids[0] == ids[1] == ids[2] and len(set(ids)) == 3  # a retry resends the same batch id
    with pytest.raises(SendError, match="401"):
        Sender(lambda b: (401, {}), backoff_s=0).add([{}] * 1000)


def test_poster(api: Api) -> Any:
    """`http_poster`, but through the test client: the same request bodies and headers."""

    def poster(base: str, k: str, timeout_s: float = 20.0) -> Any:
        c = api.new_client()

        def post(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            r = c.post("/api/v1/ingest", json=body, headers={"X-Sensor-Key": k})
            return r.status_code, r.json()

        return post

    return poster


test_poster.__test__ = False  # type: ignore[attr-defined]


def test_pcap_to_alerts_end_to_end(api: Api, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    """The whole route without root: a pcap file → the sensor CLI → /ingest → ARES → an alert in the API."""
    import dectovar.sensor.__main__ as cli
    import dectovar.sensor.send as send

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    make_pcap(tmp_path / "scan.pcap", scan_ports=40)

    poster = test_poster(api)

    monkeypatch.setattr(send, "http_poster", poster)
    monkeypatch.setattr(cli, "http_poster", poster)
    monkeypatch.delenv("DECTOVAR_SENSOR_KEY", raising=False)
    assert cli.main(["pcap", str(tmp_path / "scan.pcap")]) == 2  # no key: refused
    monkeypatch.setenv("DECTOVAR_SENSOR_KEY", key)
    assert cli.main(["pcap", str(tmp_path / "scan.pcap")]) == 0
    out = capsys.readouterr().out
    assert "sent 44 flows in 1 batches: 44 accepted, 0 rejected" in out and "stored as recording 'scan.pcap'" in out
    alerts = admin.get("/api/v1/alerts?rule_id=ares.port_scan.vertical").json()["items"]
    assert len(alerts) == 1 and alerts[0]["src_ip"] == "198.51.100.9" and alerts[0]["origin"] == "replay"
    flows = admin.get("/api/v1/flows?window=15m&limit=200").json()
    assert flows["total"] == 44 and all(f["origin"] == "replay" and f["run_id"] for f in flows["items"])
    run = admin.get(f"/api/v1/runs/{alerts[0]['run_id']}").json()
    assert run["scenario_id"] == "recording" and run["scenario_name"] == "scan.pcap" and run["kind"] == "replay"
    assert run["status"] == "completed" and run["events_emitted"] == 44 and run["alerts_created"] == 1
    sensors = admin.get("/api/v1/sensors").json()["items"]
    assert sensors[0]["state"] == "never_seen"  # a recording does not make the sensor online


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


def test_recording_is_replay_and_never_live(api: Api, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    """D20 / contract v1.8: an old capture, rebased to now, is replay in flows, alerts, incidents and reports, never
    merges with the same traffic sent live, and deletes without touching live data."""
    import dectovar.sensor.__main__ as cli
    from tests.conftest import H

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    key = api.sensor_key(admin)
    monkeypatch.setattr(cli, "http_poster", test_poster(api))
    monkeypatch.setenv("DECTOVAR_SENSOR_KEY", key)
    old = datetime(2024, 3, 1, 12, 0, tzinfo=UTC).timestamp()
    make_pcap(tmp_path / "old.pcap", scan_ports=40, sweep_hosts=30, t0=old)
    assert cli.main(["pcap", str(tmp_path / "old.pcap"), "--rebase"]) == 0
    capsys.readouterr()

    # the same traffic, live, from the same sensor (as live capture would send it)
    from dectovar.sensor.flows import pcap_flows
    from dectovar.sensor.send import Sender, capture_span, rebase

    flows = list(pcap_flows(str(tmp_path / "old.pcap")))
    first, end = capture_span(flows)
    live = Sender(test_poster(api)("", key))
    live.add(rebase(flows, first, end_ts=end))
    live.flush()

    a = admin.get("/api/v1/alerts?window=15m&limit=200").json()["items"]
    by_origin: dict[str, set[str]] = {}
    for x in a:
        by_origin.setdefault(x["origin"], set()).add(x["rule_id"])
    assert by_origin["replay"] == by_origin["live"] >= {"ares.port_scan.vertical", "ares.port_scan.horizontal"}
    rid = next(x["run_id"] for x in a if x["origin"] == "replay")
    assert all(x["run_id"] == rid for x in a if x["origin"] == "replay")
    assert all(x["run_id"] is None for x in a if x["origin"] == "live")
    incs = admin.get("/api/v1/incidents?limit=200").json()["items"]
    assert {i["origin"] for i in incs} == {"replay", "live"}  # one each: never one incident mixing both
    for i in incs:
        members = admin.get(f"/api/v1/alerts?incident_id={i['id']}&limit=200").json()["items"]
        assert {m["origin"] for m in members} == {i["origin"]}
    rep = admin.post("/api/v1/reports", json={"kind": "summary", "origin": "replay", "window": "1h"}, headers=H)
    assert rep.status_code == 201 and rep.json()["origins"] == ["replay"]
    live_rep = admin.post("/api/v1/reports", json={"kind": "summary", "origin": "live", "window": "1h"}, headers=H)
    assert live_rep.json()["origins"] == ["live"]

    # delete the import: the live data stays
    n_live = len([x for x in a if x["origin"] == "live"])
    assert admin.delete(f"/api/v1/runs/{rid}", headers=H).status_code == 204
    left = admin.get("/api/v1/alerts?window=15m&limit=200").json()["items"]
    assert {x["origin"] for x in left} == {"live"} and len(left) == n_live
    fl = admin.get("/api/v1/flows?window=15m&limit=1").json()["total"]
    assert fl == len(flows)  # only the live copy remains
    assert {i["origin"] for i in admin.get("/api/v1/incidents?limit=200").json()["items"]} == {"live"}


def test_recording_ids_and_batch_ids(api: Api) -> None:
    import uuid

    from tests.test_ingest import flow

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    k1, k2 = api.sensor_key(admin), api.sensor_key(admin)
    c = api.new_client()
    t0 = datetime.now(UTC) - __import__("datetime").timedelta(seconds=30)
    rec = {"id": str(uuid.uuid4()), "name": "a.pcap"}
    body = {"flows": [flow(i, t0) for i in range(5)], "recording": rec}
    assert c.post("/api/v1/ingest", json=body, headers={"X-Sensor-Key": k1}).status_code == 202
    # another sensor cannot add to (or take over) this import
    r = c.post("/api/v1/ingest", json=body, headers={"X-Sensor-Key": k2})
    assert r.status_code == 409
    # a name with a path is refused (the importer sends the base name only)
    bad = {**body, "recording": {"id": rec["id"], "name": "dir/a.pcap"}}
    assert c.post("/api/v1/ingest", json=bad, headers={"X-Sensor-Key": k1}).status_code == 422
    # a resent batch (same batch_id) is answered again, not stored twice
    bid = str(uuid.uuid4())
    b = {"flows": [flow(i, t0) for i in range(10, 17)], "recording": rec, "batch_id": bid}
    r1 = c.post("/api/v1/ingest", json=b, headers={"X-Sensor-Key": k1}).json()
    r2 = c.post("/api/v1/ingest", json=b, headers={"X-Sensor-Key": k1}).json()
    assert r1 == r2 == {"accepted": 7, "rejected": []}
    run = admin.get(f"/api/v1/runs/{rec['id']}").json()
    assert run["events_emitted"] == 12
    assert admin.get(f"/api/v1/flows?run_id={rec['id']}&window=15m").json()["total"] == 12
    assert (
        c.post("/api/v1/ingest", json={"flows": [], "batch_id": "nope"}, headers={"X-Sensor-Key": k1}).status_code
        == 422
    )


def _cli(*args: str) -> Any:
    """The real command in a fresh interpreter, so imports made by this test process cannot hide a missing one."""
    import os
    import subprocess
    import sys

    env = {k: v for k, v in os.environ.items() if k != "DECTOVAR_SENSOR_KEY"}
    return subprocess.run(  # noqa: S603 - our own interpreter and module, fixed arguments
        [sys.executable, "-m", "dectovar.sensor", *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=Path(__file__).resolve().parents[1],
        env=env,
    )


def test_cli_reads_real_files_in_a_clean_process(tmp_path: Path) -> None:
    """D21: in a fresh process scapy's layers were never registered, so every frame was Raw and 0 flows looked like
    success. Ethernet, raw IP and BSD loopback captures, and a Zeek log, through the real command."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether, Loopback
    from scapy.utils import wrpcap

    old = datetime(2024, 3, 1, 12, 0, tzinfo=UTC).timestamp()
    frames = {
        "ether.pcap": (lambda p: Ether() / p, None),
        "rawip.pcap": (lambda p: p, 101),
        "loop.pcap": (lambda p: Loopback(type=2) / p, 0),
    }
    for name, (wrap, lt) in frames.items():
        pk = []
        for i in range(60):
            q = wrap(IP(src="198.51.100.9", dst="10.0.0.10") / TCP(sport=41000, dport=1 + i, flags="S"))
            q.time = old + i * 0.01
            pk.append(q)
        wrpcap(str(tmp_path / name), pk, **({"linktype": lt} if lt is not None else {}))
        r = _cli("--dry-run", "pcap", str(tmp_path / name))
        assert r.returncode == 0, (name, r.stderr)
        assert len(r.stdout.splitlines()) == 60 and "60 flows from 60 packets" in r.stderr, (name, r.stderr)

    # packets but no IP in them: an error, never "0 flows" and success
    from scapy.layers.l2 import ARP

    wrpcap(str(tmp_path / "arp.pcap"), [Ether() / ARP() for _ in range(5)])
    r = _cli("--dry-run", "pcap", str(tmp_path / "arp.pcap"))
    assert r.returncode == 1 and "read 5 packets" in r.stderr and "no IP traffic" in r.stderr
    # a file that is not a Zeek log at all
    r = _cli("--dry-run", "zeek", str(tmp_path / "arp.pcap"))
    assert r.returncode == 1 and "flows" not in r.stderr.split("error:")[0]

    (tmp_path / "junk.pcap").write_text("this is not a capture\n" * 20)
    r = _cli("--dry-run", "pcap", str(tmp_path / "junk.pcap"))
    assert r.returncode == 1 and "Traceback" not in r.stderr and len(r.stderr.strip().splitlines()) == 1
    assert "cannot read" in r.stderr and "as a pcap or pcapng capture" in r.stderr

    z = tmp_path / "conn.log"
    z.write_text(ZEEK_TSV.format(t=old))
    r = _cli("--dry-run", "zeek", str(z))
    assert r.returncode == 0 and len(r.stdout.splitlines()) == 4 and "4 flows from 4 log records" in r.stderr
    (tmp_path / "empty.log").write_text("#fields\tts\n")
    r = _cli("--dry-run", "zeek", str(tmp_path / "empty.log"))
    assert r.returncode == 1 and "contains no log records" in r.stderr


def test_cli_send_refuses_an_unreadable_file(api: Api, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    from scapy.layers.l2 import ARP, Ether
    from scapy.utils import wrpcap

    import dectovar.sensor.__main__ as cli

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    monkeypatch.setattr(cli, "http_poster", test_poster(api))
    monkeypatch.setenv("DECTOVAR_SENSOR_KEY", api.sensor_key(admin))
    wrpcap(str(tmp_path / "arp.pcap"), [Ether() / ARP() for _ in range(3)])
    assert cli.main(["pcap", str(tmp_path / "arp.pcap")]) == 1
    assert "no IP traffic" in capsys.readouterr().err
    assert admin.get("/api/v1/runs").json()["total"] == 0  # no empty recording was created


def _cut(src: Path, dst: Path, drop: int) -> None:
    dst.write_bytes(src.read_bytes()[:-drop])


def test_cut_short_files_are_partial_imports_through_the_real_command(tmp_path: Path) -> None:
    """D28 (ARMIN): a file cut off mid-record imported as if whole, exit 0. Now its complete records are imported,
    one warning line says so, and the exit status is 2 (LEVI's decision). Whole files still exit 0."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap, wrpcapng

    pk = []
    for i in range(30):
        q = Ether() / IP(src="198.51.100.9", dst="10.0.0.10") / TCP(sport=41000, dport=1 + i, flags="S")
        q.time = 1767000000 + i * 0.01
        pk.append(q)
    wrpcap(str(tmp_path / "whole.pcap"), pk)
    wrpcapng(str(tmp_path / "whole.pcapng"), pk)
    _cut(tmp_path / "whole.pcap", tmp_path / "cut.pcap", 20)  # inside the last packet
    _cut(tmp_path / "whole.pcap", tmp_path / "cut_hdr.pcap", len(bytes(pk[-1])) + 8)  # inside its record header
    _cut(tmp_path / "whole.pcapng", tmp_path / "cut.pcapng", 20)
    for name in ("whole.pcap", "whole.pcapng"):
        r = _cli("--dry-run", "pcap", str(tmp_path / name))
        assert r.returncode == 0 and "warning" not in r.stderr.replace("WARNING: Pcap", ""), (name, r.stderr)
    for name in ("cut.pcap", "cut_hdr.pcap", "cut.pcapng"):
        r = _cli("--dry-run", "pcap", str(tmp_path / name))
        assert r.returncode == 2, (name, r.stderr)
        assert len(r.stdout.splitlines()) == 29, (name, r.stderr)
        assert f"warning: {tmp_path / name} is cut short after 29 packets; imported as a partial recording" in (
            r.stderr
        ), r.stderr

    # Zeek TSV: `#open` without `#close`, and a last row short of its fields
    z = ZEEK_TSV.format(t=T0).replace("#path\tconn\n", "#path\tconn\n#open\t2026-12-29-09-00-00\n")
    (tmp_path / "noclose.log").write_text(z.split("#close")[0])
    (tmp_path / "cutrow.log").write_text(z.split("#close")[0].rstrip("\n")[:-12])
    (tmp_path / "whole.log").write_text(z)
    r = _cli("--dry-run", "zeek", str(tmp_path / "whole.log"))
    assert r.returncode == 0 and "warning" not in r.stderr, r.stderr
    r = _cli("--dry-run", "zeek", str(tmp_path / "noclose.log"))
    assert r.returncode == 2 and len(r.stdout.splitlines()) == 4 and "cut short after 4 log records" in r.stderr
    r = _cli("--dry-run", "zeek", str(tmp_path / "cutrow.log"))
    assert r.returncode == 2 and len(r.stdout.splitlines()) == 3 and "cut short after 3 log records" in r.stderr
    # Zeek JSON: a last line that does not parse; a whole last line without its newline is not cut short
    row = {
        "ts": T0,
        "id.orig_h": "10.0.1.5",
        "id.orig_p": 1,
        "id.resp_h": "10.0.0.10",
        "id.resp_p": 22,
        "proto": "tcp",
        "conn_state": "SF",
    }
    (tmp_path / "cut.json").write_text(json.dumps(row) + "\n" + json.dumps(row)[:-9])
    (tmp_path / "nonl.json").write_text(json.dumps(row) + "\n" + json.dumps(row))
    r = _cli("--dry-run", "zeek", str(tmp_path / "cut.json"))
    assert r.returncode == 2 and len(r.stdout.splitlines()) == 1 and "after 1 log records" in r.stderr
    r = _cli("--dry-run", "zeek", str(tmp_path / "nonl.json"))
    assert r.returncode == 0 and len(r.stdout.splitlines()) == 2, r.stderr


def test_partial_recording_is_named_partial(api: Api, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    import dectovar.sensor.__main__ as cli
    import dectovar.sensor.send as send

    api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    monkeypatch.setenv("DECTOVAR_SENSOR_KEY", api.sensor_key(admin))
    poster = test_poster(api)
    monkeypatch.setattr(send, "http_poster", poster)
    monkeypatch.setattr(cli, "http_poster", poster)
    make_pcap(tmp_path / "scan.pcap", scan_ports=40)
    _cut(tmp_path / "scan.pcap", tmp_path / "scan_cut.pcap", 10)
    assert cli.main(["pcap", str(tmp_path / "scan_cut.pcap")]) == 2
    cap = capsys.readouterr()
    assert "stored as recording 'scan_cut.pcap (partial)'" in cap.out and "is cut short after" in cap.err
    runs = admin.get("/api/v1/runs?limit=50").json()["items"]
    assert [r["scenario_name"] for r in runs if r["scenario_id"] == "recording"] == ["scan_cut.pcap (partial)"]

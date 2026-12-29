"""A7 capture import from the command line, with capture files ARMIN builds (qa/capture/make_pcaps.py).

Runs `python -m dectovar.sensor` from the backend under test (DECTOVAR_QA_BACKEND, an export directory, or the
repository's backend) with `--dry-run`, and once for real against 127.0.0.1:8001 when admin credentials are set.

    DECTOVAR_QA_BACKEND=<export>/backend .venv/bin/pytest -q capture
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

QA = Path(__file__).resolve().parents[1]
REPO = QA.parent
PY = str(REPO / "backend" / ".venv" / "bin" / "python")
BACKEND = os.environ.get("DECTOVAR_QA_BACKEND", str(REPO / "backend"))
API = "http://127.0.0.1:8001/api/v1"


@pytest.fixture(scope="module")
def caps(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("captures")
    subprocess.run([sys.executable, str(QA / "capture" / "make_pcaps.py"), str(d)], check=True, capture_output=True)
    return d


def sensor(*args: str, key: str = "unused") -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "DECTOVAR_SENSOR_KEY"} | (
        {"DECTOVAR_SENSOR_KEY": key} if key else {}
    )
    return subprocess.run(
        [PY, str(QA / "tools" / "run_export.py"), BACKEND, "dectovar.sensor", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def flows(out: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


@pytest.mark.parametrize(
    "name, n",
    [
        ("mixed.pcap", 43),
        ("mixed.pcapng", 43),
        ("vlan.pcap", 1),
        ("rawip.pcap", 40),
        ("loopback.pcap", 1),
        ("ipv6.pcap", 1),
        ("conn.log", 3),
    ],
)
def test_flow_counts(caps: Path, name: str, n: int) -> None:
    r = sensor("--dry-run", "zeek" if name.endswith(".log") else "pcap", str(caps / name))
    assert r.returncode == 0, r.stderr
    assert len(flows(r.stdout)) == n, f"{name}: {len(flows(r.stdout))} flows, built {n}"


def test_values_from_known_packets(caps: Path) -> None:
    fl = flows(sensor("--dry-run", "pcap", str(caps / "mixed.pcap")).stdout)
    ssh = next(f for f in fl if f["dst_port"] == 22)
    # IP bytes: 4 x 40-byte headers + 340 out; 40 + 1240 + 40 in; 8 packets 50 ms apart
    assert (ssh["bytes_out"], ssh["bytes_in"], ssh["packets_out"], ssh["packets_in"]) == (500, 1320, 5, 3), ssh
    assert ssh["conn_state"] == "SF" and ssh["duration_ms"] == 350 and ssh["ts"] == "2025-12-29T09:20:00.000Z"
    scan = [f for f in fl if f["src_ip"] == "203.0.113.60"]
    assert len(scan) == 40 and {f["conn_state"] for f in scan} == {"REJ"}
    assert [f["protocol"] for f in fl if f["dst_port"] == 53] == ["udp"]
    assert [f["protocol"] for f in fl if f["protocol"] == "icmp"] == ["icmp"]
    z = flows(sensor("--dry-run", "zeek", str(caps / "conn.log")).stdout)
    assert [(f["bytes_out"], f["bytes_in"]) for f in z][0] == (3140, 4340), "Zeek and pcap should both count IP bytes"


@pytest.mark.parametrize("name", ["empty.pcap", "not_a_pcap.pcap"])
def test_unreadable_files_fail(caps: Path, name: str) -> None:
    r = sensor("--dry-run", "pcap", str(caps / name))
    assert r.returncode != 0 and "error" in r.stderr.lower(), (r.returncode, r.stderr[-200:])


def test_truncated_file_says_so(caps: Path) -> None:
    """D28 as decided: complete records are imported as a partial recording, with a warning and exit 2."""
    r = sensor("--dry-run", "pcap", str(caps / "truncated.pcap"))
    assert r.returncode == 2, (r.returncode, r.stderr[-300:])
    assert "truncated.pcap is cut short after 35 packets; imported as a partial recording" in r.stderr, r.stderr
    assert len(flows(r.stdout)) >= 1
    whole = sensor("--dry-run", "pcap", str(caps / "mixed.pcap"))
    assert whole.returncode == 0 and "cut short" not in whole.stderr


def test_key_handling(caps: Path) -> None:
    assert sensor("pcap", str(caps / "vlan.pcap"), key="").returncode == 2
    r = sensor("--api", "http://127.0.0.1:8001", "pcap", str(caps / "vlan.pcap"), key="dvs_wrong")
    assert r.returncode == 1 and "401" in r.stderr


def test_real_import_is_a_replay_recording(caps: Path) -> None:
    e, p = os.environ.get("DECTOVAR_QA_ADMIN_EMAIL"), os.environ.get("DECTOVAR_QA_ADMIN_PASSWORD")
    if not e or not p:
        pytest.skip("admin credentials not set")
    t = httpx.post(
        API + "/auth/token", data={"username": e, "password": p}, headers={"X-Forwarded-For": "2001:db8:cap::1"}
    ).json()["access_token"]
    h = {"Authorization": f"Bearer {t}"}
    s = httpx.post(API + "/sensors", json={"name": "qa-capture-test"}, headers=h).json()
    try:
        r = sensor("--api", "http://127.0.0.1:8001", "pcap", "--rebase", str(caps / "mixed.pcap"), key=s["key"])
        assert r.returncode == 0 and "43 accepted" in r.stderr + r.stdout, r.stderr
        found = re.search(r"replay run ([0-9a-f-]{36})", r.stderr + r.stdout)
        assert found, r.stderr
        run_id = found.group(1)
        run = httpx.get(f"{API}/runs/{run_id}", headers=h).json()
        assert run["kind"] == "replay" and run["status"] == "completed" and run["scenario_name"] == "mixed.pcap"
        fl = httpx.get(API + "/flows", params={"run_id": run_id, "limit": 200}, headers=h).json()
        assert fl["total"] == 43 and {f["origin"] for f in fl["items"]} == {"replay"}
        alerts = httpx.get(API + "/alerts", params={"run_id": run_id}, headers=h).json()["items"]
        assert ("ares.port_scan.vertical", "replay") in {(a["rule_id"], a["origin"]) for a in alerts}
        assert (
            httpx.get(API + "/flows", params={"origin": "live", "src_ip": "203.0.113.60"}, headers=h).json()["total"]
            == 0
        )
        httpx.delete(f"{API}/runs/{run_id}", headers=h)
        cut = sensor("--api", "http://127.0.0.1:8001", "pcap", "--rebase", str(caps / "truncated.pcap"), key=s["key"])
        assert cut.returncode == 2, cut.stderr
        cut_id = re.search(r"replay run ([0-9a-f-]{36})", cut.stderr + cut.stdout)
        assert cut_id, cut.stderr
        cut_run = httpx.get(f"{API}/runs/{cut_id.group(1)}", headers=h).json()
        assert cut_run["scenario_name"] == "truncated.pcap (partial)" and cut_run["kind"] == "replay", cut_run
        httpx.delete(f"{API}/runs/{cut_id.group(1)}", headers=h)
    finally:
        httpx.delete(f"{API}/sensors/{s['id']}", headers=h)

"""Zeek conn.log (TSV with `#fields`, or JSON lines) to flows."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Zeek's states folded into the contract's six
STATES = {
    "S0": "S0",
    "SF": "SF",
    "REJ": "REJ",
    "RSTO": "RSTO",
    "RSTR": "RSTR",
    "OTH": "OTH",
    "S1": "SF",
    "S2": "SF",
    "S3": "SF",  # established, closed by one side or not at all
    "RSTOS0": "S0",  # SYN then the originator's own RST, never answered
    "RSTRH": "RSTR",
    "SH": "OTH",
    "SHR": "OTH",
}


def _num(v: Any, default: float = 0.0) -> float:
    if v in (None, "-", "", "(empty)"):
        return default
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _row(d: dict[str, Any]) -> dict[str, Any] | None:
    ts = _num(d.get("ts"), -1)
    src, dst = d.get("id.orig_h"), d.get("id.resp_h")
    if ts < 0 or not src or not dst or src == "-" or dst == "-":
        return None
    proto = str(d.get("proto", "")).lower()
    proto = proto if proto in ("tcp", "udp", "icmp") else "other"
    ports = proto in ("tcp", "udp")
    svc = d.get("service")
    # IP bytes when the log has them (orig_ip_bytes), else payload bytes
    b_out = _num(d.get("orig_ip_bytes"), -1)
    b_in = _num(d.get("resp_ip_bytes"), -1)
    if b_out < 0:
        b_out = _num(d.get("orig_bytes"))
    if b_in < 0:
        b_in = _num(d.get("resp_bytes"))
    return {
        "ts": datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "src_ip": src,
        "dst_ip": dst,
        "src_port": int(_num(d.get("id.orig_p"))) if ports else None,
        "dst_port": int(_num(d.get("id.resp_p"))) if ports else None,
        "protocol": proto,
        "service": None if svc in (None, "-", "") else str(svc).split(",")[0][:32],
        "duration_ms": round(_num(d.get("duration")) * 1000.0, 3),
        "bytes_out": int(b_out),
        "bytes_in": int(b_in),
        "packets_out": int(_num(d.get("orig_pkts"))),
        "packets_in": int(_num(d.get("resp_pkts"))),
        "conn_state": STATES.get(str(d.get("conn_state", "")), "OTH"),
    }


def conn_log_flows(path: str | Path, stats: Any | None = None) -> Iterator[dict[str, Any]]:
    """`stats` (a sensor.flows.ReadStats) counts data lines and flows, so reading nothing can be reported."""
    fields: list[str] | None = None
    sep = "\t"
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    raw = line.split(" ", 1)[1].strip()
                    sep = raw.encode().decode("unicode_escape") if raw.startswith("\\x") else raw
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                continue
            if stats is not None:
                stats.records += 1
            if line.startswith("{"):
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
            elif fields is not None:
                d = dict(zip(fields, line.split(sep), strict=False))
            else:
                continue
            r = _row(d)
            if r is not None:
                if stats is not None:
                    stats.flows += 1
                yield r

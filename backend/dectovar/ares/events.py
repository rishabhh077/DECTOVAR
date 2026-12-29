"""Normalised events as the engine sees them. No I/O, no database."""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Literal

_ALWAYS_INTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
]
_extra_internal: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []


def set_internal_cidrs(cidrs: list[str]) -> None:
    _extra_internal[:] = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    is_internal.cache_clear()


@lru_cache(maxsize=65536)
def is_internal(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _ALWAYS_INTERNAL) or any(a in n for n in _extra_internal)


def context_of(origin: str, run_id: str | None, sensor_id: str | None) -> str:
    """Contract: the context of an event is its run_id, or its sensor_id when live."""
    if run_id:
        return f"run:{run_id}"
    return f"sensor:{sensor_id or '-'}"


@dataclass(slots=True)
class Event:
    kind: Literal["flow", "auth"]
    id: str
    ts: float  # event time, epoch seconds
    src_ip: str
    dst_ip: str
    dst_port: int | None
    origin: str = "live"
    run_id: str | None = None
    sensor_id: str | None = None
    received_at: float = 0.0  # wall clock, epoch seconds; detection latency is measured from here
    # flow fields
    src_port: int | None = None
    protocol: str = "tcp"
    service: str | None = None
    duration_ms: float = 0.0
    bytes_out: int = 0
    bytes_in: int = 0
    packets_out: int = 0
    packets_in: int = 0
    conn_state: str = "SF"
    # auth fields
    username: str | None = None
    outcome: str | None = None
    context: str = field(default="")

    def __post_init__(self) -> None:
        if not self.context:
            self.context = context_of(self.origin, self.run_id, self.sensor_id)


def _ts(v: Any) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime):
        dt = v
    else:
        s = str(v)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def from_dict(kind: str, d: dict[str, Any], **meta: Any) -> Event:
    """Build an Event from a contract-shaped FlowIn/AuthIn/Flow/AuthEvent dict."""
    received = meta.get("received_at", d.get("received_at"))
    common = {
        "id": str(meta.get("id") or d.get("id") or uuid.uuid4()),
        "ts": _ts(d["ts"]),
        "src_ip": str(d["src_ip"]),
        "dst_ip": str(d["dst_ip"]),
        "dst_port": d.get("dst_port"),
        "origin": meta.get("origin", d.get("origin", "live")),
        "run_id": (str(meta.get("run_id") or d.get("run_id")) if (meta.get("run_id") or d.get("run_id")) else None),
        "sensor_id": (
            str(meta.get("sensor_id") or d.get("sensor_id")) if (meta.get("sensor_id") or d.get("sensor_id")) else None
        ),
        "received_at": _ts(received) if received is not None else _ts(d["ts"]),
    }
    if kind == "flow":
        return Event(
            kind="flow",
            src_port=d.get("src_port"),
            protocol=d.get("protocol", "tcp"),
            service=d.get("service"),
            duration_ms=float(d.get("duration_ms", 0.0)),
            bytes_out=int(d.get("bytes_out", 0)),
            bytes_in=int(d.get("bytes_in", 0)),
            packets_out=int(d.get("packets_out", 0)),
            packets_in=int(d.get("packets_in", 0)),
            conn_state=d.get("conn_state", "SF"),
            **common,
        )
    return Event(kind="auth", service=d.get("service"), username=d.get("username"), outcome=d.get("outcome"), **common)

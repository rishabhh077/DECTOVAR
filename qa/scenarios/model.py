"""Event and label types for ARMIN's labelled scenarios.

Events serialise to the contract's `FlowIn` and `AuthIn` (docs/CONTRACT.md, Telemetry).
Labels are QA-only and never sent to the API.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

Protocol = Literal["tcp", "udp", "icmp", "other"]
ConnState = Literal["S0", "SF", "REJ", "RSTO", "RSTR", "OTH"]
Outcome = Literal["success", "failure"]


def iso(ts: datetime) -> str:
    """ISO 8601 UTC with `Z`, millisecond precision."""
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


@dataclass(frozen=True, slots=True)
class FlowEvent:
    ts: datetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: Protocol
    service: str | None
    duration_ms: int
    bytes_out: int
    bytes_in: int
    packets_out: int
    packets_in: int
    conn_state: ConnState

    def to_contract(self) -> dict[str, object]:
        d = asdict(self)
        d["ts"] = iso(self.ts)
        return d


@dataclass(frozen=True, slots=True)
class AuthEvent:
    ts: datetime
    src_ip: str
    dst_ip: str
    dst_port: int | None
    service: str
    username: str | None
    outcome: Outcome

    def to_contract(self) -> dict[str, object]:
        d = asdict(self)
        d["ts"] = iso(self.ts)
        return d


Event = FlowEvent | AuthEvent


@dataclass(slots=True)
class Episode:
    """One labelled piece of activity. Every generated event belongs to exactly one episode.

    For an attack, an alert is a true positive for this episode when its `rule_id` is in
    `expected_rules`, its source matches, and its time range overlaps the episode (see
    `qa/scenarios/matching.py` and docs/qa/TEST_STRATEGY.md section 4).
    """

    id: str
    category: str
    attack: bool
    difficulty: Literal["normal", "hard"]
    description: str
    src_ips: list[str]
    dst_ips: list[str]
    expected_rules: list[str] = field(default_factory=list)
    tolerated_rules: list[str] = field(default_factory=list)
    params: dict[str, float | int | str] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list, repr=False)

    @property
    def start(self) -> datetime:
        return min(e.ts for e in self.events)

    @property
    def end(self) -> datetime:
        return max(e.ts for e in self.events)

    def label(self) -> dict[str, object]:
        flows = sum(isinstance(e, FlowEvent) for e in self.events)
        return {
            "id": self.id,
            "category": self.category,
            "attack": self.attack,
            "difficulty": self.difficulty,
            "description": self.description,
            "start": iso(self.start),
            "end": iso(self.end),
            "src_ips": sorted(set(self.src_ips)),
            "dst_ips": sorted(set(self.dst_ips)),
            "expected_rules": self.expected_rules,
            "tolerated_rules": self.tolerated_rules,
            "params": self.params,
            "flows": flows,
            "auth_events": len(self.events) - flows,
        }


def ms(seconds: float) -> timedelta:
    return timedelta(milliseconds=round(seconds * 1000))

"""LEVI, pure part: deduplicate candidates into alerts, score risk, attach recommendations.

Shared by the live pipeline and `offline.evaluate`, so both produce the same alerts.
"""

from __future__ import annotations

import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from dectovar.ares.engine import Candidate
from dectovar.ares.events import is_internal
from dectovar.ares.rules import QUIET_PERIOD_S, RULES

SEVERITY_POINTS = {"info": 10, "low": 25, "medium": 40, "high": 55, "critical": 70}
CLOSED_STATUSES = frozenset({"resolved", "false_positive"})


@dataclass
class AlertState:
    id: str
    rule_id: str
    module: str
    title: str
    description: str
    severity: str
    risk_score: int
    confidence: float
    status: str
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    first_seen: float
    last_seen: float
    created_at: float
    event_count: int
    detection_latency_ms: float
    mitre: dict[str, str] | None
    origin: str
    run_id: str | None
    context: str
    dedupe_key: str
    evidence: dict[str, Any]
    recommendations: list[dict[str, Any]]
    peak_ratio: float
    incident_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    dirty: bool = True


@dataclass
class Lookups:
    """Context the pure core cannot know by itself; the live pipeline fills these from the database."""

    asset_criticality: Callable[[str, str], int | None] = lambda ip, origin: None
    intel_listed: Callable[[str], bool] = lambda ip: False


def score(c: Candidate, lookups: Lookups) -> tuple[int, list[dict[str, Any]]]:
    factors: list[dict[str, Any]] = [
        {"label": f"Rule severity: {c.severity}", "points": SEVERITY_POINTS.get(c.severity, 25)}
    ]
    if c.ratio >= 10:
        factors.append({"label": "Observed at 10x the threshold or more", "points": 15})
    elif c.ratio >= 5:
        factors.append({"label": "Observed at 5x the threshold or more", "points": 10})
    elif c.ratio >= 2:
        factors.append({"label": "Observed at 2x the threshold or more", "points": 5})
    if c.src_ip and c.dst_ip and not is_internal(c.src_ip) and is_internal(c.dst_ip):
        factors.append({"label": "External source, internal target", "points": 5})
    if c.dst_ip and is_internal(c.dst_ip):
        crit = lookups.asset_criticality(c.dst_ip, c.origin)
        if crit is not None and crit >= 4:
            factors.append({"label": f"Target asset criticality {crit}", "points": 5 if crit == 4 else 10})
    for ip, role in ((c.src_ip, "source"), (c.dst_ip, "destination")):
        if ip and not is_internal(ip) and lookups.intel_listed(ip):
            factors.append({"label": f"The {role} is on a threat-intelligence list", "points": 15})
            break
    sources = c.extra.get("sources")
    if sources and len(sources) >= 20:
        factors.append({"label": f"{len(sources)} attacking sources", "points": 5})
    return min(100, sum(f["points"] for f in factors)), factors


_REC: dict[str, list[tuple[str, str, str, bool]]] = {
    "ares.port_scan.vertical": [
        (
            "verify-exposure",
            "Check which probed services are exposed",
            "List open ports on the target and close anything that should not be reachable from the source's network.",
            False,
        ),
        (
            "block-source",
            "Block the scanning source at the perimeter",
            "Stops further reconnaissance; harmless "
            "unless the source is a legitimate scanner (then add it to the rule's allowlist).",
            True,
        ),
    ],
    "ares.port_scan.horizontal": [
        (
            "check-source-host",
            "Examine the sweeping host",
            "An internal source sweeping a port is often compromised or running unauthorised tooling.",
            False,
        ),
        (
            "isolate-source",
            "Isolate the source host from the network",
            "Contains lateral movement while it is examined; interrupts its user.",
            True,
        ),
    ],
    "ares.brute_force.auth": [
        (
            "review-accounts",
            "Review the targeted accounts",
            "Check for lockouts and any successful login from the same source.",
            False,
        ),
        (
            "block-source",
            "Block the source address",
            "Stops the guessing; check it is not a shared NAT address first.",
            True,
        ),
        ("enforce-mfa", "Require MFA or keys on the service", "Makes password guessing ineffective.", False),
    ],
    "ares.brute_force.flow": [
        (
            "check-service-logs",
            "Read the service's own logs",
            "Confirm whether the sessions were failed logins.",
            False,
        ),
        ("block-source", "Block the source address", "Stops the attempts.", True),
    ],
    "ares.brute_force.success": [
        (
            "reset-credentials",
            "Reset the account's password and sessions",
            "The login followed a brute force and may be the attacker's.",
            True,
        ),
        (
            "review-session",
            "Review what the session did",
            "Check commands, file access and new connections from the target after the login.",
            False,
        ),
        ("isolate-target", "Isolate the target host", "Contains a possible intrusion; interrupts its service.", True),
    ],
    "ares.connection_rate": [
        (
            "identify-process",
            "Identify the process opening the connections",
            "Worm-like spreading and misconfigured software both look like this.",
            False,
        ),
        ("rate-limit-source", "Rate-limit or isolate the source", "Contains spreading; may interrupt service.", True),
    ],
    "ares.suspicious_port": [
        (
            "inspect-host",
            "Inspect the source host for a backdoor or bot",
            "Look for unknown processes holding the connection.",
            False,
        ),
        ("block-destination", "Block the destination address and port", "Cuts a possible command channel.", True),
    ],
    "ares.data_exfiltration": [
        (
            "confirm-transfer",
            "Confirm whether the transfer is authorised",
            "Backups and cloud sync are common causes; if authorised, allowlist the destination.",
            False,
        ),
        ("block-destination", "Block the destination", "Stops a possible exfiltration in progress.", True),
    ],
    "phantom.flow_anomaly": [
        (
            "review-flow",
            "Review the flow and its host",
            "The model flags behaviour unlike its baseline; it is not proof of an attack.",
            False,
        ),
    ],
    "cipher.indicator_match": [
        ("review-intel", "Review the intelligence entry", "Check the listing's category and age before acting.", False),
        ("block-indicator", "Block the listed address", "Stops traffic to a known-bad address.", True),
    ],
}


def recommendations(rule_id: str) -> list[dict[str, Any]]:
    return [
        {"id": f"{rule_id}:{rid}", "title": t, "rationale": r, "disruptive": d}
        for rid, t, r, d in _REC.get(rule_id, [])
    ]


def _evidence(c: Candidate, factors: list[dict[str, Any]]) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "summary": c.summary,
        "observations": c.observations,
        "risk_factors": factors,
        "sample_flow_ids": c.sample_flow_ids[-50:],
        "sample_auth_event_ids": c.sample_auth_event_ids[-50:],
    }
    if "features" in c.extra:
        ev["features"] = c.extra["features"]
    if "sources" in c.extra:
        ev["sources"] = c.extra["sources"]
    return ev


def _merge_ids(a: list[str], b: list[str]) -> list[str]:
    seen = dict.fromkeys(a)
    for x in b:
        seen[x] = None
    out = list(seen)
    return out[-50:]


class Deduper:
    """Contract: key = rule, context, src_ip (and dst_ip for per-target rules). Further activity updates the alert
    until 10 minutes of event time pass without any, or it is resolved or marked false positive."""

    def __init__(
        self, lookups: Lookups | None = None, clock: Callable[[], float] = time.time, max_active: int = 100_000
    ) -> None:
        self.lookups = lookups or Lookups()
        self.clock = clock
        self.active: OrderedDict[str, AlertState] = OrderedDict()
        self.max_active = max_active

    def forget(self, alert_id: str) -> None:
        for k, a in list(self.active.items()):
            if a.id == alert_id:
                del self.active[k]

    def set_status(self, alert_id: str, status: str) -> None:
        for k, a in list(self.active.items()):
            if a.id == alert_id:
                a.status = status
                if status in CLOSED_STATUSES:
                    del self.active[k]

    def drop_context(self, context: str) -> None:
        for k in [k for k, a in self.active.items() if a.context == context]:
            del self.active[k]

    def apply(self, c: Candidate) -> tuple[str, AlertState] | None:
        cur = self.active.get(c.dedupe_key)
        if cur is not None and (cur.status in CLOSED_STATUSES or c.trigger_ts - cur.last_seen > QUIET_PERIOD_S):
            del self.active[c.dedupe_key]
            cur = None
        if cur is not None:
            cur.last_seen = max(cur.last_seen, c.last_seen, c.trigger_ts)
            cur.first_seen = min(cur.first_seen, c.first_seen)
            cur.event_count += 1
            ev = cur.evidence
            ev["sample_flow_ids"] = _merge_ids(ev["sample_flow_ids"], c.sample_flow_ids[-5:])
            ev["sample_auth_event_ids"] = _merge_ids(ev["sample_auth_event_ids"], c.sample_auth_event_ids[-5:])
            if c.ratio > cur.peak_ratio:
                # keep the strongest observation as the evidence, with the thresholds of that moment
                risk, factors = score(c, self.lookups)
                cur.peak_ratio = c.ratio
                cur.description = c.description
                cur.confidence = max(cur.confidence, c.confidence)
                cur.risk_score = max(cur.risk_score, risk)
                ev["summary"], ev["observations"] = c.summary, c.observations
                if risk >= sum(f["points"] for f in ev["risk_factors"]):
                    ev["risk_factors"] = factors
                if "sources" in c.extra:
                    ev["sources"] = c.extra["sources"]
            cur.dirty = True
            self.active.move_to_end(c.dedupe_key)
            return "update", cur
        if not c.crossing:
            return None
        risk, factors = score(c, self.lookups)
        now = self.clock()
        a = AlertState(
            id=str(uuid.uuid4()),
            rule_id=c.rule_id,
            module=c.module,
            title=c.title,
            description=c.description,
            severity=c.severity,
            risk_score=risk,
            confidence=c.confidence,
            status="open",
            src_ip=c.src_ip,
            dst_ip=c.dst_ip,
            dst_port=c.dst_port,
            first_seen=c.first_seen,
            last_seen=max(c.last_seen, c.trigger_ts),
            created_at=now,
            event_count=c.event_count,
            detection_latency_ms=round(max(0.0, (now - c.trigger_received_at) * 1000.0), 3),
            mitre=RULES[c.rule_id].mitre if c.rule_id in RULES else None,
            origin=c.origin,
            run_id=c.run_id,
            context=c.context,
            dedupe_key=c.dedupe_key,
            evidence=_evidence(c, factors),
            recommendations=recommendations(c.rule_id),
            peak_ratio=c.ratio,
            extra=c.extra,
        )
        self.active[c.dedupe_key] = a
        while len(self.active) > self.max_active:
            self.active.popitem(last=False)
        return "create", a

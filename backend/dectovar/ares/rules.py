"""Rule catalogue: ids, metadata, parameters with defaults and bounds, MITRE mapping.

The catalogue covers every rule id in the contract, including PHANTOM's and CIPHER's, so that
`/rules` lists them and they share one configuration path.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

# Ports where repeated short sessions mean password guessing.
AUTH_PORTS = frozenset({21, 22, 23, 25, 110, 143, 389, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 5985, 5986})
# Ports commonly used by backdoors, C2 frameworks and IRC botnets.
SUSPICIOUS_PORTS = frozenset({1337, 4444, 4445, 5555, 6666, 6667, 6668, 6669, 12345, 27374, 31337, 54321})

QUIET_PERIOD_S = 600.0  # contract: an alert stays open for updates until 10 min of event time without activity


@dataclass(frozen=True)
class ParamSpec:
    key: str
    label: str
    default: float
    min: float
    max: float
    unit: str | None = None


@dataclass(frozen=True)
class RuleSpec:
    id: str
    module: str
    name: str
    description: str
    severity: str
    params: tuple[ParamSpec, ...]
    mitre: dict[str, str] | None
    per_target: bool  # dst_ip is part of the dedupe key
    enabled: bool = True  # on a fresh install, before any admin change

    def defaults(self) -> dict[str, float]:
        return {p.key: p.default for p in self.params}


def _m(tactic: str, tid: str, technique: str) -> dict[str, str]:
    return {"tactic": tactic, "technique_id": tid, "technique": technique}


P = ParamSpec
RULES: dict[str, RuleSpec] = {
    r.id: r
    for r in (
        RuleSpec(
            "ares.port_scan.vertical",
            "ares",
            "Vertical port scan",
            "One source probes many ports on one host. Counts distinct destination ports of probe-like "
            "connections (rejected, unanswered or reset) per source and destination pair, so a client "
            "reusing one port never counts.",
            "medium",
            (
                P("distinct_ports", "Distinct ports", 15, 3, 10000, "ports"),
                P("window_s", "Window", 900, 10, 86400, "s"),
            ),
            _m("Discovery", "T1046", "Network Service Discovery"),
            True,
        ),
        RuleSpec(
            "ares.port_scan.horizontal",
            "ares",
            "Horizontal sweep",
            "One source probes the same port on many hosts. Counts distinct destinations of probe-like "
            "connections per source and port; answered connections (normal traffic) are ignored.",
            "medium",
            (
                P("distinct_hosts", "Distinct hosts", 20, 3, 100000, "hosts"),
                P("window_s", "Window", 120, 10, 86400, "s"),
            ),
            _m("Discovery", "T1046", "Network Service Discovery"),
            False,
        ),
        RuleSpec(
            "ares.brute_force.auth",
            "ares",
            "Authentication brute force",
            "Failed logins from one source against one service on one host. A distributed variant raises "
            "one per-target alert (src_ip null) when many sources fail against one service.",
            "high",
            (
                P("failures", "Failures per source", 10, 2, 100000, "failures"),
                P("window_s", "Window", 300, 10, 86400, "s"),
                P("distributed_sources", "Distributed: sources", 10, 2, 100000, "sources"),
                P("distributed_failures", "Distributed: failures", 30, 2, 1000000, "failures"),
                P("distributed_window_s", "Distributed: window", 1800, 60, 86400, "s"),
            ),
            _m("Credential Access", "T1110", "Brute Force"),
            True,
        ),
        RuleSpec(
            "ares.brute_force.flow",
            "ares",
            "Brute force (flow pattern)",
            "Repeated short, completed sessions to a login service (SSH, RDP, SMB, databases …) without "
            "authentication logs. Skipped while authentication events are seen for the same pair.",
            "medium",
            (
                P("attempts", "Sessions per source", 15, 2, 100000, "sessions"),
                P("window_s", "Window", 120, 10, 86400, "s"),
                P("max_session_bytes", "Max bytes per session", 20000, 100, 10_000_000, "bytes"),
                P("distributed_sources", "Distributed: sources", 10, 2, 100000, "sources"),
                P("distributed_attempts", "Distributed: sessions", 30, 2, 1000000, "sessions"),
                P("distributed_window_s", "Distributed: window", 1800, 60, 86400, "s"),
            ),
            _m("Credential Access", "T1110", "Brute Force"),
            True,
        ),
        RuleSpec(
            "ares.brute_force.success",
            "ares",
            "Login after brute force",
            "A successful login from a source that had already crossed a brute-force threshold. Outranks "
            "the plain brute-force alert: it suggests a compromised account.",
            "critical",
            (P("lookback_s", "Look-back after the threshold", 3600, 60, 7 * 86400, "s"),),
            _m("Initial Access", "T1078", "Valid Accounts"),
            True,
        ),
        RuleSpec(
            "ares.connection_rate",
            "ares",
            "Connection rate",
            "One source opens connections far faster than normal hosts (worm-like spreading, floods).",
            "low",
            (
                P("connections", "Connections", 300, 10, 1_000_000, "connections"),
                P("window_s", "Window", 60, 5, 3600, "s"),
            ),
            _m("Impact", "T1498", "Network Denial of Service"),
            False,
        ),
        RuleSpec(
            "ares.suspicious_port",
            "ares",
            "Suspicious port",
            "An established connection to a port associated with backdoors, C2 frameworks or IRC botnets "
            f"({', '.join(str(p) for p in sorted(SUSPICIOUS_PORTS))}).",
            "high",
            (P("established_only", "Established connections only (1 = yes)", 1, 0, 1, None),),
            _m("Command and Control", "T1571", "Non-Standard Port"),
            True,
        ),
        RuleSpec(
            "ares.data_exfiltration",
            "ares",
            "Data exfiltration",
            "An internal host sends a large volume to one external host, much more than it receives.",
            "high",
            (
                P("bytes_mb", "Volume out", 200, 1, 1_000_000, "MB"),
                P("window_s", "Window", 1800, 60, 7 * 86400, "s"),
                P("min_ratio", "Out/in ratio", 10, 1, 10000, None),
            ),
            _m("Exfiltration", "T1048", "Exfiltration Over Alternative Protocol"),
            True,
        ),
        RuleSpec(
            "phantom.flow_anomaly",
            "phantom",
            "Flow anomaly",
            "The IsolationForest model scores the flow above its threshold. The evidence lists the features "
            "furthest from the median of normal training traffic; that is a distance from the median, "
            "not the model's own reasoning. Off by default: on DECTOVAR's own simulated harmless traffic the "
            "model flagged 324 of 362 flows, so its alerts would bury the real ones. Scores are still stored "
            "and shown under AI Analysis while the rule is off.",
            "medium",
            (P("min_score", "Minimum score (0 = model threshold)", 0, 0, 1, None),),
            None,
            True,
            enabled=False,  # decision 20 / D37
        ),
        RuleSpec(
            "cipher.indicator_match",
            "cipher",
            "Threat intelligence match",
            "A flow involves an address listed by a configured intelligence feed.",
            "high",
            (P("enabled_inbound", "Match inbound sources (1 = yes)", 1, 0, 1, None),),
            None,
            True,
        ),
    )
}


@dataclass
class RuleSettings:
    enabled: bool
    severity: str
    params: dict[str, float]
    allowlist: list[str] = field(default_factory=list)
    _nets: list[Any] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._nets = [ipaddress.ip_network(c, strict=False) for c in self.allowlist]

    def allowed(self, *ips: str | None) -> bool:
        """True when any of the addresses is in this rule's allowlist."""
        if not self._nets:
            return False
        for ip in ips:
            if not ip:
                continue
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(a.version == n.version and a in n for n in self._nets):
                return True
        return False


def default_settings() -> dict[str, RuleSettings]:
    return {rid: RuleSettings(spec.enabled, spec.severity, spec.defaults()) for rid, spec in RULES.items()}


def merge_settings(
    overrides: dict[str, dict[str, Any]] | None,
) -> dict[str, RuleSettings]:
    """Defaults overlaid with `{rule_id: {enabled?, severity?, params?, allowlist?}}`."""
    out = default_settings()
    for rid, o in (overrides or {}).items():
        if rid not in out:
            continue
        base = out[rid]
        params = dict(base.params)
        for k, v in (o.get("params") or {}).items():
            if k in params:
                params[k] = float(v)
        out[rid] = RuleSettings(
            enabled=bool(o.get("enabled", base.enabled)),
            severity=str(o.get("severity") or base.severity),
            params=params,
            allowlist=list(o.get("allowlist") or []),
        )
    return out

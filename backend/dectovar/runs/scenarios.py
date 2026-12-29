"""Synthetic scenarios. Deterministic per seed; event counts do not depend on the seed.

Internal addresses are in 10.42.0.0/16. External addresses come only from documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Nothing here sends a packet.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

SOURCE = "DECTOVAR synthetic generator (backend/dectovar/runs/scenarios.py); not captured from any network"

SSH_SRV = "10.42.0.10"
DB_SRV = "10.42.0.11"
FILE_SRV = "10.42.0.20"
DNS_SRV = "10.42.0.53"
WORKSTATIONS = [f"10.42.1.{i}" for i in range(10, 22)]
WEB = [f"203.0.113.{i}" for i in range(10, 40)]


@dataclass(frozen=True)
class RawEvent:
    t: float  # seconds from the start of the scenario
    kind: str  # flow | auth
    data: dict[str, Any]


def _flow(
    t: float,
    src: str,
    dst: str,
    dport: int | None,
    *,
    proto: str = "tcp",
    service: str | None = None,
    state: str = "SF",
    bout: int = 0,
    bin_: int = 0,
    dur: float = 0.0,
    sport: int | None = None,
    rng: random.Random,
) -> RawEvent:
    pk_out = max(1, bout // 1200) if bout else 1
    pk_in = (max(1, bin_ // 1200) if bin_ else 0) if state != "S0" else 0
    return RawEvent(
        t,
        "flow",
        {
            "src_ip": src,
            "dst_ip": dst,
            "src_port": sport if sport is not None else rng.randint(32768, 60999),
            "dst_port": dport,
            "protocol": proto,
            "service": service,
            "duration_ms": round(dur, 3),
            "bytes_out": bout,
            "bytes_in": bin_ if state != "S0" else 0,
            "packets_out": pk_out,
            "packets_in": pk_in,
            "conn_state": state,
        },
    )


def _auth(t: float, src: str, dst: str, user: str, outcome: str, service: str = "ssh", port: int = 22) -> RawEvent:
    return RawEvent(
        t,
        "auth",
        {"src_ip": src, "dst_ip": dst, "dst_port": port, "service": service, "username": user, "outcome": outcome},
    )


def background(rng: random.Random, duration: float, per_host_period: float = 6.0) -> list[RawEvent]:
    """Office traffic: web, DNS and file shares from each workstation, at a fixed count per host."""
    out: list[RawEvent] = []
    n = max(1, int(duration / per_host_period))
    for ws in WORKSTATIONS:
        for k in range(n):
            t = (k + rng.random()) * per_host_period
            choice = k % 6
            if choice in (0, 1, 2):
                out.append(
                    _flow(
                        t,
                        ws,
                        rng.choice(WEB),
                        443,
                        service="ssl",
                        bout=rng.randint(600, 4000),
                        bin_=rng.randint(4000, 250_000),
                        dur=rng.uniform(80, 4000),
                        rng=rng,
                    )
                )
            elif choice == 3:
                out.append(
                    _flow(
                        t,
                        ws,
                        DNS_SRV,
                        53,
                        proto="udp",
                        service="dns",
                        bout=rng.randint(40, 90),
                        bin_=rng.randint(80, 300),
                        dur=rng.uniform(1, 30),
                        rng=rng,
                    )
                )
            elif choice == 4:
                out.append(
                    _flow(
                        t,
                        ws,
                        FILE_SRV,
                        445,
                        service="smb",
                        bout=rng.randint(2000, 60_000),
                        bin_=rng.randint(10_000, 900_000),
                        dur=rng.uniform(200, 9000),
                        rng=rng,
                    )
                )
            else:
                out.append(
                    _flow(
                        t,
                        ws,
                        DB_SRV,
                        5432,
                        service="postgresql",
                        bout=rng.randint(500, 8000),
                        bin_=rng.randint(2000, 80_000),
                        dur=rng.uniform(20, 900),
                        rng=rng,
                    )
                )
    # an administrator signs in over SSH now and then
    for k in range(max(1, int(duration / 90))):
        t = (k + rng.random()) * 90
        out.append(
            _flow(
                t,
                WORKSTATIONS[0],
                SSH_SRV,
                22,
                service="ssh",
                bout=rng.randint(30_000, 200_000),
                bin_=rng.randint(50_000, 900_000),
                dur=rng.uniform(60_000, 600_000),
                rng=rng,
            )
        )
        out.append(_auth(t + 0.05, WORKSTATIONS[0], SSH_SRV, "admin", "success"))
    return out


def vertical_scan(
    rng: random.Random, t0: float, span: float, attacker: str, target: str, ports: int = 600
) -> list[RawEvent]:
    plist = rng.sample(range(1, 10_000), ports)
    out = []
    for i, p in enumerate(plist):
        t = t0 + span * i / ports
        state = "RSTO" if p in (22, 80, 443) else rng.choice(("REJ", "REJ", "S0"))
        out.append(
            _flow(t, attacker, target, p, state=state, bout=44, bin_=40 if state != "S0" else 0, dur=0.4, rng=rng)
        )
    return out


def brute_force(
    rng: random.Random, t0: float, span: float, attacker: str, target: str, attempts: int, users: list[str]
) -> list[RawEvent]:
    out = []
    for i in range(attempts):
        t = t0 + span * i / attempts + rng.uniform(0, span / attempts / 2)
        out.append(
            _flow(
                t,
                attacker,
                target,
                22,
                service="ssh",
                state=rng.choice(("SF", "RSTO")),
                bout=rng.randint(1500, 3200),
                bin_=rng.randint(2000, 4200),
                dur=rng.uniform(400, 2500),
                rng=rng,
            )
        )
        out.append(_auth(t + 0.3, attacker, target, rng.choice(users), "failure"))
    return out


def exfil(
    rng: random.Random, t0: float, span: float, src: str, dst: str, total_mb: int, flows: int, port: int = 443
) -> list[RawEvent]:
    per = total_mb * 1_000_000 // flows
    return [
        _flow(
            t0 + span * i / flows,
            src,
            dst,
            port,
            service="ssl",
            bout=per + rng.randint(-50_000, 50_000),
            bin_=rng.randint(8000, 40_000),
            dur=rng.uniform(5000, 20_000),
            rng=rng,
        )
        for i in range(flows)
    ]


def beacon(rng: random.Random, t0: float, span: float, src: str, dst: str, port: int, period: float) -> list[RawEvent]:
    n = int(span / period)
    return [
        _flow(
            t0 + i * period + rng.uniform(-1, 1),
            src,
            dst,
            port,
            bout=rng.randint(200, 600),
            bin_=rng.randint(100, 900),
            dur=rng.uniform(50, 400),
            rng=rng,
        )
        for i in range(n)
    ]


# ---------------------------------------------------------------------- scenarios


def gen_baseline(rng: random.Random) -> list[RawEvent]:
    return background(rng, 180)


def gen_port_scan(rng: random.Random) -> list[RawEvent]:
    return background(rng, 120) + vertical_scan(rng, 40, 25, "198.51.100.23", SSH_SRV, ports=600)


def gen_horizontal_sweep(rng: random.Random) -> list[RawEvent]:
    src = WORKSTATIONS[7]
    out = background(rng, 150)
    for i in range(120):
        t = 50 + 60 * i / 120
        state = rng.choice(("S0", "S0", "REJ"))
        out.append(
            _flow(
                t,
                src,
                f"10.42.2.{i + 1}",
                445,
                state=state,
                bout=44,
                bin_=40 if state == "REJ" else 0,
                dur=0.3,
                rng=rng,
            )
        )
    return out


def gen_ssh_brute_force(rng: random.Random) -> list[RawEvent]:
    return background(rng, 210) + brute_force(
        rng, 30, 150, "198.51.100.77", SSH_SRV, 140, ["root", "admin", "oracle", "ubuntu", "test", "deploy"]
    )


def gen_credential_compromise(rng: random.Random) -> list[RawEvent]:
    att = "203.0.113.45"
    out = background(rng, 240) + brute_force(rng, 30, 100, att, SSH_SRV, 70, ["deploy"])
    out.append(_flow(140, att, SSH_SRV, 22, service="ssh", bout=180_000, bin_=2_400_000, dur=95_000, rng=rng))
    out.append(_auth(140.3, att, SSH_SRV, "deploy", "success"))
    return out


def gen_data_exfiltration(rng: random.Random) -> list[RawEvent]:
    return background(rng, 300) + exfil(rng, 30, 250, WORKSTATIONS[9], "203.0.113.200", 900, 36)


def gen_multi_stage(rng: random.Random) -> list[RawEvent]:
    att = "198.51.100.66"
    out = background(rng, 420)
    out += vertical_scan(rng, 20, 20, att, SSH_SRV, ports=400)
    out += brute_force(rng, 60, 90, att, SSH_SRV, 80, ["root", "admin", "deploy"])
    out.append(_flow(160, att, SSH_SRV, 22, service="ssh", bout=90_000, bin_=1_800_000, dur=200_000, rng=rng))
    out.append(_auth(160.3, att, SSH_SRV, "deploy", "success"))
    out += beacon(rng, 190, 220, SSH_SRV, att, 4444, 20)
    out += exfil(rng, 220, 180, SSH_SRV, att, 650, 24)
    return out


@dataclass(frozen=True)
class ScenarioDef:
    id: str
    name: str
    description: str
    duration_s: float
    expected_rules: tuple[str, ...]
    attack: bool
    gen: Any
    kind: str = "simulation"


SCENARIOS: dict[str, ScenarioDef] = {
    s.id: s
    for s in (
        ScenarioDef(
            "baseline",
            "Baseline office traffic",
            "Twelve workstations browse, resolve names, use file shares and a database; an administrator "
            "signs in over SSH. No attack: nothing should alert.",
            180,
            (),
            False,
            gen_baseline,
        ),
        ScenarioDef(
            "port_scan",
            "Vertical port scan",
            "An external host probes 600 ports on the SSH server in 25 seconds, over normal traffic.",
            120,
            ("ares.port_scan.vertical",),
            True,
            gen_port_scan,
        ),
        ScenarioDef(
            "horizontal_sweep",
            "Horizontal SMB sweep",
            "A compromised workstation probes port 445 on 120 internal addresses in a minute.",
            150,
            ("ares.port_scan.horizontal",),
            True,
            gen_horizontal_sweep,
        ),
        ScenarioDef(
            "ssh_brute_force",
            "SSH brute force",
            "An external host tries 140 SSH logins with common account names over two and a half minutes.",
            210,
            ("ares.brute_force.auth",),
            True,
            gen_ssh_brute_force,
        ),
        ScenarioDef(
            "credential_compromise",
            "Credential compromise",
            "70 failed logins for one account, then a successful login and a long session.",
            240,
            ("ares.brute_force.auth", "ares.brute_force.success"),
            True,
            gen_credential_compromise,
        ),
        ScenarioDef(
            "data_exfiltration",
            "Data exfiltration",
            "A workstation uploads 900 MB to one external host over four minutes.",
            300,
            ("ares.data_exfiltration",),
            True,
            gen_data_exfiltration,
        ),
        ScenarioDef(
            "multi_stage",
            "Multi-stage intrusion",
            "Scan, SSH brute force, successful login, a beacon on port 4444 and a 650 MB upload, all by "
            "one attacker against one server. Correlation should make one incident of it.",
            420,
            (
                "ares.port_scan.vertical",
                "ares.brute_force.auth",
                "ares.brute_force.success",
                "ares.suspicious_port",
                "ares.data_exfiltration",
            ),
            True,
            gen_multi_stage,
        ),
    )
}


def generate(scenario_id: str, seed: int) -> list[RawEvent]:
    s = SCENARIOS[scenario_id]
    events = s.gen(random.Random(f"{scenario_id}:{seed}"))
    events = [e for e in events if 0.0 <= e.t <= s.duration_s]
    order = {"flow": 0, "auth": 1}
    events.sort(key=lambda e: (e.t, order[e.kind]))
    return events


_COUNTS: dict[str, int] = {}


def event_count(scenario_id: str) -> int:
    if scenario_id not in _COUNTS:
        _COUNTS[scenario_id] = len(generate(scenario_id, 0))
    return _COUNTS[scenario_id]

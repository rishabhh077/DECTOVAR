"""Episode generators: attacks, attacks that hide, and benign traffic that looks bad.

Written from docs/CONTRACT.md and general knowledge of the attacks, without reading
`backend/dectovar/ares`. Parameters are drawn from ranges per seed so a tuning seed and a
held-out seed differ in sizes, rates, addresses and timing, not only in noise.

External addresses come only from documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24). Internal addresses are in 10.20.0.0/16.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .model import AuthEvent, ConnState, Episode, Event, FlowEvent, Protocol, ms

# ---------------------------------------------------------------- network plan

RESOLVER = "10.20.0.2"
MONITOR = "10.20.0.5"
SSH_SERVER = "10.20.0.10"
FILE_SERVER = "10.20.0.11"
RDP_SERVER = "10.20.0.12"
WEB_SERVER = "10.20.0.13"
BACKUP_SERVER = "10.20.0.30"
NAT_GATEWAY = "10.20.9.1"
SERVERS = [f"10.20.0.{i}" for i in range(10, 30)]
SWEEP_SUBNET = "10.20.3"

BENIGN_EXTERNAL = [f"203.0.113.{i}" for i in range(1, 151)] + [f"198.51.100.{i}" for i in range(1, 101)]
ATTACKER_POOL = [f"198.51.100.{i}" for i in range(101, 251)] + [f"203.0.113.{i}" for i in range(151, 251)]
DISTRIBUTED_POOL = [f"192.0.2.{i}" for i in range(1, 255)]

USERNAMES = ["alice", "bob", "carol", "dmitri", "eun-ji", "farah", "gopal", "hana"]
SPRAY_NAMES = ["root", "admin", "test", "oracle", "ubuntu", "user", "postgres", "git", "pi", "guest"]


def eph(rng: random.Random) -> int:
    return rng.randint(49152, 65535)


@dataclass
class Context:
    rng: random.Random
    t0: datetime
    duration: timedelta
    workstations: list[str]
    _free_ws: list[str] = field(default_factory=list)
    _free_attackers: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._free_ws = list(self.workstations)
        self.rng.shuffle(self._free_ws)
        self._free_attackers = list(ATTACKER_POOL)
        self.rng.shuffle(self._free_attackers)

    def take_workstation(self) -> str:
        """A workstation that also has ordinary background traffic: the attack hides in it."""
        return self._free_ws.pop()

    def take_attacker(self) -> str:
        return self._free_attackers.pop()

    def start_for(self, span: timedelta) -> datetime:
        margin = timedelta(minutes=5)
        latest = self.duration - span - margin
        if latest <= margin:
            raise ValueError(f"dataset too short for an episode of {span}")
        offset = self.rng.uniform(margin.total_seconds(), latest.total_seconds())
        return self.t0 + timedelta(seconds=offset)


def flow(
    ts: datetime, src: str, dst: str, sport: int | None, dport: int | None, proto: Protocol,
    service: str | None, dur_s: float, b_out: int, b_in: int, p_out: int, p_in: int, state: ConnState,
) -> FlowEvent:
    return FlowEvent(ts, src, dst, sport, dport, proto, service, max(0, round(dur_s * 1000)),
                     b_out, b_in, p_out, p_in, state)


def probe(rng: random.Random, ts: datetime, src: str, dst: str, port: int, open_ports: set[int]) -> FlowEvent:
    """A SYN probe: open ports answer (SF with a tiny exchange or RSTO), closed ones REJ, filtered S0."""
    if port in open_ports:
        return flow(ts, src, dst, eph(rng), port, "tcp", None, rng.uniform(0.001, 0.02), 44, 44, 1, 1, "RSTO")
    if rng.random() < 0.7:
        return flow(ts, src, dst, eph(rng), port, "tcp", None, rng.uniform(0.0005, 0.005), 44, 40, 1, 1, "REJ")
    return flow(ts, src, dst, eph(rng), port, "tcp", None, 0, 44, 0, 1, 0, "S0")


# ---------------------------------------------------------------- background


def background(ctx: Context) -> list[Episode]:
    """Ordinary office traffic, one benign episode per workstation and one for admin SSH."""
    rng, out = ctx.rng, []
    end = ctx.t0 + ctx.duration
    for ws in ctx.workstations:
        ev: list[Event] = []
        t = ctx.t0 + timedelta(seconds=rng.uniform(0, 30))
        while t < end:
            r = rng.random()
            if r < 0.55:
                dst = rng.choice(BENIGN_EXTERNAL)
                ev.append(flow(t, ws, dst, eph(rng), 443, "tcp", "ssl", rng.uniform(0.2, 40),
                               rng.randint(800, 30_000), rng.randint(2_000, 900_000),
                               rng.randint(6, 80), rng.randint(6, 700), "SF"))
            elif r < 0.85:
                ev.append(flow(t, ws, RESOLVER, eph(rng), 53, "udp", "dns", rng.uniform(0.001, 0.05),
                               rng.randint(60, 90), rng.randint(90, 300), 1, 1, "SF"))
            elif r < 0.95:
                ev.append(flow(t, ws, FILE_SERVER, eph(rng), 445, "tcp", "smb", rng.uniform(0.5, 30),
                               rng.randint(1_000, 200_000), rng.randint(1_000, 5_000_000),
                               rng.randint(10, 200), rng.randint(10, 4000), "SF"))
            else:
                ev.append(flow(t, ws, WEB_SERVER, eph(rng), 443, "tcp", "ssl", rng.uniform(0.1, 5),
                               rng.randint(500, 5_000), rng.randint(2_000, 80_000), 5, 20, "SF"))
            t += timedelta(seconds=rng.expovariate(1 / 25))
        out.append(Episode(f"bg-{ws}", "background", False, "normal", f"Office traffic from {ws}",
                           [ws], [], events=ev))

    # Admins SSH to servers a few times an hour; a rare single typo.
    admins = ctx.rng.sample(ctx.workstations, 3)
    ev = []
    t = ctx.t0 + timedelta(minutes=rng.uniform(1, 10))
    while t < end:
        a, srv = rng.choice(admins), rng.choice(SERVERS)
        user = rng.choice(USERNAMES)
        if rng.random() < 0.1:
            ev.append(AuthEvent(t, a, srv, 22, "ssh", user, "failure"))
            t += ms(rng.uniform(3, 8))
        ev.append(AuthEvent(t, a, srv, 22, "ssh", user, "success"))
        ev.append(flow(t, a, srv, eph(rng), 22, "tcp", "ssh", rng.uniform(30, 1800),
                       rng.randint(5_000, 200_000), rng.randint(10_000, 2_000_000), 100, 300, "SF"))
        t += timedelta(minutes=rng.uniform(8, 25))
    out.append(Episode("bg-admin-ssh", "background", False, "normal", "Admins logging in to servers",
                       admins, [], events=ev))
    return out


# ---------------------------------------------------------------- attacks


def vertical_scan(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_attacker(), rng.choice(SERVERS)
    n_ports = rng.randint(300, 1200)
    span_s = rng.uniform(8, 60)
    ports = rng.sample(range(1, 10_000), n_ports)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev = [probe(rng, t + ms(span_s * i / n_ports), src, dst, p, {22, 443}) for i, p in enumerate(ports)]
    return Episode("atk-vertical-scan", "port_scan_vertical", True, "normal",
                   f"External host probes {n_ports} ports on one server in {span_s:.0f} s",
                   [src], [dst], ["ares.port_scan.vertical"], ["ares.connection_rate"],
                   {"ports": n_ports, "span_s": round(span_s, 1)}, ev)


def slow_scan(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_attacker(), rng.choice(SERVERS)
    n_ports = rng.randint(40, 90)
    gap_s = rng.uniform(25, 60)
    t = ctx.start_for(timedelta(seconds=gap_s * n_ports * 1.3))
    ev: list[Event] = []
    for p in rng.sample(range(1, 1024), n_ports):
        ev.append(probe(rng, t, src, dst, p, {22}))
        t += ms(gap_s * rng.uniform(0.7, 1.3))
    return Episode("atk-slow-scan", "port_scan_slow", True, "hard",
                   f"Low-and-slow scan: {n_ports} ports, one every ~{gap_s:.0f} s",
                   [src], [dst], ["ares.port_scan.vertical"], [],
                   {"ports": n_ports, "gap_s": round(gap_s, 1)}, ev)


def horizontal_sweep(ctx: Context) -> Episode:
    rng = ctx.rng
    src = ctx.take_workstation()
    port = rng.choice([445, 3389, 22, 5985])
    n_hosts = rng.randint(60, 250)
    span_s = rng.uniform(20, 180)
    hosts = [f"{SWEEP_SUBNET}.{i}" for i in rng.sample(range(1, 255), n_hosts)]
    live = set(rng.sample(hosts, max(1, n_hosts // 10)))
    t = ctx.start_for(timedelta(seconds=span_s))
    ev = [probe(rng, t + ms(span_s * i / n_hosts), src, h, port, {port} if h in live else set())
          for i, h in enumerate(hosts)]
    return Episode("atk-horizontal-sweep", "port_scan_horizontal", True, "normal",
                   f"Compromised workstation sweeps {n_hosts} internal hosts on port {port}",
                   [src], hosts, ["ares.port_scan.horizontal"], ["ares.connection_rate"],
                   {"hosts": n_hosts, "port": port, "span_s": round(span_s, 1)}, ev)


def ssh_brute_force(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_attacker(), SSH_SERVER
    n = rng.randint(60, 400)
    span_s = rng.uniform(60, 600)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = []
    for i in range(n):
        ts = t + ms(span_s * i / n)
        ev.append(flow(ts, src, dst, eph(rng), 22, "tcp", "ssh", rng.uniform(0.5, 3),
                       rng.randint(1_500, 3_500), rng.randint(2_000, 4_000), 12, 12, "SF"))
        ev.append(AuthEvent(ts + ms(0.3), src, dst, 22, "ssh", rng.choice(SPRAY_NAMES), "failure"))
    return Episode("atk-ssh-brute", "brute_force_auth", True, "normal",
                   f"{n} failed SSH logins from one source in {span_s:.0f} s",
                   [src], [dst], ["ares.brute_force.auth"], ["ares.brute_force.flow", "ares.connection_rate"],
                   {"attempts": n, "span_s": round(span_s, 1)}, ev)


def flow_only_brute_force(ctx: Context) -> Episode:
    """RDP guessing seen only as flows: no authentication log reaches DECTOVAR."""
    rng = ctx.rng
    src, dst = ctx.take_attacker(), RDP_SERVER
    n = rng.randint(80, 300)
    span_s = rng.uniform(120, 600)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = [
        flow(t + ms(span_s * i / n), src, dst, eph(rng), 3389, "tcp", "rdp", rng.uniform(1, 4),
             rng.randint(2_000, 5_000), rng.randint(3_000, 9_000), 15, 15, rng.choice(["SF", "RSTO"]))
        for i in range(n)
    ]
    return Episode("atk-rdp-flow-brute", "brute_force_flow", True, "normal",
                   f"{n} short RDP sessions from one source in {span_s:.0f} s, no auth log",
                   [src], [dst], ["ares.brute_force.flow"], ["ares.connection_rate"],
                   {"attempts": n, "span_s": round(span_s, 1)}, ev)


def distributed_brute_force(ctx: Context) -> Episode:
    rng = ctx.rng
    dst = SSH_SERVER
    n_src = rng.randint(25, 60)
    per_src = rng.randint(2, 4)
    span_s = rng.uniform(900, 2400)
    sources = rng.sample(DISTRIBUTED_POOL, n_src)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = []
    for s in sources:
        for _ in range(per_src):
            ts = t + ms(rng.uniform(0, span_s))
            ev.append(flow(ts, s, dst, eph(rng), 22, "tcp", "ssh", rng.uniform(0.5, 3), 2_500, 3_000, 12, 12, "SF"))
            ev.append(AuthEvent(ts + ms(0.3), s, dst, 22, "ssh", rng.choice(USERNAMES), "failure"))
    return Episode("atk-distributed-brute", "brute_force_distributed", True, "hard",
                   f"{n_src} sources x {per_src} failures against one SSH server over {span_s / 60:.0f} min",
                   sources, [dst], ["ares.brute_force.auth", "ares.brute_force.flow"], [],
                   {"sources": n_src, "per_source": per_src, "span_s": round(span_s, 1)}, ev)


def credential_compromise(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_attacker(), SSH_SERVER
    n_fail = rng.randint(25, 150)
    span_s = rng.uniform(60, 300)
    user = rng.choice(USERNAMES)
    t = ctx.start_for(timedelta(seconds=span_s + 1200))
    ev: list[Event] = []
    for i in range(n_fail):
        ts = t + ms(span_s * i / n_fail)
        ev.append(flow(ts, src, dst, eph(rng), 22, "tcp", "ssh", 1.2, 2_400, 3_100, 12, 12, "SF"))
        ev.append(AuthEvent(ts + ms(0.3), src, dst, 22, "ssh", user, "failure"))
    ts = t + ms(span_s + rng.uniform(2, 20))
    ev.append(AuthEvent(ts, src, dst, 22, "ssh", user, "success"))
    ev.append(flow(ts, src, dst, eph(rng), 22, "tcp", "ssh", rng.uniform(300, 1200),
                   rng.randint(50_000, 400_000), rng.randint(2_000_000, 40_000_000), 900, 30_000, "SF"))
    return Episode("atk-credential-compromise", "credential_compromise", True, "normal",
                   f"{n_fail} failures for '{user}' then a successful login and a long session",
                   [src], [dst], ["ares.brute_force.success"], ["ares.brute_force.auth", "ares.brute_force.flow"],
                   {"failures": n_fail, "span_s": round(span_s, 1)}, ev)


def exfiltration(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_workstation(), ctx.take_attacker()
    total = rng.randint(800, 6_000) * 1_000_000
    n = rng.randint(8, 40)
    span_s = rng.uniform(300, 1800)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = [
        flow(t + ms(span_s * i / n), src, dst, eph(rng), 443, "tcp", "ssl", span_s / n * 0.9,
             total // n, rng.randint(20_000, 200_000), total // n // 1400, 2_000, "SF")
        for i in range(n)
    ]
    return Episode("atk-exfiltration", "data_exfiltration", True, "normal",
                   f"Workstation uploads {total / 1e9:.1f} GB to one external host over {span_s / 60:.0f} min",
                   [src], [dst], ["ares.data_exfiltration"], [],
                   {"bytes_out": total, "flows": n, "span_s": round(span_s, 1)}, ev)


def suspicious_port_beacon(ctx: Context) -> Episode:
    rng = ctx.rng
    src, dst = ctx.take_workstation(), ctx.take_attacker()
    port = rng.choice([4444, 6667, 31337, 1337])
    n = rng.randint(10, 40)
    period = rng.uniform(30, 120)
    t = ctx.start_for(timedelta(seconds=period * n))
    ev: list[Event] = [
        flow(t + ms(period * i + rng.uniform(-2, 2)), src, dst, eph(rng), port, "tcp", None, 0.3,
             rng.randint(200, 600), rng.randint(100, 400), 4, 3, "SF")
        for i in range(n)
    ]
    return Episode("atk-suspicious-port", "suspicious_port", True, "normal",
                   f"Workstation beacons to an external host on port {port} every ~{period:.0f} s",
                   [src], [dst], ["ares.suspicious_port"], [],
                   {"port": port, "beacons": n, "period_s": round(period, 1)}, ev)


def connection_flood(ctx: Context) -> Episode:
    """Worm-like spread: one host opens a very high rate of connections to many addresses."""
    rng = ctx.rng
    src = ctx.take_workstation()
    n = rng.randint(800, 3_000)
    span_s = rng.uniform(30, 120)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = []
    for i in range(n):
        dst = f"10.20.{rng.randint(4, 8)}.{rng.randint(1, 254)}"
        ev.append(probe(rng, t + ms(span_s * i / n), src, dst, rng.choice([80, 445, 8080]), set()))
    return Episode("atk-connection-flood", "connection_rate", True, "normal",
                   f"{n} connection attempts from one host in {span_s:.0f} s",
                   [src], [], ["ares.connection_rate"], ["ares.port_scan.horizontal"],
                   {"attempts": n, "span_s": round(span_s, 1)}, ev)


# ---------------------------------------------------------------- benign that looks bad


def monitoring_poller(ctx: Context) -> Episode:
    rng = ctx.rng
    targets = SERVERS + rng.sample(ctx.workstations, min(20, len(ctx.workstations)))
    period = rng.choice([30, 60])
    span_s = rng.uniform(1800, 3600)
    t0 = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = []
    t = t0
    while t < t0 + timedelta(seconds=span_s):
        for i, h in enumerate(targets):
            ts = t + ms(i * 0.05)
            ev.append(flow(ts, MONITOR, h, eph(rng), 161, "udp", "snmp", 0.01, 120, 400, 1, 1, "SF"))
            ev.append(flow(ts + ms(0.01), MONITOR, h, eph(rng), 9100, "tcp", "http", 0.05, 300, 12_000, 5, 8, "SF"))
        t += timedelta(seconds=period)
    return Episode("ben-monitoring", "benign_monitoring", False, "hard",
                   f"Monitoring host polls {len(targets)} machines on 161/udp and 9100/tcp every {period} s",
                   [MONITOR], targets, params={"targets": len(targets), "period_s": period}, events=ev)


def password_typos(ctx: Context) -> Episode:
    rng = ctx.rng
    src, user = ctx.take_workstation(), rng.choice(USERNAMES)
    t = ctx.start_for(timedelta(minutes=2))
    ev: list[Event] = []
    for _ in range(4):
        ev.append(AuthEvent(t, src, SSH_SERVER, 22, "ssh", user, "failure"))
        ev.append(flow(t, src, SSH_SERVER, eph(rng), 22, "tcp", "ssh", 2.0, 2_400, 3_100, 12, 12, "SF"))
        t += ms(rng.uniform(4, 15))
    ev.append(AuthEvent(t, src, SSH_SERVER, 22, "ssh", user, "success"))
    ev.append(flow(t, src, SSH_SERVER, eph(rng), 22, "tcp", "ssh", 900, 80_000, 600_000, 400, 900, "SF"))
    return Episode("ben-password-typos", "benign_typos", False, "hard",
                   f"'{user}' mistypes the password four times, then logs in", [src], [SSH_SERVER], events=ev)


def nat_gateway(ctx: Context) -> Episode:
    rng = ctx.rng
    span_s = rng.uniform(900, 1800)
    rate = rng.uniform(1.5, 4)
    t0 = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = []
    t = t0
    while t < t0 + timedelta(seconds=span_s):
        port = rng.choices([443, 80, 53, 123], [80, 10, 8, 2])[0]
        proto: Protocol = "udp" if port in (53, 123) else "tcp"
        ev.append(flow(t, NAT_GATEWAY, rng.choice(BENIGN_EXTERNAL), eph(rng), port, proto, None,
                       rng.uniform(0.05, 30), rng.randint(300, 40_000), rng.randint(500, 2_000_000),
                       rng.randint(2, 60), rng.randint(2, 1500), "SF"))
        t += ms(rng.expovariate(rate))
    return Episode("ben-nat-gateway", "benign_nat", False, "hard",
                   f"Guest-Wi-Fi NAT gateway: ~{rate:.1f} flows/s to many external hosts",
                   [NAT_GATEWAY], [], params={"flows_per_s": round(rate, 2)}, events=ev)


def nightly_backup(ctx: Context) -> Episode:
    rng = ctx.rng
    dst = "203.0.113.200"
    total = rng.randint(5, 30) * 1_000_000_000
    n = rng.randint(20, 60)
    span_s = rng.uniform(1200, 2400)
    t = ctx.start_for(timedelta(seconds=span_s))
    ev: list[Event] = [
        flow(t + ms(span_s * i / n), BACKUP_SERVER, dst, eph(rng), 443, "tcp", "ssl", span_s / n * 0.95,
             total // n, 50_000, total // n // 1400, 3_000, "SF")
        for i in range(n)
    ]
    return Episode("ben-nightly-backup", "benign_backup", False, "hard",
                   f"Backup server sends {total / 1e9:.0f} GB to the offsite backup provider",
                   [BACKUP_SERVER], [dst], params={"bytes_out": total}, events=ev)


def browser_burst(ctx: Context) -> Episode:
    rng = ctx.rng
    src = ctx.take_workstation()
    cdns = rng.sample(BENIGN_EXTERNAL, rng.randint(8, 20))
    t = ctx.start_for(timedelta(minutes=10))
    ev: list[Event] = []
    for _ in range(rng.randint(3, 6)):  # a few page loads
        for _ in range(rng.randint(30, 80)):
            ev.append(flow(t + ms(rng.uniform(0, 4)), src, rng.choice(cdns), eph(rng), 443, "tcp", "ssl",
                           rng.uniform(0.05, 3), rng.randint(500, 3_000), rng.randint(2_000, 400_000),
                           5, 30, rng.choice(["SF", "SF", "SF", "RSTO"])))
        t += timedelta(seconds=rng.uniform(30, 120))
    return Episode("ben-browser-burst", "benign_browser", False, "hard",
                   "Browser loads heavy pages: dozens of parallel HTTPS connections in a few seconds",
                   [src], cdns, events=ev)


ATTACKS: list[Callable[[Context], Episode]] = [
    vertical_scan, slow_scan, horizontal_sweep, ssh_brute_force, flow_only_brute_force,
    distributed_brute_force, credential_compromise, exfiltration, suspicious_port_beacon, connection_flood,
]
BENIGN: list[Callable[[Context], Episode]] = [
    monitoring_poller, password_typos, nat_gateway, nightly_backup, browser_burst,
]

"""Packets to flows: bidirectional 5-tuple aggregation with Zeek-style connection states.

The originator is the sender of the first packet seen (for TCP, the sender of a bare SYN when there is one).
`bytes_*` count IP bytes (header included), like Zeek's `orig_ip_bytes`, and `out` is originator to responder.

Connection states, as in Zeek's conn.log, reduced to the contract's six:
  S0    attempt seen, no reply                 REJ   attempt rejected (reset, no SYN-ACK)
  SF    established (TCP) or two-way (UDP/ICMP) RSTO  established, then reset by the originator
  OTH   no SYN seen: picked up mid-stream      RSTR  established, then reset by the responder
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

TCP_IDLE_S = 60.0
UDP_IDLE_S = 30.0
OTHER_IDLE_S = 30.0
TCP_CLOSED_GRACE_S = 2.0  # keep a closed TCP flow briefly for the last ACKs
ACTIVE_TIMEOUT_S = 300.0  # long connections are reported in pieces, like a NetFlow active timeout
MAX_FLOWS = 200_000  # bounded memory: when full, the idlest flows are flushed early

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10

SERVICES = {
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http",
    8443: "https",
}


@dataclass(slots=True)
class Packet:
    ts: float
    src: str
    dst: str
    proto: str  # tcp | udp | icmp | other
    sport: int | None
    dport: int | None
    length: int  # IP bytes
    flags: int = 0  # TCP flags


@dataclass(slots=True)
class _Flow:
    proto: str
    orig: str
    resp: str
    oport: int | None
    rport: int | None
    first: float
    last: float
    b_out: int = 0
    b_in: int = 0
    p_out: int = 0
    p_in: int = 0
    syn: bool = False  # originator SYN
    synack: bool = False
    rst_o: bool = False
    rst_r: bool = False
    fin: bool = False
    closed_at: float | None = None

    def state(self) -> str:
        if self.proto != "tcp":
            return "SF" if self.p_in and self.p_out else "S0"
        if not self.syn:
            return "OTH"
        if not self.synack:
            if self.rst_r:
                return "REJ"
            return "S0"
        if self.rst_o:
            return "RSTO"
        if self.rst_r:
            return "RSTR"
        return "SF"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class FlowTracker:
    def __init__(self, *, max_flows: int = MAX_FLOWS) -> None:
        self.flows: dict[tuple[Any, ...], _Flow] = {}
        self.max_flows = max_flows
        self.packets = 0
        self.skipped = 0

    @staticmethod
    def _key(p: Packet) -> tuple[Any, ...]:
        a, b = (p.src, p.sport or 0), (p.dst, p.dport or 0)
        return (p.proto, *(a + b if a <= b else b + a))

    def add(self, p: Packet) -> list[dict[str, Any]]:
        """Account one packet; returns flows that finished because of it (idle or active timeouts are separate)."""
        self.packets += 1
        out: list[dict[str, Any]] = []
        k = self._key(p)
        f = self.flows.get(k)
        if f is not None and (
            f.closed_at is not None and p.ts - f.closed_at > TCP_CLOSED_GRACE_S or p.ts - f.first > ACTIVE_TIMEOUT_S
        ):
            out.append(self._emit(self.flows.pop(k)))
            f = None
        if f is None:
            if len(self.flows) >= self.max_flows:
                out.extend(self.expire(p.ts, force=max(1, self.max_flows // 10)))
            orig_is_src = True
            if p.proto == "tcp" and (p.flags & SYN) and (p.flags & ACK):
                orig_is_src = False  # a SYN-ACK first: the responder is the source
            o, r = (p.src, p.dst) if orig_is_src else (p.dst, p.src)
            op, rp = (p.sport, p.dport) if orig_is_src else (p.dport, p.sport)
            f = _Flow(p.proto, o, r, op, rp, p.ts, p.ts)
            self.flows[k] = f
        from_orig = p.src == f.orig and (p.sport == f.oport or p.proto not in ("tcp", "udp"))
        f.last = max(f.last, p.ts)
        if from_orig:
            f.b_out += p.length
            f.p_out += 1
        else:
            f.b_in += p.length
            f.p_in += 1
        if p.proto == "tcp":
            if p.flags & SYN and not p.flags & ACK and from_orig:
                f.syn = True
            if p.flags & SYN and p.flags & ACK and not from_orig:
                f.synack = True
            if p.flags & RST:
                if from_orig:
                    f.rst_o = True
                else:
                    f.rst_r = True
                f.closed_at = p.ts
            if p.flags & FIN:
                f.fin = True
                if f.closed_at is None and f.p_in and f.p_out:
                    f.closed_at = p.ts
        return out

    def expire(self, now: float, *, force: int = 0) -> list[dict[str, Any]]:
        """Flush flows idle past their timeout at `now` (event time), plus the `force` idlest ones."""
        done = []
        for k, f in self.flows.items():
            idle = TCP_IDLE_S if f.proto == "tcp" else UDP_IDLE_S if f.proto == "udp" else OTHER_IDLE_S
            if f.closed_at is not None and now - f.closed_at > TCP_CLOSED_GRACE_S or now - f.last > idle:
                done.append(k)
        if force and len(done) < force:
            rest = sorted((f.last, k) for k, f in self.flows.items() if k not in set(done))
            done.extend(k for _, k in rest[: force - len(done)])
        return [self._emit(self.flows.pop(k)) for k in done]

    def flush(self) -> list[dict[str, Any]]:
        out = [self._emit(f) for f in self.flows.values()]
        self.flows.clear()
        return out

    @staticmethod
    def _emit(f: _Flow) -> dict[str, Any]:
        ports = f.proto in ("tcp", "udp")
        return {
            "ts": _iso(f.first),
            "src_ip": f.orig,
            "dst_ip": f.resp,
            "src_port": f.oport if ports else None,
            "dst_port": f.rport if ports else None,
            "protocol": f.proto,
            "service": SERVICES.get(f.rport or -1) if ports else None,
            "duration_ms": round((f.last - f.first) * 1000.0, 3),
            "bytes_out": f.b_out,
            "bytes_in": f.b_in,
            "packets_out": f.p_out,
            "packets_in": f.p_in,
            "conn_state": f.state(),
        }


def load_layers() -> None:
    """Register scapy's link and network layers. Without this, a fresh process reads every frame as Raw and finds no
    IP at all (D21): scapy maps a capture's link type to a layer only once that layer's module is imported."""
    import scapy.layers.inet  # noqa: F401 - IPv4, TCP, UDP, ICMP; raw IPv4 link types
    import scapy.layers.inet6  # noqa: F401 - IPv6; raw IPv6 link types
    import scapy.layers.l2  # noqa: F401 - Ethernet, Linux cooked (SLL), BSD loopback (NULL), 802.1Q
    from scapy.config import conf

    with contextlib.suppress(ImportError):  # Linux cooked v2, a separate module in some scapy versions
        import scapy.layers.sll2  # type: ignore[import-not-found]  # noqa: F401
    assert conf.l2types.get(1) is not None, "scapy did not register Ethernet"


class ReadError(Exception):
    """The file cannot be read as a capture; the message is one line for the user."""


@dataclass
class ReadStats:
    records: int = 0  # packets in the file, or data lines in a log
    flows: int = 0
    link_type: int | None = None
    cut_short: bool = False  # the file ends mid-record (D28): only its complete records were read

    def problem(self, path: str, what: str) -> str | None:
        """An error message when nothing usable was read, else None. Reading nothing is never success."""
        if self.flows:
            return None
        if not self.records:
            return f"{path} contains no {what}"
        lt = f" (link type {self.link_type})" if self.link_type is not None else ""
        return f"read {self.records} {what} from {path}{lt} but no IP traffic in them; nothing was sent"


def from_scapy(pkt: Any) -> Packet | None:
    """A scapy packet as a Packet, or None for non-IP frames."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if IP in pkt:
        ip = pkt[IP]
        length = int(ip.len or len(ip))
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        length = int((ip.plen or 0) + 40)
    else:
        return None
    ts = float(pkt.time)
    if TCP in pkt:
        t = pkt[TCP]
        return Packet(ts, ip.src, ip.dst, "tcp", int(t.sport), int(t.dport), length, int(t.flags))
    if UDP in pkt:
        u = pkt[UDP]
        return Packet(ts, ip.src, ip.dst, "udp", int(u.sport), int(u.dport), length)
    nh = getattr(ip, "proto", None) if IP in pkt else getattr(ip, "nh", None)
    if ICMP in pkt or nh in (1, 58):
        return Packet(ts, ip.src, ip.dst, "icmp", None, None, length)
    return Packet(ts, ip.src, ip.dst, "other", None, None, length)


PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
PCAPNG_PACKET_BLOCKS = {2, 3, 6}  # obsolete packet, simple packet, enhanced packet


def capture_completeness(path: str) -> tuple[int, bool] | None:
    """(complete packets, cut off?) from the record framing alone, or None for a file that is not pcap or pcapng.
    scapy reads a packet cut off at the end of the file with only a generic warning, as if the file were whole (D28)."""
    import gzip
    import struct

    with open(path, "rb") as raw:
        gz = raw.read(2) == b"\x1f\x8b"
    f = gzip.open(path, "rb") if gz else open(path, "rb")  # noqa: SIM115 - closed below
    with f:
        head = f.read(4)
        if head in PCAP_MAGIC:
            end = PCAP_MAGIC[head]
            if len(f.read(20)) < 20:
                return 0, True
            n = 0
            while True:
                hdr = f.read(16)
                if not hdr:
                    return n, False
                if len(hdr) < 16:
                    return n, True
                caplen = struct.unpack(end + "I", hdr[8:12])[0]
                body = f.read(caplen)
                if len(body) < caplen:
                    return n, True
                n += 1
        if head != PCAPNG_SHB:
            return None
        n, end, btype = 0, "<", head
        while True:
            if btype is None:
                btype = f.read(4)
                if not btype:
                    return n, False
                if len(btype) < 4:
                    return n, True
            rest = f.read(4)
            if len(rest) < 4:
                return n, True
            if btype == PCAPNG_SHB:
                bom = f.read(4)
                if len(bom) < 4:
                    return n, True
                end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                length = struct.unpack(end + "I", rest)[0]
                skip = length - 12
            else:
                length = struct.unpack(end + "I", rest)[0]
                skip = length - 8
            if length < 12 or len(f.read(skip)) < skip:
                return n, True
            if btype != PCAPNG_SHB and struct.unpack(end + "I", btype)[0] in PCAPNG_PACKET_BLOCKS:
                n += 1
            btype = None


def pcap_cut_short(path: str) -> bool:
    try:
        frame = capture_completeness(path)
    except OSError as e:
        raise ReadError(f"cannot read {path} ({e.strerror or e})") from None
    return frame is not None and frame[1]


def pcap_flows(path: str, stats: ReadStats | None = None) -> Iterator[dict[str, Any]]:
    """Stream a pcap or pcapng file as flows, in the order they finish. Needs no privileges.
    A file cut off mid-packet is read up to its last complete packet and `stats.cut_short` is set (D28)."""
    load_layers()
    from scapy.utils import PcapReader

    st = stats if stats is not None else ReadStats()
    try:
        frame = capture_completeness(path)
    except OSError as e:
        raise ReadError(f"cannot read {path} ({e.strerror or e})") from None
    limit = None
    if frame is not None and frame[1]:
        st.cut_short = True
        limit = frame[0]
    tr = FlowTracker()
    last_sweep = None

    def out(flows: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        st.flows += len(flows)
        yield from flows

    try:
        reader = PcapReader(path)
    except Exception as e:  # noqa: BLE001 - scapy raises several types for a file that is not a capture
        msg = str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__
        raise ReadError(f"cannot read {path} as a pcap or pcapng capture ({msg})") from None
    with reader:
        st.link_type = getattr(reader, "linktype", None)
        for pkt in reader:
            if limit is not None and st.records >= limit:
                break  # the partial last packet
            st.records += 1
            p = from_scapy(pkt)
            if p is None:
                tr.skipped += 1
                continue
            yield from out(tr.add(p))
            if last_sweep is None or p.ts - last_sweep >= 5.0:
                last_sweep = p.ts
                yield from out(tr.expire(p.ts))
    yield from out(tr.flush())

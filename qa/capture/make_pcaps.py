"""Build ARMIN's own capture files for testing `python -m dectovar.sensor pcap|zeek`. Files only: nothing is sent.

    qa/.venv/bin/python qa/capture/make_pcaps.py <outdir>

Writes, with the flows each one must give in `expected.json`:
  mixed.pcap / mixed.pcapng   one SSH session, a 40-port SYN scan, one DNS exchange, one ping (Ethernet)
  vlan.pcap                   the SSH session inside 802.1Q tags
  rawip.pcap                  the scan with no link layer (DLT_RAW)
  loopback.pcap               the DNS exchange on BSD loopback (DLT_NULL)
  ipv6.pcap                   an IPv6 TCP session
  empty.pcap                  a valid header and no packets
  truncated.pcap              mixed.pcap cut in the middle of a packet
  not_a_pcap.pcap             text
  conn.log                    a Zeek TSV conn.log with three rows
External addresses are documentation ranges; internal ones are 10.20.0.0/16.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, Loopback, Raw, wrpcap  # type: ignore
from scapy.utils import PcapNgWriter  # type: ignore

T0 = 1767000000.0  # fixed capture time (2025-12-29T09:20:00Z), so expected values are exact


def at(pkts: list, start: float, step: float) -> list:
    for i, p in enumerate(pkts):
        p.time = start + i * step
    return pkts


def ssh_session(src: str = "198.51.100.50", dst: str = "10.20.0.10", sport: int = 51515) -> list:
    c, s = 1000, 5000
    data_up, data_down = b"A" * 300, b"B" * 1200
    pk = [
        IP(src=src, dst=dst) / TCP(sport=sport, dport=22, flags="S", seq=c),
        IP(src=dst, dst=src) / TCP(sport=22, dport=sport, flags="SA", seq=s, ack=c + 1),
        IP(src=src, dst=dst) / TCP(sport=sport, dport=22, flags="A", seq=c + 1, ack=s + 1),
        IP(src=src, dst=dst) / TCP(sport=sport, dport=22, flags="PA", seq=c + 1, ack=s + 1) / Raw(data_up),
        IP(src=dst, dst=src) / TCP(sport=22, dport=sport, flags="PA", seq=s + 1, ack=c + 301) / Raw(data_down),
        IP(src=src, dst=dst) / TCP(sport=sport, dport=22, flags="FA", seq=c + 301, ack=s + 1201),
        IP(src=dst, dst=src) / TCP(sport=22, dport=sport, flags="FA", seq=s + 1201, ack=c + 302),
        IP(src=src, dst=dst) / TCP(sport=sport, dport=22, flags="A", seq=c + 302, ack=s + 1202),
    ]
    return at(pk, T0, 0.05)


def syn_scan(src: str = "203.0.113.60", dst: str = "10.20.0.11", ports: int = 40) -> list:
    pk = []
    for i in range(ports):
        pk += [
            IP(src=src, dst=dst) / TCP(sport=40000 + i, dport=1000 + i, flags="S"),
            IP(src=dst, dst=src) / TCP(sport=1000 + i, dport=40000 + i, flags="RA"),
        ]
    return at(pk, T0 + 10, 0.02)


def dns(src: str = "10.20.1.5", dst: str = "10.20.0.53") -> list:
    q = IP(src=src, dst=dst) / UDP(sport=53530, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    r = (
        IP(src=dst, dst=src)
        / UDP(sport=53, dport=53530)
        / DNS(id=q[DNS].id, qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="192.0.2.10"))
    )
    return at([q, r], T0 + 20, 0.01)


def ping(src: str = "10.20.1.6", dst: str = "192.0.2.1") -> list:
    return at(
        [IP(src=src, dst=dst) / ICMP(type=8, id=7, seq=1), IP(src=dst, dst=src) / ICMP(type=0, id=7, seq=1)],
        T0 + 30,
        0.01,
    )


def ipv6_session() -> list:
    a, b = "2001:db8:10::5", "2001:db8:99::1"
    pk = [
        IPv6(src=a, dst=b) / TCP(sport=50600, dport=443, flags="S", seq=1),
        IPv6(src=b, dst=a) / TCP(sport=443, dport=50600, flags="SA", seq=9, ack=2),
        IPv6(src=a, dst=b) / TCP(sport=50600, dport=443, flags="A", seq=2, ack=10),
        IPv6(src=a, dst=b) / TCP(sport=50600, dport=443, flags="FA", seq=2, ack=10),
        IPv6(src=b, dst=a) / TCP(sport=443, dport=50600, flags="FA", seq=10, ack=3),
        IPv6(src=a, dst=b) / TCP(sport=50600, dport=443, flags="A", seq=3, ack=11),
    ]
    return at(pk, T0 + 40, 0.02)


def eth(pkts: list, vlan: int | None = None) -> list:
    out = []
    for p in pkts:
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        f = e / Dot1Q(vlan=vlan) / p if vlan else e / p
        f.time = p.time
        out.append(f)
    return out


def main(outdir: str) -> None:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    mixed = ssh_session() + syn_scan() + dns() + ping()
    wrpcap(str(out / "mixed.pcap"), eth(mixed))
    with PcapNgWriter(str(out / "mixed.pcapng")) as w:
        for p in eth(mixed):
            w.write(p)
    wrpcap(str(out / "vlan.pcap"), eth(ssh_session(sport=52525), vlan=42))
    wrpcap(str(out / "rawip.pcap"), syn_scan(src="203.0.113.61", dst="10.20.0.12"), linktype=101)
    lo = []
    for p in dns(src="10.20.1.7"):
        f = Loopback(type=2) / p
        f.time = p.time
        lo.append(f)
    wrpcap(str(out / "loopback.pcap"), lo, linktype=0)
    wrpcap(str(out / "ipv6.pcap"), eth(ipv6_session()))
    wrpcap(str(out / "empty.pcap"), [], linktype=1)
    data = (out / "mixed.pcap").read_bytes()
    (out / "truncated.pcap").write_bytes(data[: len(data) // 2 + 7])
    (out / "not_a_pcap.pcap").write_text("this is not a capture file\n" * 20)
    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "local_orig",
        "local_resp",
        "missed_bytes",
        "history",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
        "tunnel_parents",
    ]
    rows = [
        [
            f"{T0:.6f}",
            "C1",
            "198.51.100.70",
            "51000",
            "10.20.0.10",
            "22",
            "tcp",
            "ssh",
            "4.5",
            "2100",
            "3400",
            "SF",
            "F",
            "T",
            "0",
            "ShADadFf",
            "20",
            "3140",
            "18",
            "4340",
            "-",
        ],
        [
            f"{T0 + 1:.6f}",
            "C2",
            "10.20.1.9",
            "53001",
            "10.20.0.53",
            "53",
            "udp",
            "dns",
            "0.01",
            "40",
            "120",
            "SF",
            "T",
            "T",
            "0",
            "Dd",
            "1",
            "68",
            "1",
            "148",
            "-",
        ],
        [
            f"{T0 + 2:.6f}",
            "C3",
            "203.0.113.90",
            "41000",
            "10.20.0.13",
            "3389",
            "tcp",
            "-",
            "-",
            "-",
            "-",
            "REJ",
            "F",
            "T",
            "0",
            "Sr",
            "1",
            "44",
            "1",
            "40",
            "-",
        ],
    ]
    log = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\t" + "\t".join(fields),
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\t"
        "count\tstring\tcount\tcount\tcount\tcount\tset[string]",
    ]
    log += ["\t".join(r) for r in rows] + ["#close\t2025-12-29-09-30-00"]
    (out / "conn.log").write_text("\n".join(log) + "\n")
    expected = {
        "mixed.pcap": {
            "flows": 43,
            "ssh": {
                "src": "198.51.100.50",
                "dst": "10.20.0.10",
                "dst_port": 22,
                "bytes_out": 300,
                "bytes_in": 1200,
                "conn_state": "SF",
            },
            "scan_src": "203.0.113.60",
            "scan_rej": 40,
        },
        "mixed.pcapng": {"flows": 43},
        "vlan.pcap": {"flows": 1},
        "rawip.pcap": {"flows": 40},
        "loopback.pcap": {"flows": 1},
        "ipv6.pcap": {"flows": 1},
        "empty.pcap": {"error": True},
        "truncated.pcap": {"error_or_partial": True},
        "not_a_pcap.pcap": {"error": True},
        "conn.log": {"flows": 3},
    }
    (out / "expected.json").write_text(json.dumps(expected, indent=1))
    print("wrote", sorted(x.name for x in out.iterdir()))


if __name__ == "__main__":
    main(sys.argv[1])

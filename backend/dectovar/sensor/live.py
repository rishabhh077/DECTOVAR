"""Live capture. Needs root (BPF devices on macOS), so it runs as its own process and never inside the API.

    export DECTOVAR_SENSOR_KEY=...
    sudo --preserve-env=DECTOVAR_SENSOR_KEY backend/.venv/bin/python -m dectovar.sensor live --interface en0

UNTESTED in this project: building and running it needs root, which the build machine does not grant. The pcap
path, which shares the flow tracker and the sender, is tested.
"""

from __future__ import annotations

import logging
import os
import queue
import signal
import time
from typing import Any

from dectovar.sensor.flows import FlowTracker, from_scapy
from dectovar.sensor.send import Sender

log = logging.getLogger("dectovar.sensor")


class NeedsRoot(RuntimeError):
    pass


def run(interface: str, bpf: str | None, sender: Sender, *, sweep_s: float = 2.0) -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise NeedsRoot(
            "live capture needs root. Run it yourself, for example:\n"
            "  sudo --preserve-env=DECTOVAR_SENSOR_KEY backend/.venv/bin/python -m dectovar.sensor live "
            f"--interface {interface}\n"
            "or capture with tcpdump and import the file: python -m dectovar.sensor pcap capture.pcap"
        )
    from scapy.sendrecv import AsyncSniffer

    from dectovar.sensor.flows import load_layers

    load_layers()  # D21: otherwise frames are dissected as Raw and no flow is ever found

    q: queue.SimpleQueue[Any] = queue.SimpleQueue()
    sniffer = AsyncSniffer(iface=interface, filter=bpf, store=False, prn=q.put)
    tr = FlowTracker()
    stop = {"now": False}

    def _stop(*_: Any) -> None:
        stop["now"] = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    sniffer.start()
    log.info("capturing on %s%s", interface, f" ({bpf})" if bpf else "")
    try:
        while not stop["now"]:
            deadline = time.monotonic() + sweep_s
            while time.monotonic() < deadline:
                try:
                    pkt = q.get(timeout=0.2)
                except queue.Empty:
                    continue
                p = from_scapy(pkt)
                if p is not None:
                    sender.add(tr.add(p))
            sender.add(tr.expire(time.time()))
            sender.flush()
    finally:
        sniffer.stop()
        sender.add(tr.flush())
        sender.flush()
        log.info("stopped: %d packets, %d flows sent", tr.packets, sender.sent)

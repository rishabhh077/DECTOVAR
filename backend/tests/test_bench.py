"""Benchmark helpers. The measurement itself needs a running server and is not part of the test suite."""

from __future__ import annotations

import ipaddress
import random
from typing import Any


def test_refuses_without_yes(capsys: Any) -> None:
    from dectovar.bench.run import main

    assert main([]) == 2 and "--yes" in capsys.readouterr().err


def test_traffic_is_valid_and_documentation_only() -> None:
    from dectovar.bench.run import background, scan, sources
    from dectovar.schemas import FlowIn

    for f in [*background(50, random.Random(1)), *scan("198.51.100.7", 30)]:
        FlowIn.model_validate(f)
    nets = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24")]
    assert all(any(ipaddress.ip_address(s) in n for n in nets) for s in sources())
    assert len(set(sources())) == len(sources()) == 508
    assert len({f["dst_port"] for f in scan("198.51.100.7", 30)}) == 30  # crosses the 15-port default

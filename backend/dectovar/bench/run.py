"""Throughput and detection-latency benchmark, measured by a client against a running API.

    DECTOVAR_BENCH_EMAIL=admin@example.test DECTOVAR_BENCH_PASSWORD=... \\
        .venv/bin/python -m dectovar.bench --api http://127.0.0.1:8000 --yes

What it measures (docs/CONTRACT.md: only these figures may be called detection latency):
* events_per_second: flows accepted by POST /ingest, over the wall time of the run, with `--concurrency`
  senders posting batches of 1000 benign flows.
* p50/p95_latency_ms: for each trial, the time from just before POST /ingest of a batch that crosses the vertical
  port-scan threshold for a fresh source, to the moment this client receives that alert's `alert.created` on the
  WebSocket. Trials run while the background load is being sent, so they include queueing behind it.

It writes real data into the server's database (origin "live", one new sensor): point the server at a database or
schema you can throw away. It refuses to start without --yes. The results file is written only from measured
values; a run with failed trials says so and writes nothing unless --allow-missing is given.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

H = {"X-Requested-With": "dectovar"}
TARGET = "10.99.0.10"


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def hardware() -> str:
    cpu = platform.processor() or platform.machine()
    try:
        if sys.platform == "darwin":
            cpu = (
                subprocess.run(
                    ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True, timeout=5
                ).stdout.strip()
                or cpu
            )
            mem = int(
                subprocess.run(
                    ["/usr/sbin/sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5
                ).stdout.strip()
            )
        else:
            mem = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except Exception:  # noqa: BLE001 - hardware text is descriptive only
        mem = 0
    ram = f", {round(mem / 2**30)} GB RAM" if mem else ""
    osname = f"{platform.system()} {platform.release()}"
    return f"{cpu}, {os.cpu_count()} cores{ram}, {osname}, Python {platform.python_version()}"


def background(n: int, rng: random.Random) -> list[dict[str, Any]]:
    now = time.time()
    return [
        {
            "ts": _iso(now - rng.random()),
            "src_ip": f"10.50.{rng.randrange(0, 40)}.{rng.randrange(1, 250)}",
            "dst_ip": f"10.60.{rng.randrange(0, 4)}.{rng.randrange(1, 30)}",
            "src_port": rng.randrange(32768, 60999),
            "dst_port": 443,
            "protocol": "tcp",
            "service": "https",
            "duration_ms": round(rng.uniform(20, 900), 3),
            "bytes_out": rng.randrange(400, 4000),
            "bytes_in": rng.randrange(1000, 40000),
            "packets_out": rng.randrange(4, 20),
            "packets_in": rng.randrange(4, 40),
            "conn_state": "SF",
        }
        for _ in range(n)
    ]


def scan(src: str, ports: int) -> list[dict[str, Any]]:
    now = time.time()
    return [
        {
            "ts": _iso(now - 0.5 + i * 0.01),
            "src_ip": src,
            "dst_ip": TARGET,
            "src_port": 41000 + i,
            "dst_port": 1 + i,
            "protocol": "tcp",
            "service": None,
            "duration_ms": 0.0,
            "bytes_out": 60,
            "bytes_in": 0,
            "packets_out": 1,
            "packets_in": 0,
            "conn_state": "S0",
        }
        for i in range(ports)
    ]


def sources() -> list[str]:  # documentation ranges only (RFC 5737), one fresh source per trial
    return [f"198.51.100.{i}" for i in range(1, 255)] + [f"203.0.113.{i}" for i in range(1, 255)]


async def run(a: argparse.Namespace) -> dict[str, Any]:
    import httpx
    import websockets

    email, password = os.environ.get("DECTOVAR_BENCH_EMAIL"), os.environ.get("DECTOVAR_BENCH_PASSWORD")
    if not email or not password:
        raise SystemExit("error: set DECTOVAR_BENCH_EMAIL and DECTOVAR_BENCH_PASSWORD (an admin account)")
    api = a.api.rstrip("/")
    async with httpx.AsyncClient(base_url=api, timeout=60) as user:
        r = await user.post("/api/v1/auth/login", json={"email": email, "password": password}, headers=H)
        if r.status_code != 200:
            raise SystemExit(f"error: login failed ({r.status_code})")
        r = await user.post("/api/v1/sensors", json={"name": f"benchmark {_iso(time.time())}"}, headers=H)
        if r.status_code != 201:
            raise SystemExit(f"error: could not create a sensor ({r.status_code}); the account must be an admin")
        sensor_id, key = r.json()["id"], r.json()["key"]
        ticket = (await user.post("/api/v1/auth/ws-ticket", headers=H)).json()["ticket"]
        ws_url = api.replace("http", "ws", 1) + f"/api/v1/ws?ticket={ticket}"
        waiting: dict[str, asyncio.Future[float]] = {}
        try:
            async with websockets.connect(ws_url, max_size=None) as ws:
                hello = json.loads(await ws.recv())
                assert hello["type"] == "hello", hello

                async def reader() -> None:
                    async for raw in ws:
                        t = time.perf_counter()
                        m = json.loads(raw)
                        if m.get("type") == "alert.created":
                            src = (m.get("data") or {}).get("src_ip")
                            fut = waiting.get(src or "")
                            if fut is not None and not fut.done() and m["data"].get("rule_id") == a.rule:
                                fut.set_result(t)

                rd = asyncio.create_task(reader())
                result = await _measure(a, api, key, waiting)
                rd.cancel()
        finally:
            await user.delete(f"/api/v1/sensors/{sensor_id}", headers=H)
    return result


async def _measure(
    a: argparse.Namespace, api: str, key: str, waiting: dict[str, asyncio.Future[float]]
) -> dict[str, Any]:
    import httpx

    rng = random.Random(a.seed)
    hdr = {"X-Sensor-Key": key}
    sent = {"events": 0, "errors": 0}
    stop = asyncio.Event()
    lat: list[float] = []
    missing: list[str] = []

    trials_done = asyncio.Event()

    async def sender(c: httpx.AsyncClient) -> None:
        # until the background count is reached and every trial has run, so all trials are under load
        while not stop.is_set() and (sent["events"] < a.events or not trials_done.is_set()):
            batch = background(1000, rng)
            r = await c.post("/api/v1/ingest", json={"flows": batch}, headers=hdr)
            if r.status_code == 202:
                sent["events"] += int(r.json()["accepted"])
            else:
                sent["errors"] += 1
                if sent["errors"] > 20:
                    stop.set()

    async def trials(c: httpx.AsyncClient) -> None:
        loop = asyncio.get_running_loop()
        srcs = sources()[: a.trials]
        await asyncio.sleep(0.5)  # let the background load start first
        for src in srcs:
            fut: asyncio.Future[float] = loop.create_future()
            waiting[src] = fut
            batch = scan(src, a.ports)
            t0 = time.perf_counter()
            r = await c.post("/api/v1/ingest", json={"flows": batch}, headers=hdr)
            if r.status_code == 202:
                sent["events"] += int(r.json()["accepted"])
            try:
                t1 = await asyncio.wait_for(fut, timeout=a.timeout)
                lat.append((t1 - t0) * 1000.0)
            except TimeoutError:
                missing.append(src)
            await asyncio.sleep(a.gap)
        trials_done.set()

    async with httpx.AsyncClient(base_url=api, timeout=60) as c1, httpx.AsyncClient(base_url=api, timeout=60) as c2:
        t_start = time.perf_counter()
        bg = [asyncio.create_task(sender(c1 if i % 2 == 0 else c2)) for i in range(a.concurrency)]
        async with httpx.AsyncClient(base_url=api, timeout=60) as ct:
            await trials(ct)
        await asyncio.gather(*bg)
        wall = time.perf_counter() - t_start
    if sent["errors"] > 20:
        raise SystemExit("error: too many failed ingest requests; is the server healthy?")
    q = statistics.quantiles(lat, n=100, method="inclusive") if len(lat) >= 2 else []
    return {
        "events_per_second": round(sent["events"] / wall, 1),
        "p50_latency_ms": round(statistics.median(lat), 1) if lat else None,
        "p95_latency_ms": round(q[94], 1) if q else None,
        "hardware": hardware(),
        "measured_at": _iso(time.time()),
        "detail": {
            "events": sent["events"],
            "wall_s": round(wall, 2),
            "concurrency": a.concurrency,
            "batch": 1000,
            "trials": a.trials,
            "latency_samples": len(lat),
            "missing": missing,
            "trial_ports": a.ports,
            "rule": a.rule,
            "latency_ms_min": round(min(lat), 1) if lat else None,
            "latency_ms_max": round(max(lat), 1) if lat else None,
            "api": api,
            "seed": a.seed,
            "method": "client-side: POST /ingest sent → alert.created received on the WebSocket, under load",
        },
    }


def main(argv: list[str] | None = None) -> int:
    from dectovar.core.config import get_settings

    p = argparse.ArgumentParser(
        prog="python -m dectovar.bench", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--events", type=int, default=50_000, help="background flows to send (default %(default)s)")
    p.add_argument("--concurrency", type=int, default=2)
    p.add_argument("--trials", type=int, default=30)
    p.add_argument("--ports", type=int, default=30, help="ports per trial scan; must cross the rule threshold")
    p.add_argument("--rule", default="ares.port_scan.vertical")
    p.add_argument("--gap", type=float, default=0.2, help="seconds between trials")
    p.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for one alert")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", type=Path, default=None, help="results file (default BENCH_RESULTS_PATH)")
    p.add_argument("--allow-missing", action="store_true", help="write results even if some trials got no alert")
    p.add_argument("--yes", action="store_true", help="confirm that the server's database may receive test data")
    a = p.parse_args(argv)
    if not a.yes:
        print(
            "This writes benchmark traffic into the server's database. Point the server at a throwaway database "
            "or DATABASE_SCHEMA, then rerun with --yes.",
            file=sys.stderr,
        )
        return 2
    if a.trials > len(sources()):
        print(f"error: at most {len(sources())} trials", file=sys.stderr)
        return 2
    res = asyncio.run(run(a))
    d = res["detail"]
    print(
        f"{d['events']} events in {d['wall_s']} s: {res['events_per_second']} events/s; "
        f"latency p50 {res['p50_latency_ms']} ms, p95 {res['p95_latency_ms']} ms "
        f"({d['latency_samples']} of {d['trials']} trials)"
    )
    if d["missing"] and not a.allow_missing or res["p50_latency_ms"] is None:
        print(
            f"error: {len(d['missing'])} trials got no alert.created within {a.timeout} s; results not written",
            file=sys.stderr,
        )
        return 1
    out = a.out or Path(get_settings().bench_results_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(f"written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

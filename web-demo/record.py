#!/usr/bin/env python3
"""Record one real multi-stage run, over the real API and WebSocket, for the browser demo.

Writes web-demo/overlay/public/recording/{before,during,after}.json. Nothing in them is written by hand: every body is
an answer of the API, and every message is one the WebSocket sent. Use web-demo/record.sh, which starts a throwaway
backend for this.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import pathlib
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import websockets

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "scripts"))
from checkpoint import Api  # noqa: E402

OUT = ROOT / "overlay" / "public" / "recording"
WINDOWS = ("15m", "1h", "6h", "24h", "7d", "30d")
ORIGINS = (None, "live", "replay", "simulation")
WINDOWED = {
    "/overview": {},
    "/analytics/trends": {},
    "/analytics/detections": {},
    "/network/stats": {},
    "/network/topology": {},
    "/flows": {"limit": 25},
    "/alerts": {"limit": 200},
    "/incidents": {"limit": 100},
    "/intel/matches": {"limit": 50},
    "/analysis/score-distribution": {},
    "/analysis/anomalies": {"limit": 50},
}
SINGLE = (
    "/config",
    "/health",
    "/auth/me",
    "/rules",
    "/users/assignable",
    "/intel/providers",
    "/intel/indicators?limit=25",
    "/analysis/model",
    "/analytics/evaluation",
    "/scenarios",
    "/runs?limit=20",
    "/actions?limit=100",
    "/alerts?limit=200",
    "/incidents?limit=100",
)


def url(path: str, **q: Any) -> str:
    """The same key the demo computes in the browser: sorted parameters, empty ones left out."""
    q = {k: v for k, v in q.items() if v is not None}
    return path + ("?" + urllib.parse.urlencode(sorted(q.items())) if q else "")


class Bodies:
    """Each distinct answer once; keys point at it."""

    def __init__(self) -> None:
        self.list: list[Any] = []
        self.at: dict[str, int] = {}

    def add(self, body: Any) -> int:
        k = json.dumps(body, sort_keys=True)
        if k not in self.at:
            self.at[k] = len(self.list)
            self.list.append(body)
        return self.at[k]


def fetch(api: Api, keys: list[str]) -> dict[str, Any]:
    with ThreadPoolExecutor(4) as pool:
        return dict(zip(keys, pool.map(lambda k: api.call("GET", k), keys), strict=True))


def details(api: Api, got: dict[str, Any]) -> list[str]:
    keys = [f"/alerts/{a['id']}" for a in got["/alerts?limit=200"]["items"]]
    for i in got["/incidents?limit=100"]["items"]:
        keys += [f"/incidents/{i['id']}", f"/incidents/{i['id']}/related"]
    return keys


def snapshot(api: Api) -> dict[str, Any]:
    keys = list(SINGLE)
    for path, extra in WINDOWED.items():
        keys += [url(path, window=w, origin=o, **extra) for w in WINDOWS for o in ORIGINS]
    keys += [url("/reports", origin=o, limit=100) for o in ORIGINS]
    got = fetch(api, keys)
    ips = {n["ip"] for n in got["/network/topology?origin=simulation&window=24h"]["nodes"] if n.get("ip")}
    for a in got["/alerts?limit=200"]["items"]:
        ips |= {ip for ip in (a.get("src_ip"), a.get("dst_ip")) if ip}
    more = details(api, got) + [f"/intel/ip/{ip}" for ip in sorted(ips)]
    more += [f"/reports/{r['id']}" for r in got["/reports?limit=100"]["items"]]
    got |= fetch(api, more)
    for r in got["/reports?limit=100"]["items"]:
        for fmt in ("pdf", "csv", "json"):
            status, content, kind = api.raw("GET", f"/reports/{r['id']}/download?format={fmt}")
            assert status == 200, (status, fmt)
            got[f"/reports/{r['id']}/download?format={fmt}"] = {
                "type": kind,
                "base64": base64.b64encode(content).decode(),
            }
    return got


def step(api: Api) -> dict[str, Any]:
    keys = ["/runs?limit=20", "/alerts?limit=200", "/incidents?limit=100"]
    keys += [
        url(p, window=w, origin=o, **WINDOWED[p])
        for p in ("/overview", "/alerts")
        for w in ("15m", "1h", "24h")
        for o in (None, "simulation")
    ]
    keys += [
        url(p, window=w, origin=o, **WINDOWED[p])
        for p in ("/network/stats", "/network/topology", "/flows", "/incidents")
        for w in ("15m", "1h", "24h")
        for o in (None, "simulation")
    ]
    keys += [url("/analytics/trends", window="24h", origin="simulation")]
    got = fetch(api, keys)
    return got | fetch(api, details(api, got))


def pack(got: dict[str, Any], bodies: Bodies) -> dict[str, int]:
    return {k: bodies.add(v) for k, v in got.items()}


def save(name: str, data: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    (OUT / name).write_text(text)
    print(f"{name}: {len(text) // 1024} KB")


def earlier_work(analyst: Api, admin: Api) -> None:
    """What an analyst and an admin did on the seeded incident before the recording starts, through the API."""
    inc = max(analyst.call("GET", "/incidents?limit=100")["items"], key=lambda i: i["alert_count"])
    path = f"/incidents/{inc['id']}"
    me = analyst.call("GET", "/auth/me")
    analyst.call("PATCH", path, {"status": "investigating", "assignee_id": me["id"]})
    analyst.call(
        "POST",
        path + "/notes",
        {"body": "Sign-in after repeated failures from the same address. Treating the account as compromised."},
    )
    src = inc["src_ips"][0]
    first = analyst.call(
        "POST",
        path + "/actions",
        {
            "title": f"Block {src} at the firewall",
            "rationale": "Source of the scan and the password guessing.",
            "target": src,
            "disruptive": True,
        },
    )
    analyst.call(
        "POST",
        path + "/actions",
        {
            "title": "Reset the affected account's password",
            "rationale": "It was used after the password guessing.",
            "target": None,
            "disruptive": True,
        },
    )
    admin.call("POST", f"/actions/{first['id']}/decision", {"decision": "approve", "note": "Lab scenario, approved."})
    analyst.call("POST", "/reports", {"kind": "incident", "incident_id": inc["id"]})
    analyst.call("POST", "/reports", {"kind": "summary", "window": "24h"})


async def record_run(api: Api, base: str) -> tuple[Any, list[Any], list[Any], dict[str, Any]]:
    ticket = (await asyncio.to_thread(api.call, "POST", "/auth/ws-ticket"))["ticket"]
    ws_url = base.replace("http", "ws", 1) + f"/api/v1/ws?ticket={ticket}"
    messages: list[dict[str, Any]] = []
    steps: list[tuple[int, dict[str, Any]]] = []
    async with websockets.connect(ws_url, max_size=None) as ws:
        started = time.monotonic()
        run = await asyncio.to_thread(api.call, "POST", "/runs", {"scenario_id": "multi_stage", "speed": 20})
        done = asyncio.Event()

        async def listen() -> None:
            quiet = None
            while quiet is None or time.monotonic() < quiet:
                try:
                    m = json.loads(await asyncio.wait_for(ws.recv(), 0.5))
                except TimeoutError:
                    continue
                if m["type"] == "ping":
                    await ws.send('{"type":"pong"}')
                if m["type"] in ("ping", "hello"):
                    continue
                messages.append(
                    {
                        "at": round((time.monotonic() - started) * 1000),
                        "type": m["type"],
                        "ts": m["ts"],
                        "data": m["data"],
                    }
                )
                if m["type"] == "run.updated" and m["data"]["id"] == run["id"] and m["data"]["status"] != "running":
                    done.set()
                    quiet = time.monotonic() + 70  # until the one-minute event rate is back to zero
            done.set()

        async def poll() -> dict[str, Any]:
            while not done.is_set():
                at = round((time.monotonic() - started) * 1000)
                got = await asyncio.to_thread(step, api)
                if not done.is_set():
                    steps.append((at, got))
                await asyncio.sleep(1.2)
            return await asyncio.to_thread(snapshot, api)

        _, final = await asyncio.wait_for(asyncio.gather(listen(), poll()), 150)
    return run, messages, steps, final


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", default="http://localhost:8100")
    base = p.parse_args().base
    analyst, admin = Api(base), Api(base)
    analyst.call("POST", "/auth/demo")
    admin.call("POST", "/auth/login", {"email": "admin@example.test", "password": os.environ["DEMO_ADMIN_PASSWORD"]})
    earlier_work(analyst, admin)

    b = Bodies()
    captured = analyst.call("GET", "/runs?limit=1")  # warm up
    assert captured
    before_at = time.time()
    before = pack(snapshot(analyst), b)
    save("before.json", {"at": round(before_at * 1000), "keys": before, "bodies": b.list})

    run, messages, steps, final = asyncio.run(record_run(analyst, base))
    b = Bodies()
    packed = [{"at": at, "keys": pack(got, b)} for at, got in steps]
    save("during.json", {"run": run, "steps": packed, "bodies": b.list, "messages": messages})

    b = Bodies()
    after = pack(final, b)
    incident = analyst.call("GET", after_incident(analyst, run["id"]))["id"]
    report = analyst.call("POST", "/reports", {"kind": "incident", "incident_id": incident})
    got = fetch(analyst, [url("/reports", origin=o, limit=100) for o in ORIGINS] + [f"/reports/{report['id']}"])
    for fmt in ("pdf", "csv", "json"):
        _, content, kind = analyst.raw("GET", f"/reports/{report['id']}/download?format={fmt}")
        got[f"/reports/{report['id']}/download?format={fmt}"] = {
            "type": kind,
            "base64": base64.b64encode(content).decode(),
        }
    save(
        "after.json",
        {"keys": after, "report": {"incident_id": incident, "body": report, "keys": pack(got, b)}, "bodies": b.list},
    )

    ids = {"alerts": set(), "incidents": set(), "reports": {report["id"]}}
    for keys in (before, after):
        for k in keys:
            part = k.split("?")[0].split("/")
            if len(part) == 3 and part[1] in ids:
                ids[part[1]].add(part[2])
    (ROOT / "overlay" / "src" / "demo").mkdir(parents=True, exist_ok=True)
    (ROOT / "overlay" / "src" / "demo" / "ids.json").write_text(
        json.dumps({k: sorted(v) for k, v in ids.items()}, indent=1) + "\n"
    )
    alerts = sum(m["type"] == "alert.created" for m in messages)
    print(f"run {run['id']}: {len(messages)} messages, {len(steps)} steps, {alerts} alerts")


def after_incident(api: Api, run_id: str) -> str:
    items = api.call("GET", f"/incidents?run_id={run_id}")["items"]
    return f"/incidents/{max(items, key=lambda i: i['alert_count'])['id']}"


if __name__ == "__main__":
    main()

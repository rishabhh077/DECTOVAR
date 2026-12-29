"""A8 across all pages (E13): axe (no serious or critical issues), no horizontal scroll, no console errors, keyboard
focus visible and never trapped, reduced motion, at 360, 768 and 1280 px; and the topology's frame rate at 60 nodes.

Data: a multi_stage run, live traffic among 90 hosts (so the topology is cut to 60 nodes), an incident, a report.
Web 127.0.0.1:3001, API 127.0.0.1:8001. Signed in as a fresh admin, so every page and section is visible.
"""

from __future__ import annotations

import json
import secrets
import statistics
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from axe_playwright_python.sync_playwright import Axe
from playwright.sync_api import Browser, Page

from api.test_m6_live import scan_flows
from e2e.test_login_shell import API, WEB, Watched, admin_token, browser, settled, sign_in  # noqa: F401, F811

WIDTHS = [360, 768, 1280, 1920]
RESULTS = Path(__file__).resolve().parents[1] / "e2e" / "results"


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


@pytest.fixture(scope="module")
def site(admin_token: str) -> Iterator[dict[str, Any]]:  # noqa: F811
    h = {"Authorization": f"Bearer {admin_token}", "X-Requested-With": "dectovar"}
    c = httpx.Client(base_url=API, headers=h, timeout=60)
    pw = secrets.token_urlsafe(18)
    email = f"qa-a8-{uuid.uuid4().hex[:6]}@qa.test"
    u = c.post("/users", json={"email": email, "name": "QA Pages", "role": "admin", "password": pw}).json()
    s = c.post("/sensors", json={"name": f"qa-a8-{uuid.uuid4().hex[:4]}"}).json()
    k = {"X-Sensor-Key": s["key"]}
    t0 = datetime.now(UTC) - timedelta(minutes=20)
    hosts = [f"10.20.{3 + i // 200}.{1 + i % 200}" for i in range(90)]
    ext = [f"198.51.100.{i}" for i in range(1, 31)]
    fl = []
    for i in range(1800):
        a, b = hosts[i % 90], (ext[i % 30] if i % 3 else hosts[(i * 7) % 90])
        fl.append(
            {
                "ts": iso(t0 + timedelta(milliseconds=600 * i)),
                "src_ip": a,
                "dst_ip": b,
                "src_port": 40000 + i % 20000,
                "dst_port": [443, 80, 53, 445, 22][i % 5],
                "protocol": "udp" if i % 5 == 2 else "tcp",
                "service": None,
                "duration_ms": 120,
                "bytes_out": 800 + i,
                "bytes_in": 4000 + 3 * i,
                "packets_out": 6,
                "packets_in": 8,
                "conn_state": "SF",
            }
        )
    for j in range(0, len(fl), 900):
        assert httpx.post(API + "/ingest", json={"flows": fl[j : j + 900]}, headers=k).status_code == 202
    src = f"203.0.113.{secrets.randbelow(200) + 20}"
    httpx.post(API + "/ingest", json={"flows": scan_flows(src)}, headers=k)
    run = c.post("/runs", json={"scenario_id": "multi_stage", "speed": 20}).json()
    import time

    for _ in range(90):
        if c.get(f"/runs/{run['id']}").json()["status"] in ("completed", "failed"):
            break
        time.sleep(1)
    alert = c.get("/alerts", params={"src_ip": src}).json()["items"][0]
    inc = c.get("/incidents", params={"run_id": run["id"]}).json()["items"][0]
    rep = c.post("/reports", json={"kind": "incident", "incident_id": inc["id"]}).json()
    yield {
        "user": {"email": email, "password": pw, "name": "QA Pages"},
        "alert": alert["id"],
        "incident": inc["id"],
        "report": rep["id"],
    }
    c.patch(f"/users/{u['id']}", json={"is_active": False})
    c.delete(f"/runs/{run['id']}")
    c.delete(f"/sensors/{s['id']}")


PAGES = [
    "/",
    "/login",
    "/command",
    "/live",
    "/network",
    "/incidents",
    "/incidents/{incident}",
    "/alerts/{alert}",
    "/intel",
    "/analysis",
    "/response",
    "/reports",
    "/reports/{report}",
    "/settings",
    "/profile",
]


def open_page(b: Browser, site: dict[str, Any], route: str, width: int, **ctx_args: Any) -> tuple[Any, Watched]:
    ctx = b.new_context(viewport={"width": width, "height": 900}, **ctx_args)
    w = Watched(ctx)
    if route not in ("/", "/login"):
        sign_in(w.page, site["user"])
    w.page.goto(WEB + route.format(**site))
    if route in ("/", "/login"):
        w.page.wait_for_load_state("networkidle")
    else:
        settled(w.page)
    w.page.wait_for_timeout(1200)
    return ctx, w


def serious(page: Page) -> list[str]:
    res = Axe().run(page)
    return [
        f"{v['id']} ({v['impact']}) x{len(v['nodes'])}: {v['nodes'][0]['target']}"
        for v in res.response["violations"]
        if v["impact"] in ("serious", "critical")
    ]


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("route", PAGES)
def test_page(browser: Browser, site: dict[str, Any], route: str, width: int) -> None:  # noqa: F811
    ctx, w = open_page(browser, site, route, width)
    p = w.page
    issues = serious(p)
    hscroll = p.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    # keyboard: 40 Tabs, every focused element visible and outlined, focus never stuck on one element
    seen, stuck, invisible = [], 0, []
    for _ in range(40):
        p.keyboard.press("Tab")
        d = p.evaluate("""() => { const e = document.activeElement; if (!e || e === document.body) return null;
            const s = getComputedStyle(e); const r = e.getBoundingClientRect();
            e.dataset.qaTab ||= String(Math.random()).slice(2, 8);  // element identity, not its label
            const name = (e.getAttribute('aria-label') || e.id || e.textContent || '').trim().slice(0, 40);
            return { id: e.tagName + '#' + e.dataset.qaTab + '|' + name,
                     ring: (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0) || s.boxShadow !== 'none',
                     size: r.width > 0 && r.height > 0 }; }""")
        if d is None:
            continue
        if seen and d["id"] == seen[-1]:
            stuck += 1
        seen.append(d["id"])
        if not (d["ring"] and d["size"]):
            invisible.append(d["id"])
    errors = list(w.errors)
    ctx.close()
    assert not issues, f"{route} at {width}px: {issues}"
    assert hscroll <= 1, f"{route} at {width}px scrolls sideways by {hscroll}px"
    assert not errors, f"{route} at {width}px: {errors[:3]}"
    assert len(set(seen)) >= min(3, len(seen)), f"{route}: Tab reached only {set(seen)}"
    assert stuck < 3, f"{route}: focus stuck ({stuck} repeats)"
    assert not invisible, f"{route} at {width}px: focus not visible on {sorted(set(invisible))[:5]}"


@pytest.mark.parametrize("route", ["/command", "/live", "/network", "/incidents/{incident}", "/analysis", "/reports"])
def test_reduced_motion(browser: Browser, site: dict[str, Any], route: str) -> None:  # noqa: F811
    ctx, w = open_page(browser, site, route, 1280, reduced_motion="reduce")
    long = w.page.evaluate("""() => document.getAnimations().map(a => { const t = a.effect?.getComputedTiming?.() || {};
        return { name: a.animationName || a.transitionProperty || a.constructor.name,
                 d: t.duration, it: t.iterations }; })
        .filter(a => (typeof a.d === 'number' && a.d > 50) || a.it === Infinity)""")
    ctx.close()
    assert not long, f"{route}: animations with reduced motion: {long[:5]}"


@pytest.mark.slow
def test_topology_frame_rate_at_60_nodes(browser: Browser, site: dict[str, Any], admin_token: str) -> None:  # noqa: F811
    topo = httpx.get(
        API + "/network/topology", params={"window": "1h"}, headers={"Authorization": f"Bearer {admin_token}"}
    ).json()
    assert len(topo["nodes"]) == 60 and topo["truncated"], (len(topo["nodes"]), topo["truncated"])
    ctx, w = open_page(browser, site, "/network", 1440)
    p = w.page
    p.wait_for_timeout(2500)  # layout settles
    measure = """async (ms) => { const t = []; const end = performance.now() + ms;
        await new Promise(res => { const f = (now) => { t.push(now);
                                                 if (now < end) requestAnimationFrame(f); else res(); };
                                   requestAnimationFrame(f); });
        const d = t.slice(1).map((x, i) => x - t[i]); return d; }"""
    idle = p.evaluate(measure, 3000)
    rendered = p.locator(".react-flow__node").count()
    t_start = p.evaluate("document.querySelector('.react-flow__viewport')?.style.transform")
    pane = p.locator(".react-flow__pane")
    pane.scroll_into_view_if_needed()
    p.wait_for_timeout(500)
    box = pane.bounding_box()
    assert box, "topology pane not found"
    # an empty spot of the pane (not a node, the legend or the controls), so the drag pans
    cx, cy = p.evaluate(
        """(b) => { for (let fy = 0.75; fy > 0.2; fy -= 0.05) for (let fx = 0.9; fx > 0.3; fx -= 0.05) {
        const x = b.x + b.width * fx, y = b.y + b.height * fy, e = document.elementFromPoint(x, y);
        if (e && e.classList.contains('react-flow__pane')) return [x, y]; } return [null, null]; }""",
        box,
    )
    assert cx is not None, "no empty spot on the pane"
    p.mouse.move(cx, cy)
    p.mouse.down()
    task = p.evaluate_handle(f"({measure})(3000)")
    for i in range(60):
        p.mouse.move(cx + 150 * ((i % 20) / 20 - 0.5), cy + 80 * ((i % 10) / 10 - 0.5))
        p.wait_for_timeout(45)
    p.mouse.up()
    pan = task.json_value()
    t_pan = p.evaluate("document.querySelector('.react-flow__viewport')?.style.transform")
    p.mouse.wheel(0, -400)
    zoom = p.evaluate(measure, 1500)
    t_zoom = p.evaluate("document.querySelector('.react-flow__viewport')?.style.transform")
    ctx.close()

    def summary(d: list[float]) -> dict[str, float]:
        return {
            "fps": round(1000 / statistics.mean(d), 1),
            "p95_ms": round(sorted(d)[int(len(d) * 0.95)], 1),
            "worst_ms": round(max(d), 1),
            "frames": len(d),
        }

    assert rendered == 60, f"{rendered} nodes drawn"
    assert t_start and t_pan != t_start and t_zoom != t_pan, (t_start, t_pan, t_zoom)
    out = {
        "drawn": rendered,
        "transforms": [t_start, t_pan, t_zoom],
        "nodes": len(topo["nodes"]),
        "edges": len(topo["edges"]),
        "idle": summary(idle),
        "pan": summary(pan),
        "after_zoom": summary(zoom),
        "note": "headless Chromium (rAF capped at 60 Hz), shared 8 GB laptop; requestAnimationFrame intervals",
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "topology_fps.json").write_text(json.dumps(out, indent=1) + "\n")
    print("\n", json.dumps(out))
    assert out["pan"]["fps"] >= 30 and out["pan"]["p95_ms"] <= 50, out

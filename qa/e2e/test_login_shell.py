"""Early A8 on the login page and the signed-in shell (E3), plus the browser half of D2.

Web on 127.0.0.1:3001 (ARMIN's build in .next-qa), API on 127.0.0.1:8001. Selectors are the stable names
EREN published (qa/e2e/README.md). Run from qa/:

    DECTOVAR_QA_ADMIN_EMAIL=... DECTOVAR_QA_ADMIN_PASSWORD=... .venv/bin/pytest -q e2e
"""

from __future__ import annotations

import os
import re
import secrets
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from axe_playwright_python.sync_playwright import Axe
from playwright.sync_api import Browser, BrowserContext, Page, expect, sync_playwright

# ARMIN's own copies only. DECTOVAR_QA_DOCKER=1 targets the Docker retest (M14) on localhost:3000 and :8000,
# which LEVI hands over with the native servers stopped; nothing else is allowed.
if os.environ.get("DECTOVAR_QA_DOCKER") == "1":
    WEB, API = "http://localhost:3000", "http://localhost:8000/api/v1"
else:
    WEB, API = "http://127.0.0.1:3001", "http://127.0.0.1:8001/api/v1"
WIDTHS = [360, 768, 1280]
SHELL = "/command"


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    try:
        httpx.get(WEB + "/login", timeout=5).raise_for_status()
    except httpx.HTTPError as e:
        pytest.skip(f"web not running on 3001: {e}")
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture(scope="session")
def admin_token() -> str:
    e, pw = os.environ.get("DECTOVAR_QA_ADMIN_EMAIL"), os.environ.get("DECTOVAR_QA_ADMIN_PASSWORD")
    if not e or not pw:
        pytest.skip("admin credentials not set")
    r = httpx.post(
        API + "/auth/token",
        data={"username": e, "password": pw},
        headers={"X-Forwarded-For": f"2001:db8:e2e::{secrets.randbits(16):x}"},
    )
    return str(r.json()["access_token"])


@pytest.fixture
def user(admin_token: str) -> Iterator[dict[str, str]]:
    email, pw = f"qa-e2e-{uuid.uuid4().hex[:8]}@qa.test", secrets.token_urlsafe(18)
    h = {"Authorization": f"Bearer {admin_token}"}
    r = httpx.post(
        API + "/users", json={"email": email, "name": "QA Browser", "role": "analyst", "password": pw}, headers=h
    )
    assert r.status_code == 201, r.text
    u = {"id": r.json()["id"], "email": email, "password": pw, "name": "QA Browser"}
    yield u
    httpx.patch(f"{API}/users/{u['id']}", json={"is_active": False}, headers=h)


class Watched:
    """A page that records console errors and uncaught exceptions."""

    def __init__(self, ctx: BrowserContext) -> None:
        self.page = ctx.new_page()
        self.errors: list[str] = []
        self.page.on("console", lambda m: self.errors.append(f"console: {m.text}") if m.type == "error" else None)
        self.page.on("pageerror", lambda e: self.errors.append(f"pageerror: {e}"))


@pytest.fixture
def ctx(browser: Browser) -> Iterator[BrowserContext]:
    c = browser.new_context(viewport={"width": 1280, "height": 900})
    yield c
    c.close()


def sign_in(page: Page, u: dict[str, str]) -> None:
    page.goto(WEB + "/login")
    page.get_by_label("Email").fill(u["email"])
    page.get_by_label("Password").fill(u["password"])
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_url(re.compile(r"/(command|live|network|incidents)"), timeout=15_000)


def serious(page: Page) -> list[str]:
    res = Axe().run(page)
    return [
        f"{v['id']} ({v['impact']}): {v['help']} x{len(v['nodes'])}"
        for v in res.response["violations"]
        if v["impact"] in ("serious", "critical")
    ]


def settled(page: Page) -> None:
    """The shell polls, so networkidle never comes: wait for the socket, then let rendering finish."""
    if "/login" not in page.url:
        expect(page.get_by_test_id("connection-status")).to_have_attribute("data-state", "open", timeout=15_000)
    page.wait_for_timeout(1000)


def no_hscroll(page: Page) -> bool:
    return bool(page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"))


# ---------------------------------------------------------------- login page


@pytest.mark.parametrize("width", WIDTHS)
def test_login_axe_and_layout(browser: Browser, width: int) -> None:
    c = browser.new_context(viewport={"width": width, "height": 800})
    w = Watched(c)
    w.page.goto(WEB + "/login")
    w.page.wait_for_load_state("networkidle")
    assert not serious(w.page), serious(w.page)
    assert no_hscroll(w.page), f"horizontal scroll on /login at {width} px"
    assert not w.errors, w.errors
    c.close()


def test_login_by_keyboard_only(ctx: BrowserContext, user: dict[str, str]) -> None:
    w = Watched(ctx)
    p = w.page
    p.goto(WEB + "/login")
    p.wait_for_load_state("networkidle")
    order = []
    for _ in range(12):
        p.keyboard.press("Tab")
        d = p.evaluate("""() => { const e = document.activeElement; const s = getComputedStyle(e);
            return { label: e.getAttribute('aria-label') || e.labels?.[0]?.innerText
                            || e.innerText || e.name || e.tagName,
                     visible: s.outlineStyle !== 'none' && s.outlineWidth !== '0px' || s.boxShadow !== 'none' }; }""")
        order.append(d)
        if "Sign in" in d["label"]:
            break
    labels = [o["label"].strip() for o in order]
    ie, ip, ib = (next(i for i, x in enumerate(labels) if k in x) for k in ("Email", "Password", "Sign in"))
    assert ie < ip < ib, f"focus order {labels}"
    assert all(o["visible"] for o in order), f"focus not visible on {[o['label'] for o in order if not o['visible']]}"
    p.get_by_label("Email").focus()
    p.keyboard.type(user["email"])
    p.keyboard.press("Tab")
    p.keyboard.type(user["password"])
    p.keyboard.press("Enter")
    p.wait_for_url(re.compile(r"/(command|live|network|incidents)"), timeout=15_000)
    assert not w.errors, w.errors


def test_wrong_password_is_announced_and_generic(ctx: BrowserContext, user: dict[str, str]) -> None:
    w = Watched(ctx)
    p = w.page
    p.goto(WEB + "/login")
    for email in (user["email"], f"nobody-{uuid.uuid4().hex[:6]}@qa.test"):
        p.get_by_label("Email").fill(email)
        p.get_by_label("Password").fill("wrong-" + secrets.token_urlsafe(8))
        p.get_by_role("button", name="Sign in").click()
        alert = p.locator('[role="alert"], [aria-live="assertive"], [aria-live="polite"]').filter(
            has_text=re.compile(r"\w")
        )
        expect(alert.first).to_be_visible(timeout=10_000)
        txt = alert.first.inner_text().lower()
        assert "not found" not in txt and "no account" not in txt and "unknown" not in txt, txt
    assert "/login" in p.url
    # a 401 on sign-in is expected; it must not surface as an uncaught error
    assert not [e for e in w.errors if e.startswith("pageerror")], w.errors


def test_demo_entry_signs_in(ctx: BrowserContext) -> None:
    w = Watched(ctx)
    w.page.goto(WEB + "/login")
    w.page.get_by_role("button", name="Open the interactive demo").click()
    w.page.wait_for_url(re.compile(r"/(command|live)"), timeout=15_000)
    expect(w.page.get_by_role("button", name=re.compile(r"^Account: "))).to_be_visible()
    assert not w.errors, w.errors


# ---------------------------------------------------------------- shell


@pytest.mark.parametrize("width", WIDTHS)
def test_shell_axe_layout_console(browser: Browser, user: dict[str, str], width: int) -> None:
    c = browser.new_context(viewport={"width": width, "height": 800})
    w = Watched(c)
    sign_in(w.page, user)
    w.page.goto(WEB + SHELL)
    settled(w.page)
    assert not serious(w.page), serious(w.page)
    assert no_hscroll(w.page), f"horizontal scroll on {SHELL} at {width} px"
    expect(w.page.get_by_test_id("connection-status")).to_have_attribute("data-state", "open", timeout=10_000)
    assert not w.errors, w.errors
    c.close()


def test_mobile_drawer(browser: Browser, user: dict[str, str]) -> None:
    c = browser.new_context(viewport={"width": 360, "height": 740})
    p = Watched(c).page
    sign_in(p, user)
    opener = p.get_by_role("button", name="Open navigation")
    opener.click()
    nav = p.get_by_role("navigation", name="Primary")
    expect(nav).to_be_visible()
    p.keyboard.press("Escape")
    expect(p.get_by_role("button", name="Close navigation")).to_have_count(0, timeout=5_000)
    focused = p.evaluate("document.activeElement?.getAttribute('aria-label')")
    assert focused == "Open navigation", f"focus did not return to the opener: {focused}"
    c.close()


def test_account_menu_and_sign_out(ctx: BrowserContext, user: dict[str, str]) -> None:
    w = Watched(ctx)
    p = w.page
    sign_in(p, user)
    p.get_by_role("button", name=f"Account: {user['name']}").click()
    expect(p.get_by_role("menuitem", name="Profile")).to_be_visible()
    p.get_by_role("menuitem", name="Sign out").click()
    p.wait_for_url(re.compile(r"/login"), timeout=10_000)
    p.goto(WEB + SHELL)
    p.wait_for_url(re.compile(r"/login"), timeout=10_000)
    assert not [c for c in ctx.cookies() if c["name"] == "dv_access" and c["value"]], "access cookie survived sign-out"


def test_reduced_motion(browser: Browser, user: dict[str, str]) -> None:
    c = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce")
    p = Watched(c).page
    sign_in(p, user)
    p.goto(WEB + SHELL)
    settled(p)
    long_anims = p.evaluate("""() => document.getAnimations()
        .map(a => ({ name: a.animationName || a.transitionProperty || a.constructor.name,
                     d: a.effect?.getComputedTiming?.().duration ?? 0,
                     it: a.effect?.getComputedTiming?.().iterations ?? 1 }))
        .filter(a => (typeof a.d === 'number' && a.d > 50) || a.it === Infinity)""")
    assert not long_anims, f"animations still running with reduced motion: {long_anims[:5]}"
    c.close()


def test_revoked_session_returns_to_login(ctx: BrowserContext, user: dict[str, str], admin_token: str) -> None:
    w = Watched(ctx)
    p = w.page
    sign_in(p, user)
    expect(p.get_by_test_id("connection-status")).to_have_attribute("data-state", "open", timeout=10_000)
    r = httpx.patch(
        f"{API}/users/{user['id']}", json={"is_active": False}, headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert r.status_code == 200
    # without any navigation of ours, the page must notice (socket 4401 or a 401 on its next poll) and sign out
    p.wait_for_url(re.compile(r"/login"), timeout=30_000)
    p.goto(WEB + "/incidents")
    p.wait_for_url(re.compile(r"/login"), timeout=10_000)
    assert not [e for e in w.errors if e.startswith("pageerror")], w.errors


# ---------------------------------------------------------------- D2: two tabs refresh at once


@pytest.mark.parametrize("locks", [True, False], ids=["web-locks", "no-web-locks"])
def test_d2_two_tabs_survive_a_simultaneous_refresh(browser: Browser, user: dict[str, str], locks: bool) -> None:
    """Both tabs hit a 401 at once (access cookie gone) by navigating client-side. With Web Locks the client
    serialises: one rotation, the other tab sees it. Without them, both refreshes are held and released
    together so the server sees a reuse: one must get 409 and the tab retry. Neither tab may be signed out."""
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    if not locks:
        ctx.add_init_script("Object.defineProperty(navigator, 'locks', { value: undefined })")
    a, b = Watched(ctx), Watched(ctx)
    sign_in(a.page, user)
    b.page.goto(WEB + SHELL)
    settled(b.page)
    held: list[Any] = []
    statuses: list[int] = []
    if not locks:
        ctx.route("**/api/v1/auth/refresh", lambda route: held.append(route))
    for t in (a, b):
        t.page.on("response", lambda r: statuses.append(r.status) if r.url.endswith("/auth/refresh") else None)
    keep = [c for c in ctx.cookies() if c["name"] != "dv_access"]  # what an expired access token looks like
    ctx.clear_cookies()
    ctx.add_cookies(keep)  # type: ignore[arg-type]
    for t in (a, b):
        t.page.get_by_role("navigation", name="Primary").locator('a[href="/network"]').click(no_wait_after=True)
    if not locks:
        for _ in range(100):
            if len(held) >= 2:
                break
            a.page.wait_for_timeout(100)
        assert len(held) >= 2, f"only {len(held)} refresh(es) sent without Web Locks"
        for r in list(held):
            r.continue_()
        ctx.unroute("**/api/v1/auth/refresh")
    want = 1 if locks else 2
    for _ in range(100):  # until the refresh responses (and any retries) are in, then let pages settle
        if len(statuses) >= want:
            break
        a.page.wait_for_timeout(100)
    a.page.wait_for_timeout(2000)
    print(f"\n[{'locks' if locks else 'no locks'}] refresh statuses: {statuses}")
    if locks:
        assert statuses.count(200) == 1, f"Web Locks should allow exactly one rotation: {statuses}"
    else:
        assert sorted(statuses)[:2] == [200, 409], f"expected one rotation and one 409: {statuses}"
    for t in (a, b):
        assert "/login" not in t.page.url, f"a tab was signed out: {t.page.url} (statuses {statuses})"
        assert t.page.evaluate("fetch('/api/v1/auth/me').then(r => r.status)") == 200
    assert not [e for t in (a, b) for e in t.errors if e.startswith("pageerror")]
    ctx.close()

"""Authentication, sessions, CSRF, throttling, roles (contract v1.2, Authentication section)."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest
from sqlalchemy import select

from dectovar import models
from tests.conftest import PASSWORD, Api, H

LOGIN = "/api/v1/auth/login"


def test_login_sets_cookies_and_me(api: Api) -> None:
    api.make_user("a@x.test", "analyst")
    c = api.new_client()
    r = c.post(LOGIN, json={"email": "A@x.test", "password": PASSWORD}, headers=H)
    assert r.status_code == 200
    assert r.json()["user"]["email"] == "a@x.test"
    sc = r.headers.get_list("set-cookie")
    access = next(x for x in sc if x.startswith("dv_access="))
    refresh = next(x for x in sc if x.startswith("dv_refresh="))
    for cookie in (access, refresh):
        assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Secure" in cookie
    assert "Path=/api/v1;" in access and "Path=/api/v1/auth" in refresh
    me = c.get("/api/v1/auth/me")
    assert me.status_code == 200 and me.json()["role"] == "analyst"
    assert me.json()["created_at"].endswith("Z")


def test_same_error_for_unknown_user_and_wrong_password(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.new_client()
    r1 = c.post(LOGIN, json={"email": "a@x.test", "password": "wrong-password-1"}, headers=H)
    r2 = c.post(LOGIN, json={"email": "nobody@x.test", "password": "wrong-password-1"}, headers=H)
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"]


def test_csrf_header_required_on_unsafe_methods(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.new_client()
    assert c.post(LOGIN, json={"email": "a@x.test", "password": PASSWORD}).status_code == 403
    c = api.login("a@x.test")
    assert c.post("/api/v1/auth/logout").status_code == 403
    assert c.patch("/api/v1/auth/me", json={"name": "x"}).status_code == 403
    assert c.patch("/api/v1/auth/me", json={"name": "x"}, headers=H).status_code == 200


def test_bearer_ignores_cookies_and_skips_csrf(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    # an invalid bearer wins over a valid cookie
    assert c.get("/api/v1/auth/me", headers={"Authorization": "Bearer nope"}).status_code == 401
    auth = api.bearer("a@x.test")
    assert c.patch("/api/v1/auth/me", json={"name": "bee"}, headers=auth).status_code == 200


def test_throttle_pair_limit_and_retry_after(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.new_client()
    for _ in range(5):
        assert c.post(LOGIN, json={"email": "a@x.test", "password": "wrong-password-1"}, headers=H).status_code == 401
    r = c.post(LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers=H)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # /auth/token shares the counters
    r = c.post("/api/v1/auth/token", data={"username": "a@x.test", "password": PASSWORD})
    assert r.status_code == 429
    # another address is not throttled by this pair
    assert (
        api.new_client("10.9.9.9").post(LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers=H).status_code
        == 200
    )


def test_forwarded_for_is_used_from_trusted_proxy(api: Api) -> None:
    api.make_user("a@x.test")
    proxy = api.new_client("127.0.0.1")
    for _ in range(5):
        proxy.post(
            LOGIN,
            json={"email": "a@x.test", "password": "bad-password-1"},
            headers={**H, "X-Forwarded-For": "198.51.100.7"},
        )
    blocked = proxy.post(
        LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers={**H, "X-Forwarded-For": "198.51.100.7"}
    )
    other = proxy.post(
        LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers={**H, "X-Forwarded-For": "198.51.100.8"}
    )
    assert blocked.status_code == 429 and other.status_code == 200
    # an untrusted peer cannot choose its address with the header
    untrusted = api.new_client("203.0.113.50")
    for _ in range(5):
        untrusted.post(
            LOGIN,
            json={"email": "a@x.test", "password": "bad-password-1"},
            headers={**H, "X-Forwarded-For": f"192.0.2.{_}"},
        )
    assert untrusted.post(LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers=H).status_code == 429


def test_refresh_rotates_and_late_reuse_revokes(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    old = c.cookies.get("dv_refresh")
    r = c.post("/api/v1/auth/refresh", headers=H)
    assert r.status_code == 200
    assert c.cookies.get("dv_refresh") != old

    async def _age(s: Any) -> None:
        rows = (await s.execute(select(models.RefreshToken).where(models.RefreshToken.used_at.is_not(None)))).scalars()
        for row in rows:
            row.used_at = row.used_at.replace(year=row.used_at.year - 1)

    api.db(_age)
    thief = api.new_client()
    thief.cookies.set("dv_refresh", old, path="/api/v1/auth")
    assert thief.post("/api/v1/auth/refresh", headers=H).status_code == 401
    # the legitimate session is revoked too
    assert c.get("/api/v1/auth/me").status_code == 401


def test_d2_concurrent_refresh_gives_409_and_keeps_session(api: Api) -> None:
    """D2: two tabs refresh at once with the same cookie."""
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    cookie = c.cookies.get("dv_refresh")
    tab2 = api.new_client()
    tab2.cookies.set("dv_refresh", cookie, path="/api/v1/auth")

    async def both() -> list[int]:
        rs = await asyncio.gather(
            c.ac.post("/api/v1/auth/refresh", headers=H), tab2.ac.post("/api/v1/auth/refresh", headers=H)
        )
        return sorted(r.status_code for r in rs)

    assert api.run(both) == [200, 409]
    assert c.get("/api/v1/auth/me").status_code == 200 or tab2.get("/api/v1/auth/me").status_code == 200
    # the session survived: a further refresh with the winning cookie still works
    winner = c if c.cookies.get("dv_refresh") != cookie else tab2
    assert winner.post("/api/v1/auth/refresh", headers=H).status_code == 200


def test_logout_ends_session_at_once(api: Api) -> None:
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    access = c.cookies.get("dv_access")
    assert c.post("/api/v1/auth/logout", headers=H).status_code == 204
    replay = api.new_client()
    replay.cookies.set("dv_access", access, path="/api/v1")
    assert replay.get("/api/v1/auth/me").status_code == 401


def test_change_password_revokes_other_sessions(api: Api) -> None:
    api.make_user("a@x.test")
    c1 = api.login("a@x.test")
    c2 = api.login("a@x.test")
    bearer = api.bearer("a@x.test")
    r = c1.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "another-good-password-2"},
        headers=H,
    )
    assert r.status_code == 204
    assert c1.get("/api/v1/auth/me").status_code == 200
    assert c2.get("/api/v1/auth/me").status_code == 401
    assert api.client.get("/api/v1/auth/me", headers=bearer).status_code == 401


def test_password_policy(api: Api) -> None:
    api.make_user("admin@x.test", "admin")
    c = api.login("admin@x.test")
    for pw in ("short-1", "x" * 129, "new@x.test"):
        body = {"email": "new@x.test", "name": "N", "role": "viewer", "password": pw}
        assert c.post("/api/v1/users", json=body, headers=H).status_code == 422
    ok = {"email": "new@x.test", "name": "N", "role": "viewer", "password": "twelve-chars-ok"}
    assert c.post("/api/v1/users", json=ok, headers=H).status_code == 201
    assert c.post("/api/v1/users", json=ok, headers=H).status_code == 409


def test_deactivation_and_role_change_end_sessions(api: Api) -> None:
    api.make_user("admin@x.test", "admin")
    uid = api.make_user("a@x.test", "analyst")
    admin = api.login("admin@x.test")
    user = api.login("a@x.test")
    assert admin.patch(f"/api/v1/users/{uid}", json={"role": "viewer"}, headers=H).json()["role"] == "viewer"
    assert user.get("/api/v1/auth/me").status_code == 401
    user = api.login("a@x.test")
    admin.patch(f"/api/v1/users/{uid}", json={"is_active": False}, headers=H)
    assert user.get("/api/v1/auth/me").status_code == 401


def test_last_admin_guard(api: Api) -> None:
    aid = api.make_user("admin@x.test", "admin")
    admin = api.login("admin@x.test")
    assert admin.patch(f"/api/v1/users/{aid}", json={"role": "analyst"}, headers=H).status_code == 409
    assert admin.patch(f"/api/v1/users/{aid}", json={"is_active": False}, headers=H).status_code == 409


def test_demo_login_and_restrictions(api: Api) -> None:
    api.make_user("demo@dectovar.local", "analyst", is_demo=True)
    c = api.new_client()
    r = c.post("/api/v1/auth/demo", headers=H)
    assert r.status_code == 200 and r.json()["user"]["is_demo"] is True
    assert c.patch("/api/v1/auth/me", json={"name": "x"}, headers=H).status_code == 403
    body = {"current_password": PASSWORD, "new_password": "another-good-password-2"}
    assert c.post("/api/v1/auth/change-password", json=body, headers=H).status_code == 403


@pytest.mark.parametrize(
    ("path", "method", "minimum"),
    [
        ("/api/v1/users", "GET", "admin"),
        ("/api/v1/sensors", "GET", "admin"),
        ("/api/v1/audit", "GET", "admin"),
        ("/api/v1/users/assignable", "GET", "analyst"),
    ],
)
def test_roles(api: Api, path: str, method: str, minimum: str) -> None:
    rank = {"viewer": 0, "analyst": 1, "admin": 2}
    for role in rank:
        api.make_user(f"{role}@x.test", role)
    for role, n in rank.items():
        c = api.login(f"{role}@x.test")
        status = c.request(method, path).status_code
        if n >= rank[minimum]:
            assert status in (200, 501), (role, status)
        else:
            assert status == 403, (role, status)


def test_ws_ticket_is_single_use(api: Api) -> None:
    from dectovar.core.security import tickets

    api.make_user("a@x.test")
    c = api.login("a@x.test")
    r = c.post("/api/v1/auth/ws-ticket", headers=H)
    assert r.status_code == 200 and r.json()["expires_in"] == 30
    t = r.json()["ticket"]
    assert tickets.redeem(t) is not None
    assert tickets.redeem(t) is None


def test_d3_argon2_does_not_block_event_loop(api: Api) -> None:
    """D3: while a login hashes, the loop still answers other requests promptly."""
    api.make_user("a@x.test")
    c = api.new_client()

    async def go() -> float:
        async def ping() -> float:
            await asyncio.sleep(0.02)
            t0 = time.perf_counter()
            await c.ac.get("/api/v1/config")
            return time.perf_counter() - t0

        logins = [
            c.ac.post(LOGIN, json={"email": "a@x.test", "password": "wrong-password-x"}, headers=H) for _ in range(3)
        ]
        res = await asyncio.gather(*logins, ping())
        return float(res[-1])

    assert threading.active_count() >= 1
    assert api.run(go) < 0.15


def test_error_envelope_and_request_id(api: Api) -> None:
    r = api.client.get("/api/v1/alerts")
    body = r.json()
    assert r.status_code == 401 and set(body["error"]) >= {"code", "message", "request_id"}
    assert r.headers["x-request-id"] == body["error"]["request_id"]
    api.make_user("a@x.test")
    c = api.login("a@x.test")
    assert c.get("/api/v1/alerts?limit=201").json()["error"]["code"] == "validation_error"
    assert c.get("/api/v1/alerts?offset=-1").status_code == 422
    assert c.get("/api/v1/flows?window=2h").status_code == 422
    assert c.delete("/api/v1/config", headers=H).json()["error"]["code"] == "method_not_allowed"
    big = "x" * (2 * 1024 * 1024 + 10)
    assert (
        c.post(
            "/api/v1/alerts/00000000-0000-0000-0000-000000000000/notes",
            content=big,
            headers={**H, "Content-Type": "application/json"},
        ).status_code
        == 413
    )


def test_health_and_config(api: Api) -> None:
    assert api.client.get("/api/v1/health").json() == {"status": "ok", "database": True, "version": "1.0.0"}
    assert api.client.get("/api/v1/config").json()["demo_mode"] is True


def test_secret_answers_are_not_cacheable(api: Api) -> None:
    """D27 (ARMIN): token, login, ws-ticket and the new sensor key are `no-store`; every answer has nosniff and
    DENY framing, also errors the guard sends itself and pages outside the API."""
    api.make_user("a@x.test", "admin")
    c = api.new_client()
    answers = [
        c.post(LOGIN, json={"email": "a@x.test", "password": PASSWORD}, headers=H),
        c.post("/api/v1/auth/ws-ticket", headers=H),
        c.post("/api/v1/sensors", json={"name": "s"}, headers=H),
        api.new_client().post("/api/v1/auth/token", data={"username": "a@x.test", "password": PASSWORD}),
        c.post("/api/v1/sensors", json={"name": "s"}),  # 403 from the guard, no CSRF header
        c.get("/api/v1/alerts"),
    ]
    assert [r.status_code for r in answers] == [200, 200, 201, 200, 403, 200]
    assert "key" in answers[2].json() and "access_token" in answers[3].json()
    for r in answers:
        assert r.headers["cache-control"] == "no-store", r.request.url
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
        assert "server" not in r.headers
    docs = c.get("/openapi.json")
    assert docs.headers["x-content-type-options"] == "nosniff" and "cache-control" not in docs.headers

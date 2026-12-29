"""A3 auth section, contract v1.2: CSRF, cookies, sessions and revocation, refresh rotation, throttling,
client IP from X-Forwarded-For, enumeration (response and timing), passwords, demo user, sensors, audit,
generic errors. Live against 127.0.0.1:8001 only.
"""

from __future__ import annotations

import statistics
import time
import uuid
from typing import Any

import httpx
import pytest

from api.conftest import BASE, CSRF, Account, Api, cookie_session, fresh_ip, pw, token_for

FAIL_PAIR, FAIL_IP, FAIL_ACCOUNT = 5, 20, 50  # contract v1.1 defaults


def raw(method: str, path: str, **kw: Any) -> httpx.Response:
    return httpx.request(method, BASE + path, timeout=30, **kw)


def login(email: str, password: str, ip: str, *, via: str = "login") -> httpx.Response:
    h = {**CSRF, "X-Forwarded-For": ip}
    if via == "login":
        return raw("POST", "/auth/login", json={"email": email, "password": password}, headers=h)
    return raw("POST", "/auth/token", data={"username": email, "password": password}, headers=h)


def set_cookies(r: httpx.Response) -> dict[str, str]:
    """name -> full Set-Cookie header."""
    out = {}
    for h in r.headers.get_list("set-cookie"):
        out[h.split("=", 1)[0]] = h
    return out


# ---------------------------------------------------------------- cookies and CSRF


def test_login_cookies_attributes(spec: dict[str, Any], accounts: dict[str, Account]) -> None:
    a = accounts["analyst"]
    _, r = cookie_session(spec, a.email, a.password)
    assert r.status_code == 200
    c = {k: v.lower() for k, v in set_cookies(r).items()}
    assert {"dv_access", "dv_refresh"} <= set(c)
    for name, path in (("dv_access", "/api/v1"), ("dv_refresh", "/api/v1/auth")):
        assert "httponly" in c[name], name
        assert "samesite=strict" in c[name], name
        assert any(part.strip() == f"path={path}" for part in c[name].split(";")), (name, c[name])
    assert "max-age=900" in c["dv_access"] or "expires=" in c["dv_access"]


@pytest.mark.parametrize(
    "path,body",
    [
        ("/auth/login", {"email": "x@qa.test", "password": "y" * 12}),
        ("/auth/demo", None),
        ("/auth/refresh", None),
        ("/auth/logout", None),
    ],
)
def test_csrf_header_required_on_auth_posts(path: str, body: dict[str, str] | None) -> None:
    r = raw("POST", path, json=body, headers={"X-Forwarded-For": fresh_ip()})
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden", r.text


def test_csrf_required_for_cookie_mutation(spec: dict[str, Any], accounts: dict[str, Account]) -> None:
    a = accounts["analyst"]
    api, _ = cookie_session(spec, a.email, a.password)
    jar = api.c.cookies
    no_hdr = httpx.Client(base_url=BASE, cookies=jar, headers={"X-Forwarded-For": fresh_ip()})
    assert no_hdr.patch("/auth/me", json={"name": "csrf"}).status_code == 403
    wrong = no_hdr.patch("/auth/me", json={"name": "csrf"}, headers={"X-Requested-With": "XMLHttpRequest"})
    assert wrong.status_code == 403
    assert api.patch("/auth/me", json={"name": "QA analyst"}).status_code == 200
    assert no_hdr.get("/auth/me").status_code == 200  # GET needs no header


def test_bearer_is_exempt_from_csrf(accounts: dict[str, Account]) -> None:
    a = accounts["analyst"]
    t = token_for(a.email, a.password)
    r = raw("PATCH", "/auth/me", json={"name": "QA analyst"}, headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 200, r.text


def test_bearer_present_ignores_cookies_even_if_invalid(spec: dict[str, Any], accounts: dict[str, Account]) -> None:
    a = accounts["analyst"]
    api, _ = cookie_session(spec, a.email, a.password)
    r = api.c.get("/auth/me", headers={"Authorization": "Bearer not-a-token"})
    assert r.status_code == 401, "a bad Bearer must not fall back to the cookie"


def test_ingest_and_token_are_csrf_exempt() -> None:
    r = raw(
        "POST",
        "/auth/token",
        data={"username": "nobody@qa.test", "password": "x" * 12},
        headers={"X-Forwarded-For": fresh_ip()},
    )
    assert r.status_code == 401  # not 403: exempt from the header rule
    r = raw("POST", "/ingest", json={"flows": []}, headers={"X-Sensor-Key": "bad"})
    assert r.status_code == 401, f"/ingest with a bad sensor key: {r.status_code} {r.text[:200]}"


# ---------------------------------------------------------------- sessions and revocation


def test_logout_revokes_access_and_refresh(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("analyst")
    api, _ = cookie_session(spec, u.email, u.password)
    access, refresh = api.c.cookies.get("dv_access"), api.c.cookies.get("dv_refresh", path="/api/v1/auth")
    assert api.post("/auth/logout").status_code == 204
    replay = httpx.Client(base_url=BASE, headers={**CSRF, "X-Forwarded-For": fresh_ip()})
    replay.cookies.set("dv_access", access, path="/api/v1")
    assert replay.get("/auth/me").status_code == 401, "access cookie still valid after logout"
    replay.cookies.set("dv_refresh", refresh, path="/api/v1/auth")
    assert replay.post("/auth/refresh").status_code == 401, "refresh cookie still valid after logout"


def test_logout_with_bearer_ends_that_token(make_user: Any) -> None:
    u = make_user("viewer")
    t = token_for(u.email, u.password)
    h = {"Authorization": f"Bearer {t}"}
    assert raw("GET", "/auth/me", headers=h).status_code == 200
    assert raw("POST", "/auth/logout", headers=h).status_code == 204
    assert raw("GET", "/auth/me", headers=h).status_code == 401


def test_logout_ends_only_its_own_session(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("viewer")
    other = token_for(u.email, u.password)
    api, _ = cookie_session(spec, u.email, u.password)
    assert api.post("/auth/logout").status_code == 204
    assert raw("GET", "/auth/me", headers={"Authorization": f"Bearer {other}"}).status_code == 200


def test_change_password_revokes_other_sessions_only(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("analyst")
    other_bearer = token_for(u.email, u.password)
    other_cookie, _ = cookie_session(spec, u.email, u.password)
    me, _ = cookie_session(spec, u.email, u.password)
    new = pw()
    r = me.post("/auth/change-password", json={"current_password": u.password, "new_password": new})
    assert r.status_code == 204, r.text
    assert me.get("/auth/me").status_code == 200, "the session that changed the password must survive"
    assert raw("GET", "/auth/me", headers={"Authorization": f"Bearer {other_bearer}"}).status_code == 401
    assert other_cookie.c.get("/auth/me").status_code == 401
    assert other_cookie.c.post("/auth/refresh").status_code == 401, "other session's refresh still works"
    assert login(u.email, u.password, fresh_ip()).status_code == 401
    assert login(u.email, new, fresh_ip()).status_code == 200


def test_change_password_wrong_current_is_refused(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("analyst")
    me, _ = cookie_session(spec, u.email, u.password)
    r = me.post("/auth/change-password", json={"current_password": "wrong-" + pw(), "new_password": pw()})
    assert r.status_code in (401, 403, 422), r.text
    assert login(u.email, u.password, fresh_ip()).status_code == 200


@pytest.mark.parametrize("change", [{"is_active": False}, {"role": "viewer"}])
def test_deactivation_and_role_change_revoke_all(
    spec: dict[str, Any], make_user: Any, admin: Api, change: dict[str, Any]
) -> None:
    u = make_user("analyst")
    t = token_for(u.email, u.password)
    c, _ = cookie_session(spec, u.email, u.password)
    assert admin.patch(f"/users/{u.id}", template="/users/{id}", json=change).status_code == 200
    assert raw("GET", "/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401
    assert c.c.get("/auth/me").status_code == 401
    assert c.c.post("/auth/refresh").status_code == 401


def test_deactivated_user_cannot_sign_in_and_error_is_generic(make_user: Any, admin: Api) -> None:
    u = make_user("viewer")
    admin.patch(f"/users/{u.id}", template="/users/{id}", json={"is_active": False})
    r = login(u.email, u.password, fresh_ip())
    unknown = login(f"nobody-{uuid.uuid4().hex[:6]}@qa.test", u.password, fresh_ip())
    assert r.status_code == unknown.status_code == 401
    assert r.json()["error"]["message"] == unknown.json()["error"]["message"]


# ---------------------------------------------------------------- refresh rotation (v1.2)


def test_refresh_rotates(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("viewer")
    api, _ = cookie_session(spec, u.email, u.password)
    old = api.c.cookies.get("dv_refresh", path="/api/v1/auth")
    r = api.post("/auth/refresh")
    assert r.status_code == 200, r.text
    assert api.c.cookies.get("dv_refresh", path="/api/v1/auth") != old
    assert api.get("/auth/me").status_code == 200


def _replay_client(refresh: str) -> httpx.Client:
    c = httpx.Client(base_url=BASE, headers={**CSRF, "X-Forwarded-For": fresh_ip()})
    c.cookies.set("dv_refresh", refresh, path="/api/v1/auth")
    return c


def test_d2_concurrent_refresh_within_10s_is_409_and_revokes_nothing(spec: dict[str, Any], make_user: Any) -> None:
    """D2: two tabs refreshing at once must not end the session."""
    u = make_user("viewer")
    api, _ = cookie_session(spec, u.email, u.password)
    old = api.c.cookies.get("dv_refresh", path="/api/v1/auth")
    assert api.post("/auth/refresh").status_code == 200
    r = _replay_client(old).post("/auth/refresh")
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict", r.text
    assert not set_cookies(r), "409 must issue nothing"
    assert api.get("/auth/me").status_code == 200
    assert api.post("/auth/refresh").status_code == 200, "409 must revoke nothing"


@pytest.mark.slow
def test_refresh_reuse_after_10s_revokes_family(spec: dict[str, Any], make_user: Any) -> None:
    u = make_user("viewer")
    api, _ = cookie_session(spec, u.email, u.password)
    old = api.c.cookies.get("dv_refresh", path="/api/v1/auth")
    assert api.post("/auth/refresh").status_code == 200
    time.sleep(11)
    assert _replay_client(old).post("/auth/refresh").status_code == 401
    assert api.c.post("/auth/refresh").status_code == 401, "the rotated token survived the reuse"
    assert api.c.get("/auth/me").status_code == 401, "the access token survived the reuse"


# ---------------------------------------------------------------- throttling and client IP


def _fail(email: str, ip: str, n: int, via: str = "login") -> list[int]:
    return [login(email, "wrong-" + pw(), ip, via=via).status_code for _ in range(n)]


def test_throttle_pair_5_then_429_even_with_right_password(make_user: Any) -> None:
    u, ip = make_user("viewer"), fresh_ip()
    assert _fail(u.email, ip, FAIL_PAIR) == [401] * FAIL_PAIR
    r = login(u.email, u.password, ip)
    assert r.status_code == 429, "correct password accepted after the pair limit"
    assert int(r.headers["retry-after"]) > 0
    assert login(u.email, u.password, fresh_ip()).status_code == 200, "other IPs must still work"


def test_login_and_token_share_counters(make_user: Any) -> None:
    u, ip = make_user("viewer"), fresh_ip()
    _fail(u.email, ip, 3, via="login")
    _fail(u.email, ip, 2, via="token")
    assert login(u.email, u.password, ip, via="token").status_code == 429
    assert login(u.email, u.password, ip, via="login").status_code == 429


def test_throttle_per_ip_20_across_accounts() -> None:
    ip = fresh_ip()
    codes = [
        login(f"spray-{i}-{uuid.uuid4().hex[:6]}@qa.test", "wrong-" + pw(), ip).status_code for i in range(FAIL_IP)
    ]
    assert codes == [401] * FAIL_IP, codes
    assert login(f"spray-x-{uuid.uuid4().hex[:6]}@qa.test", pw(), ip).status_code == 429


@pytest.mark.slow
def test_throttle_per_account_50_across_ips(make_user: Any) -> None:
    """Also documents the cost: anyone can lock an account for 15 minutes with 50 guesses."""
    u = make_user("viewer")
    codes = [login(u.email, "wrong-" + pw(), fresh_ip()).status_code for _ in range(FAIL_ACCOUNT)]
    assert codes == [401] * FAIL_ACCOUNT
    assert login(u.email, u.password, fresh_ip()).status_code == 429


def test_xff_rightmost_untrusted_hop_is_the_client(make_user: Any) -> None:
    """A client cannot rotate the left-most XFF entry to escape the per-pair limit."""
    u, real = make_user("viewer"), fresh_ip()
    for _ in range(FAIL_PAIR):
        spoof = fresh_ip()
        assert login(u.email, "wrong-" + pw(), f"{spoof}, {real}").status_code == 401
    assert login(u.email, u.password, f"{fresh_ip()}, {real}").status_code == 429


def test_xff_trusted_hops_are_skipped(make_user: Any) -> None:
    """`real, 127.0.0.1`: loopback is a trusted proxy, so the client is `real`."""
    u, real = make_user("viewer"), fresh_ip()
    _fail(u.email, f"{real}, 127.0.0.1", FAIL_PAIR)
    assert login(u.email, u.password, real).status_code == 429


def test_xff_garbage_does_not_crash_or_bypass(make_user: Any) -> None:
    u = make_user("viewer")
    for bad in ["not-an-ip", "", ",,,", "999.1.1.1", "' OR 1=1 --", "a" * 5000]:
        r = login(u.email, "wrong-" + pw(), bad)
        assert r.status_code in (401, 429), (bad[:20], r.status_code)


def test_audit_records_client_ip_from_xff(admin_creds: tuple[str, str], spec: dict[str, Any]) -> None:
    ip = fresh_ip()
    t = token_for(*admin_creds, ip=ip)
    a = Api(spec, token=t, ip=f"{fresh_ip()}, {ip}")
    email = f"qa-audit-{uuid.uuid4().hex[:8]}@qa.test"
    r = a.post("/users", json={"email": email, "name": "QA audit", "role": "viewer", "password": pw()})
    assert r.status_code == 201
    uid = r.json()["id"]
    rows = a.get("/audit", params={"target_id": uid}).json()["items"]
    assert rows, "user creation left no audit row"
    assert rows[0]["ip"] == ip, rows[0]
    assert rows[0]["actor"] is not None
    a.patch(f"/users/{uid}", template="/users/{id}", json={"is_active": False})


# ---------------------------------------------------------------- enumeration


def test_enumeration_same_response(make_user: Any) -> None:
    u = make_user("viewer")
    known = login(u.email, "wrong-" + pw(), fresh_ip())
    unknown = login(f"nobody-{uuid.uuid4().hex[:8]}@qa.test", "wrong-" + pw(), fresh_ip())
    assert known.status_code == unknown.status_code == 401
    k, n = known.json()["error"], unknown.json()["error"]
    assert (k["code"], k["message"], k.get("details")) == (n["code"], n["message"], n.get("details"))
    drop = {"x-request-id", "date", "content-length"}
    assert {h for h in known.headers if h not in drop} == {h for h in unknown.headers if h not in drop}


@pytest.mark.slow
def test_enumeration_by_timing(make_user: Any) -> None:
    """Median sign-in time for a known account with a wrong password vs an unknown account.
    Interleaved, fresh IPs each time so throttling never kicks in. Fails if they differ by more than
    25 % and 15 ms. Numbers are printed for the report."""
    accts = [make_user("viewer") for _ in range(4)]
    k_times, u_times = [], []
    for i in range(24):
        for kind in ("k", "u") if i % 2 else ("u", "k"):
            email = accts[i % 4].email if kind == "k" else f"nobody-{uuid.uuid4().hex[:8]}@qa.test"
            t0 = time.perf_counter()
            r = login(email, "wrong-" + pw(), fresh_ip())
            dt = (time.perf_counter() - t0) * 1000
            assert r.status_code == 401
            (k_times if kind == "k" else u_times).append(dt)
    k, u = statistics.median(k_times), statistics.median(u_times)
    print(f"\ntiming: known-wrong median {k:.1f} ms, unknown median {u:.1f} ms (n={len(k_times)} each)")
    assert abs(k - u) <= max(15, 0.25 * max(k, u)), f"known {k:.1f} ms vs unknown {u:.1f} ms"


# ---------------------------------------------------------------- passwords and users


@pytest.mark.parametrize("password", ["short-11ch", "x" * 129, "EMAIL"])
def test_password_policy(admin: Api, password: str) -> None:
    email = f"qa-pw-{uuid.uuid4().hex[:8]}@qa.test"
    body = {"email": email, "name": "QA pw", "role": "viewer", "password": email if password == "EMAIL" else password}
    r = admin.post("/users", json=body)
    assert r.status_code == 422, r.text


def test_password_policy_bounds_accepted(admin: Api) -> None:
    for n in (12, 128):
        email = f"qa-pw-{uuid.uuid4().hex[:8]}@qa.test"
        r = admin.post("/users", json={"email": email, "name": "QA pw", "role": "viewer", "password": "p" * n})
        assert r.status_code == 201, (n, r.text)
        admin.patch(f"/users/{r.json()['id']}", template="/users/{id}", json={"is_active": False})


def test_duplicate_email_is_409(admin: Api, accounts: dict[str, Account]) -> None:
    v = accounts["viewer"]
    r = admin.post("/users", json={"email": v.email, "name": "dup", "role": "viewer", "password": pw()})
    assert r.status_code == 409
    upper = admin.post("/users", json={"email": v.email.upper(), "name": "dup", "role": "viewer", "password": pw()})
    assert upper.status_code == 409, "emails differing only in case create a second account"


def all_users(api: Api) -> list[dict[str, Any]]:
    """Every user, across all pages (the list caps `limit` at 200)."""
    out: list[dict[str, Any]] = []
    while True:
        page = api.get("/users", params={"limit": 200, "offset": len(out)}).json()
        out += page["items"]
        if not page["items"] or len(out) >= page["total"]:
            return out


def test_cannot_remove_last_active_admin(admin: Api, admin_creds: tuple[str, str]) -> None:
    """Make the QA admin the only active admin by deactivating the other admins this suite created
    (emails `qa-*@qa.test`), try to demote and deactivate it (409 each), then restore them.
    Skips if an admin exists that QA did not create, since QA must not touch it. Before each attempt it
    re-checks that exactly one active admin is left, so a listing error can never demote the QA admin."""
    users = all_users(admin)
    me = next(u for u in users if u["email"] == admin_creds[0])
    others = [u for u in users if u["role"] == "admin" and u["is_active"] and u["id"] != me["id"]]
    foreign = [u["email"] for u in others if not (u["email"].startswith("qa-") and u["email"].endswith("@qa.test"))]
    if foreign:
        pytest.skip(f"active admins not created by QA: {foreign}")
    try:
        for u in others:
            r = admin.patch(f"/users/{u['id']}", template="/users/{id}", json={"is_active": False})
            assert r.status_code == 200, r.text
        for change in ({"role": "analyst"}, {"is_active": False}):
            active = [u["email"] for u in all_users(admin) if u["role"] == "admin" and u["is_active"]]
            assert active == [me["email"]], f"aborting before touching the QA admin: active admins {active}"
            r = admin.patch(f"/users/{me['id']}", template="/users/{id}", json=change)
            assert r.status_code == 409, (change, r.text)
        assert admin.get("/auth/me").status_code == 200, "the refused change still ended the admin's session"
    finally:
        for u in others:
            admin.patch(f"/users/{u['id']}", template="/users/{id}", json={"is_active": True})


def test_password_never_returned(admin: Api) -> None:
    body = str(all_users(admin)).lower()
    assert "password" not in body and "argon2" not in body and "hash" not in body


# ---------------------------------------------------------------- demo user


@pytest.fixture
def demo(spec: dict[str, Any]) -> Api:
    api = Api(spec, ip=fresh_ip())
    r = api.c.post("/auth/demo")
    if r.status_code != 200:
        pytest.fail(f"DEMO_MODE=true but /auth/demo gives {r.status_code}: {r.text[:150]} (D5)")
    return api


def test_demo_cannot_edit_profile_or_password(demo: Api) -> None:
    assert demo.patch("/auth/me", json={"name": "pwned"}).status_code == 403
    r = demo.post("/auth/change-password", json={"current_password": "x" * 12, "new_password": pw()})
    assert r.status_code == 403


def test_demo_is_not_admin(demo: Api) -> None:
    for path in ("/users", "/sensors", "/audit"):
        assert demo.get(path).status_code == 403, path


# ---------------------------------------------------------------- sensors


def test_sensor_key_shown_once_and_revocable(admin: Api) -> None:
    r = admin.post("/sensors", json={"name": f"qa-{uuid.uuid4().hex[:6]}"})
    assert r.status_code == 201, r.text
    s = r.json()
    key = s["key"]
    assert len(key) >= 24
    listed = admin.get("/sensors", params={"limit": 200}).text
    assert key not in listed, "sensor key visible after creation"
    assert s["state"] == "never_seen"
    r = raw("POST", "/ingest", json={"flows": []}, headers={"X-Sensor-Key": key})
    assert r.status_code in (202, 501), r.text
    assert admin.delete(f"/sensors/{s['id']}", template="/sensors/{id}").status_code in (200, 204)
    r = raw("POST", "/ingest", json={"flows": []}, headers={"X-Sensor-Key": key})
    assert r.status_code == 401, f"deleted sensor key still accepted: {r.status_code}"


# ---------------------------------------------------------------- generic errors


def test_oversize_body_413() -> None:
    r = raw(
        "POST",
        "/auth/login",
        content=b'{"email":"' + b"a" * (2 * 1024 * 1024 + 10) + b'"}',
        headers={**CSRF, "Content-Type": "application/json", "X-Forwarded-For": fresh_ip()},
    )
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_405_shape() -> None:
    r = raw("PUT", "/health", headers=CSRF)
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"


def test_malformed_uuid_is_422(admin: Api) -> None:
    r = admin.c.patch("/users/not-a-uuid", json={"name": "x"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_errors_do_not_leak_internals(admin: Api) -> None:
    probes = [
        admin.c.patch("/users/not-a-uuid", json={"name": "x"}),
        admin.c.post("/users", content=b"{not json", headers={"Content-Type": "application/json"}),
        raw("GET", "/does-not-exist"),
        raw("POST", "/auth/token", data={"username": "a" * 10_000, "password": "b"}),
    ]
    for r in probes:
        t = r.text.lower()
        for marker in ("traceback", "sqlalchemy", "asyncpg", "site-packages", 'file "', "psycopg"):
            assert marker not in t, (r.request.url, marker, r.text[:200])


def test_d3_sign_in_does_not_block_the_event_loop(accounts: dict[str, Account]) -> None:
    """D3: Argon2 must run off the event loop. If it blocks the loop, a /health request made while 8
    sign-ins run waits for the whole serial chain (8 x one sign-in). Off the loop, it waits only for CPU.
    Pass if the worst /health is under half the serial chain. Numbers are printed for the report."""
    import concurrent.futures as cf

    a = accounts["viewer"]
    single = statistics.median(_login_ms(a) for _ in range(3))
    base = statistics.median(_health_ms() for _ in range(5))
    with cf.ThreadPoolExecutor(9) as ex:
        logins = [ex.submit(login, a.email, a.password, fresh_ip()) for _ in range(8)]
        time.sleep(0.02)
        during = [ex.submit(_health_ms) for _ in range(6)]
        worst = max(f.result() for f in during)
        assert all(f.result().status_code == 200 for f in logins)
    chain = 8 * single
    print(
        f"\nhealth: baseline {base:.1f} ms, worst during 8 sign-ins {worst:.1f} ms; "
        f"one sign-in {single:.1f} ms, serial chain {chain:.0f} ms"
    )
    assert worst < 0.5 * chain, f"/health waited {worst:.0f} ms, near the serial chain of {chain:.0f} ms"


def _login_ms(a: Account) -> float:
    t0 = time.perf_counter()
    assert login(a.email, a.password, fresh_ip()).status_code == 200
    return (time.perf_counter() - t0) * 1000


def _health_ms() -> float:
    t0 = time.perf_counter()
    raw("GET", "/health")
    return (time.perf_counter() - t0) * 1000

"""A3: every route by every role, against the live API.

Every route in the contract is built since M6-M9, so a 501 is now a failure for every role (it was an xfail,
`not built`, while intel, analysis and reports were stubs). A 5xx of any kind is a failure.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from api.conftest import Account, Api, cookie_session, record, token_for
from api.role_matrix import ROUTES, expected

ROLES = ["anonymous", "viewer", "analyst", "admin", "demo", "deactivated"]
# Routes that end or create sessions are tested in test_auth_live, not by blind calls here.
SESSION_ROUTES = {
    ("POST", "/auth/login"),
    ("POST", "/auth/demo"),
    ("POST", "/auth/refresh"),
    ("POST", "/auth/logout"),
    ("POST", "/auth/token"),
}
CASES = [(m, p, a) for m, p, a in ROUTES if (m, p) not in SESSION_ROUTES]


@pytest.fixture(scope="module")
def clients(spec: dict[str, Any], accounts: dict[str, Account], make_user: Any, admin: Api) -> dict[str, Api]:
    out = {"anonymous": Api(spec)}
    for role in ("viewer", "analyst", "admin"):
        a = accounts[role]
        out[role] = Api(spec, token=token_for(a.email, a.password))
    demo = Api(spec)
    if demo.post("/auth/demo").status_code == 200:
        out["demo"] = demo
    gone = make_user("analyst")
    t = token_for(gone.email, gone.password)
    assert admin.patch(f"/users/{gone.id}", template="/users/{id}", json={"is_active": False}).status_code == 200
    out["deactivated"] = Api(spec, token=t)
    return out


def concrete(path: str) -> str:
    return path.replace("{ip}", "10.20.0.10").replace("{id}", str(uuid.uuid4()))


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize(("method", "path", "access"), CASES, ids=[f"{m} {p}" for m, p, _ in CASES])
def test_route_by_role(clients: dict[str, Api], method: str, path: str, access: str, role: str) -> None:
    if role not in clients:
        record(
            {
                "method": method,
                "path": path,
                "access": access,
                "role": role,
                "expected": None,
                "status": None,
                "outcome": "blocked",
            }
        )
        pytest.skip("demo sign-in unavailable (/auth/demo is not 200): see defect D5")
    want = expected(access, role)  # type: ignore[arg-type]
    kw: dict[str, Any] = {}
    if method in ("POST", "PATCH"):
        kw["json"] = {}
    r: httpx.Response = clients[role].req(method, concrete(path), template=path, **kw)
    got = r.status_code
    outcome = "pass"
    try:
        if want == "allow":
            assert got not in (401, 403), f"{role} refused on {method} {path}: {got} {r.text[:200]}"
            assert got < 500, f"{role} on {method} {path}: server error {got} {r.text[:200]}"
        else:
            assert got == want, f"{role} on {method} {path}: expected {want}, got {got} {r.text[:200]}"
    except AssertionError:
        outcome = "fail"
        raise
    finally:
        record(
            {
                "method": method,
                "path": path,
                "access": access,
                "role": role,
                "expected": want,
                "status": got,
                "outcome": outcome,
            }
        )


def test_demo_sign_in_works(clients: dict[str, Api]) -> None:
    assert "demo" in clients, "DEMO_MODE=true but /auth/demo does not sign in (D5)"


def test_demo_session_is_demo_analyst(clients: dict[str, Api]) -> None:
    if "demo" not in clients:
        pytest.skip("D5")
    me = clients["demo"].get("/auth/me").json()
    assert me["is_demo"] is True and me["role"] == "analyst"


def test_cookie_session_matches_bearer_for_admin_route(spec: dict[str, Any], accounts: dict[str, Account]) -> None:
    v = accounts["viewer"]
    api, r = cookie_session(spec, v.email, v.password)
    assert r.status_code == 200
    assert api.get("/users").status_code == 403

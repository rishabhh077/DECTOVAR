"""Live API fixtures. Targets ARMIN's own instance only (127.0.0.1:8001, database dectovar_test).

Environment:
  DECTOVAR_QA_API             default http://127.0.0.1:8001/api/v1
  DECTOVAR_QA_ADMIN_EMAIL     admin created with `dectovar.cli create-admin`
  DECTOVAR_QA_ADMIN_PASSWORD

Each test that signs in uses its own random X-Forwarded-For address from 2001:db8::/32, so
throttle counters never leak between tests. That works only because the API trusts loopback as a
proxy (TRUSTED_PROXIES default); test_auth_live checks that rule directly.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from jsonschema import Draft202012Validator

BASE = os.environ.get("DECTOVAR_QA_API", "http://127.0.0.1:8001/api/v1")
_u = urlparse(BASE)
if (_u.hostname, _u.port) not in {("127.0.0.1", 8001), ("127.0.0.1", 3001)}:
    raise RuntimeError(f"refusing to test {BASE}: ARMIN tests only 127.0.0.1:8001 and :3001")

CSRF = {"X-Requested-With": "dectovar"}
_seen_ips: set[str] = set()


def fresh_ip() -> str:
    """A never-used client address for X-Forwarded-For, from the IPv6 documentation range
    2001:db8::/32, random per call, so throttle counters from earlier runs (15 min) never collide."""
    while True:
        ip = "2001:db8:" + ":".join(f"{secrets.randbits(16):x}" for _ in range(6))
        if ip not in _seen_ips:
            _seen_ips.add(ip)
            return ip


def pw() -> str:
    return secrets.token_urlsafe(18)


@dataclass
class Account:
    id: str
    email: str
    password: str
    role: str


class Api:
    """httpx client that validates every response against the live OpenAPI document."""

    def __init__(self, spec: dict[str, Any], *, token: str | None = None, ip: str | None = None,
                 csrf: bool = True) -> None:
        headers = dict(CSRF) if csrf else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if ip:
            headers["X-Forwarded-For"] = ip
        self.c = httpx.Client(base_url=BASE, headers=headers, timeout=30)
        self.spec = spec

    def req(self, method: str, path: str, template: str | None = None, **kw: Any) -> httpx.Response:
        r = self.c.request(method, path, **kw)
        conform(self.spec, method, template or path, r)
        return r

    def get(self, path: str, **kw: Any) -> httpx.Response:
        return self.req("GET", path, **kw)

    def post(self, path: str, **kw: Any) -> httpx.Response:
        return self.req("POST", path, **kw)

    def patch(self, path: str, **kw: Any) -> httpx.Response:
        return self.req("PATCH", path, **kw)

    def delete(self, path: str, **kw: Any) -> httpx.Response:
        return self.req("DELETE", path, **kw)


ERROR_CODES = {401: "unauthenticated", 403: "forbidden", 404: "not_found", 405: "method_not_allowed",
               409: "conflict", 413: "payload_too_large", 422: "validation_error", 429: "rate_limited",
               500: "internal", 501: "not_implemented"}


def conform(spec: dict[str, Any], method: str, template: str, r: httpx.Response) -> None:
    """Status is documented for the operation, and the body validates against its schema."""
    if r.status_code >= 400:
        body = r.json()
        assert set(body) == {"error"}, body
        err = body["error"]
        assert {"code", "message", "request_id"} <= set(err), err
        assert err["code"] == ERROR_CODES.get(r.status_code), (r.status_code, err)
        if r.status_code == 429:
            assert r.headers.get("retry-after", "").isdigit(), "429 without Retry-After"
    op = _operation(spec, method, template)
    assert op is not None, f"{method} {template} is not in the OpenAPI document"
    doc = op["responses"].get(str(r.status_code))
    if r.status_code not in (405, 413, 501):  # generic middleware answers, not per operation
        assert doc is not None, f"{method} {template} returned undocumented {r.status_code}"
    if doc is None or "content" not in doc or r.status_code == 204 or r.status_code >= 400:
        return  # error bodies are checked against the contract shape above; ErrorBody schema in test_schema
    if "application/json" not in r.headers.get("content-type", ""):
        return
    schema = doc["content"].get("application/json", {}).get("schema")
    if schema:
        # "#/components/..." refs resolve against the root, so carry the components along.
        Draft202012Validator({**schema, "components": spec["components"]}).validate(r.json())


def _norm(p: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", p)


def _operation(spec: dict[str, Any], method: str, template: str) -> dict[str, Any] | None:
    want = _norm("/api/v1" + template)
    for path, ops in spec["paths"].items():
        if _norm(path) == want and method.lower() in ops:
            return dict(ops[method.lower()])
    return None


# ---------------------------------------------------------------- fixtures


@pytest.fixture(scope="session")
def spec() -> dict[str, Any]:
    try:
        r = httpx.get(f"{BASE}/openapi.json", timeout=5)
    except httpx.HTTPError as e:
        pytest.skip(f"API not running at {BASE}: {e}")
    if r.status_code != 200:
        pytest.skip(f"no OpenAPI at {BASE}")
    return r.json()


@pytest.fixture(scope="session")
def admin_creds() -> tuple[str, str]:
    e, p = os.environ.get("DECTOVAR_QA_ADMIN_EMAIL"), os.environ.get("DECTOVAR_QA_ADMIN_PASSWORD")
    if not e or not p:
        pytest.skip("DECTOVAR_QA_ADMIN_EMAIL / DECTOVAR_QA_ADMIN_PASSWORD not set")
    return e, p


def token_for(email: str, password: str, ip: str | None = None) -> str:
    r = httpx.post(f"{BASE}/auth/token", data={"username": email, "password": password},
                   headers={"X-Forwarded-For": ip or fresh_ip()}, timeout=30)
    assert r.status_code == 200, r.text
    return str(r.json()["access_token"])


@pytest.fixture(scope="session")
def admin(spec: dict[str, Any], admin_creds: tuple[str, str]) -> Api:
    return Api(spec, token=token_for(*admin_creds))


@pytest.fixture(scope="session")
def make_user(admin: Api) -> Iterator[Any]:
    created: list[str] = []

    def make(role: str = "analyst") -> Account:
        email = f"qa-{role}-{uuid.uuid4().hex[:10]}@qa.test"
        password = pw()
        r = admin.post("/users", json={"email": email, "name": f"QA {role}", "role": role, "password": password})
        assert r.status_code == 201, r.text
        created.append(r.json()["id"])
        return Account(r.json()["id"], email, password, role)

    yield make
    for uid in created:  # no DELETE /users in the contract; deactivate what we made
        admin.patch(f"/users/{uid}", template="/users/{id}", json={"is_active": False})


@pytest.fixture(scope="session")
def accounts(make_user: Any) -> dict[str, Account]:
    return {r: make_user(r) for r in ("viewer", "analyst", "admin")}


def cookie_session(spec: dict[str, Any], email: str, password: str) -> tuple[Api, httpx.Response]:
    api = Api(spec, ip=fresh_ip())
    r = api.post("/auth/login", json={"email": email, "password": password})
    return api, r


# ---------------------------------------------------------------- results file for the report

RESULTS = Path(__file__).resolve().parent / "results"
_matrix: list[dict[str, Any]] = []


def record(row: dict[str, Any]) -> None:
    _matrix.append(row)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if not _matrix:
        return
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "role_matrix.json").write_text(json.dumps(sorted(_matrix, key=lambda r: (r["path"], r["method"],
                                                         r["role"])), indent=1) + "\n")

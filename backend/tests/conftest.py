"""Test harness. Each pytest process gets its own schema in the dectovar_test database (`t_<pid>`), created
and migrated at the start and dropped at the end, so concurrent runs never share tables and `public` (ARMIN's)
is untouched. Set TEST_DATABASE_SCHEMA to use (and keep) a fixed schema instead."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

# D37: the suite never reads the developer's backend/data or qa/ results (a trained model, evaluations, bench
# results). Every data path points into a throwaway folder; tests that need a file write their own.
_DATA = tempfile.mkdtemp(prefix="dectovar-test-data-")
atexit.register(shutil.rmtree, _DATA, True)
os.environ.update(
    DATA_DIR=_DATA,
    MODEL_DIR=os.path.join(_DATA, "models"),
    MODEL_EVALUATION_PATH=os.path.join(_DATA, "models", "evaluation.json"),
    RULE_EVALUATION_PATH=os.path.join(_DATA, "eval", "rules.json"),
    DETECTION_LIMITS_PATH=os.path.join(_DATA, "limits", "limits.json"),
    BENCH_RESULTS_PATH=os.path.join(_DATA, "bench", "throughput.json"),
)
os.environ.update(
    ENV="test",
    DATABASE_URL=os.environ.get("TEST_DATABASE_URL", "postgresql+asyncpg://127.0.0.1:5432/dectovar_test"),
    DATABASE_SCHEMA=os.environ.get("TEST_DATABASE_SCHEMA") or f"t_{os.getpid()}",
    SECRET_KEY="test-secret-" + "k" * 40,
    DEMO_MODE="true",
    INTEL_AUTO_SYNC="false",
)

from collections.abc import Awaitable, Callable, Iterator  # noqa: E402
from typing import Any, TypeVar  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from alembic import command  # noqa: E402
from dectovar.core.config import BACKEND_DIR, get_settings  # noqa: E402

T = TypeVar("T")
H = {"X-Requested-With": "dectovar"}
PASSWORD = "correct-horse-battery-1"
BASE = "https://testserver"  # https, so Secure cookies come back


def _migrate() -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    command.upgrade(cfg, "head")


TABLES = (
    "audit_log, alert_notes, incident_events, response_actions, alerts, incidents, reports, flows, auth_events, "
    "assets, runs, refresh_tokens, auth_sessions, sensors, rules, indicators, intel_lookups, intel_providers, users"
)


class Api:
    """A TestClient plus a way to run coroutines on the app's own event loop."""

    def __init__(self, client: TestClient) -> None:
        self.client = client

    def run(self, fn: Callable[[], Awaitable[T]]) -> T:
        return self.client.portal.call(fn)  # type: ignore[union-attr]

    def db(self, fn: Callable[[Any], Awaitable[T]]) -> T:
        from dectovar.core.db import sessionmaker

        async def _go() -> T:
            async with sessionmaker()() as s:
                out = await fn(s)
                await s.commit()
                return out

        return self.run(_go)

    def make_user(self, email: str, role: str = "analyst", password: str = PASSWORD, **kw: Any) -> str:
        from dectovar import models
        from dectovar.core.security import hash_password

        async def _add(s: Any) -> str:
            u = models.User(
                email=email,
                name=kw.pop("name", email.split("@")[0]),
                role=role,
                password_hash=hash_password(password),
                **kw,
            )
            s.add(u)
            await s.flush()
            return str(u.id)

        return self.db(_add)

    def new_client(self, peer: str = "127.0.0.1", raise_server_exceptions: bool = True) -> Client:
        """An independent cookie jar on the app's loop, connecting from `peer`."""
        return Client(self, peer, raise_server_exceptions)

    def login(self, email: str, password: str = PASSWORD) -> Client:
        c = self.new_client()
        r = c.post("/api/v1/auth/login", json={"email": email, "password": password}, headers=H)
        assert r.status_code == 200, r.text
        return c

    def sensor_key(self, admin: Client) -> str:
        r = admin.post("/api/v1/sensors", json={"name": "test sensor"}, headers=H)
        assert r.status_code == 201, r.text
        return str(r.json()["key"])

    def bearer(self, email: str, password: str = PASSWORD) -> dict[str, str]:
        r = self.client.post("/api/v1/auth/token", data={"username": email, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}


class Client:
    def __init__(self, api: Api, peer: str, raise_server_exceptions: bool = True) -> None:
        self.api = api
        transport = httpx.ASGITransport(
            app=api.client.app, client=(peer, 50000), raise_app_exceptions=raise_server_exceptions
        )
        self.ac = httpx.AsyncClient(transport=transport, base_url=BASE)

    @property
    def cookies(self) -> httpx.Cookies:
        return self.ac.cookies

    def request(self, method: str, url: str, **kw: Any) -> httpx.Response:
        return self.api.run(lambda: self.ac.request(method, url, **kw))

    def get(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("POST", url, **kw)

    def patch(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("DELETE", url, **kw)


@pytest.fixture(scope="session")
def _app() -> Iterator[TestClient]:
    get_settings.cache_clear()
    _migrate()
    from dectovar.main import app

    try:
        with TestClient(app, base_url=BASE) as client:
            yield client
    finally:
        if not os.environ.get("TEST_DATABASE_SCHEMA"):
            _drop_schema(os.environ["DATABASE_SCHEMA"])


def _drop_schema(schema: str) -> None:
    import asyncio

    import asyncpg

    url = os.environ["DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://")

    async def go() -> None:
        conn = await asyncpg.connect(url)
        try:
            await conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        finally:
            await conn.close()

    asyncio.run(go())


@pytest.fixture
def api(_app: TestClient) -> Iterator[Api]:
    a = Api(_app)

    async def _reset(s: Any) -> None:
        await s.execute(text(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE"))

    a.db(_reset)
    from dectovar.ares.rules import default_settings
    from dectovar.core import auth_service
    from dectovar.orchestrator.pipeline import pipeline
    from dectovar.phantom.model import install

    install(None)  # no model unless a test installs one
    auth_service.reset_limiters()
    pipeline.engine.settings = default_settings()
    pipeline.reset()
    _app.cookies.clear()
    yield a

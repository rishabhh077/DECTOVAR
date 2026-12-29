"""The FastAPI application: `uvicorn dectovar.main:app --workers 1`."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from dectovar import __version__, schemas
from dectovar.api import admin, alerts, analysis, auth, incidents, intel, oracle, runs, telemetry, ws
from dectovar.core import lifecycle
from dectovar.core.config import get_settings
from dectovar.core.deps import CSRF_EXEMPT, CSRF_HEADER, CSRF_VALUE, UNSAFE_METHODS
from dectovar.core.errors import RequestIdMiddleware, error_payload, install_handlers

API_PREFIX = "/api/v1"
log = logging.getLogger("dectovar")


class GuardMiddleware:
    """Rejects bodies over the size limit (413) and unsafe requests without the CSRF header (403),
    before any route runs. Bearer requests, `/auth/token` and `/ingest` are exempt from the header."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        method = scope["method"]
        path = scope["path"]
        limit = get_settings().max_body_bytes

        if method in UNSAFE_METHODS and path.startswith(API_PREFIX) and path not in CSRF_EXEMPT:
            bearer = headers.get("authorization", "").lower().startswith("bearer ")
            if not bearer and headers.get(CSRF_HEADER, "").lower() != CSRF_VALUE:
                await _send_error(send, 403, "forbidden", "missing X-Requested-With: dectovar header")
                return

        length = headers.get("content-length")
        if length is not None:
            try:
                if int(length) > limit:
                    await _send_error(send, 413, "payload_too_large", f"request body is over {limit} bytes")
                    return
            except ValueError:
                await _send_error(send, 422, "validation_error", "invalid Content-Length")
                return

        received = 0
        too_big = False

        async def _receive() -> Message:
            nonlocal received, too_big
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    too_big = True
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, _receive, send)
        except _BodyTooLarge:
            await _send_error(send, 413, "payload_too_large", f"request body is over {limit} bytes")


class HeadersMiddleware:
    """Headers on every HTTP answer, also when the API is reached directly rather than through the web proxy (D27).
    API answers carry tokens, cookies, tickets, sensor keys and private data, so none may be cached: `no-store`
    unless a route set its own Cache-Control."""

    FIXED = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
    ]

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        api = scope["path"].startswith(API_PREFIX)

        async def _send(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                have = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in self.FIXED if k not in have]
                if api and b"cache-control" not in have:
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send)


class _BodyTooLarge(Exception):
    pass


async def _send_error(send: Send, status: int, code: str, message: str) -> None:
    import json

    body = json.dumps(error_payload(code, message)).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    settings.check_startup()
    await lifecycle.startup(app)
    try:
        yield
    finally:
        await lifecycle.shutdown(app)


# Extra schemas that no route references directly but clients need: the ingest body (parsed row by row)
# and every WebSocket message.
EXTRA_SCHEMAS: list[type[Any]] = [
    schemas.IngestIn,
    schemas.WsServerMessage,
    schemas.WsHello,
    schemas.WsFlows,
    schemas.WsStats,
    schemas.WsAlert,
    schemas.WsIncident,
    schemas.WsAction,
    schemas.WsRun,
    schemas.WsPing,
]


def _custom_openapi(app: FastAPI) -> dict[str, Any]:
    if app.openapi_schema:
        return app.openapi_schema
    spec = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
        servers=[{"url": "/"}],
    )
    components = spec.setdefault("components", {}).setdefault("schemas", {})
    from pydantic.json_schema import models_json_schema

    _, defs = models_json_schema(
        [(m, "serialization") for m in EXTRA_SCHEMAS], ref_template="#/components/schemas/{model}"
    )
    for name, schema in defs.get("$defs", {}).items():
        components.setdefault(name, schema)
    # Validation errors use the contract's envelope, not FastAPI's default.
    for path in spec.get("paths", {}).values():
        for op in path.values():
            resp = op.get("responses", {})
            if "422" in resp:
                resp["422"] = {
                    "description": "Validation error",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                }
    components.pop("HTTPValidationError", None)
    components.pop("ValidationError", None)
    app.openapi_schema = spec
    return spec


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="DECTOVAR API",
        version=__version__,
        description=(
            "Network detection and response. Contract: docs/CONTRACT.md. "
            "WebSocket messages are documented as the `Ws*` schemas; the socket is at /api/v1/ws?ticket=."
        ),
        openapi_url=f"{API_PREFIX}/openapi.json",
        docs_url=f"{API_PREFIX}/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    install_handlers(app)
    for r in (
        auth.router,
        telemetry.router,
        alerts.router,
        incidents.router,
        intel.router,
        analysis.router,
        oracle.router,
        runs.router,
        admin.router,
        admin.public,
    ):
        app.include_router(r, prefix=API_PREFIX)
    app.include_router(ws.router, prefix=API_PREFIX)

    app.add_middleware(GuardMiddleware)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "X-Requested-With", "Authorization"],
        )
    app.add_middleware(RequestIdMiddleware)
    app.add_middleware(HeadersMiddleware)  # outermost: also on the 403/413 answers the guard sends itself
    app.openapi = lambda: _custom_openapi(app)  # type: ignore[method-assign]
    return app


app = create_app()

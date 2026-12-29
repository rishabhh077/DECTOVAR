"""FastAPI dependencies: database session, current user and session, roles, CSRF header, client address."""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.config import get_settings
from dectovar.core.db import get_session
from dectovar.core.errors import forbidden, unauthenticated
from dectovar.core.security import decode_access_token

ACCESS_COOKIE = "dv_access"
REFRESH_COOKIE = "dv_refresh"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "dectovar"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Paths that never need the CSRF header (they do not use cookies).
CSRF_EXEMPT = {"/api/v1/auth/token", "/api/v1/ingest"}

ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}

Session = Annotated[AsyncSession, Depends(get_session)]

# These two exist so OpenAPI documents both ways in; `current_user` does the real work.
_bearer = HTTPBearer(auto_error=False, description="Access token from POST /api/v1/auth/token")
_cookie = APIKeyCookie(name=ACCESS_COOKIE, auto_error=False, description="Set by /auth/login")


def _in_any(ip: str, nets: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(n, strict=False) for n in nets)


def client_ip(request: Request) -> str | None:
    """The peer address, or the right-most untrusted X-Forwarded-For hop when the peer is a trusted proxy."""
    peer = request.client.host if request.client else None
    if peer is None:
        return None
    trusted = get_settings().trusted_proxies
    if not _in_any(peer, trusted):
        return peer
    fwd = request.headers.get("x-forwarded-for")
    if not fwd:
        return peer
    hops = [h.strip() for h in fwd.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer  # malformed header: do not trust any of it
        if not _in_any(hop, trusted):
            return hop[:64]
    return hops[0][:64] if hops else peer


def has_bearer(request: Request) -> bool:
    return request.headers.get("authorization", "").lower().startswith("bearer ")


def require_csrf_header(request: Request) -> None:
    if request.method not in UNSAFE_METHODS or request.url.path in CSRF_EXEMPT or has_bearer(request):
        return
    if request.headers.get(CSRF_HEADER, "").lower() != CSRF_VALUE:
        raise forbidden("missing X-Requested-With: dectovar header")


async def load_session(db: AsyncSession, token: str) -> tuple[models.User, models.AuthSession]:
    claims = decode_access_token(token)
    if claims is None:
        raise unauthenticated("access token is invalid or expired")
    auth = await db.get(models.AuthSession, claims.session_id)
    if auth is None or auth.user_id != claims.user_id or auth.revoked_at is not None:
        raise unauthenticated("session has ended")
    if auth.expires_at <= datetime.now(UTC):
        raise unauthenticated("session has expired")
    user = await db.get(models.User, claims.user_id)
    if user is None or not user.is_active:
        raise unauthenticated("account is not active")
    return user, auth


async def current_user(
    request: Request,
    db: Session,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    cookie: Annotated[str | None, Depends(_cookie)],
) -> models.User:
    if has_bearer(request):
        # A Bearer header wins, even when invalid: cookies are then ignored.
        token = bearer.credentials if bearer is not None else ""
        via = "bearer"
    elif cookie:
        token, via = cookie, "cookie"
    else:
        raise unauthenticated()
    if not token:
        raise unauthenticated("access token is invalid or expired")
    user, auth = await load_session(db, token)
    request.state.user = user
    request.state.auth_session = auth
    request.state.auth_via = via
    return user


CurrentUser = Annotated[models.User, Depends(current_user)]


def require_role(minimum: str) -> Callable[..., Coroutine[Any, Any, models.User]]:
    async def _dep(user: CurrentUser) -> models.User:
        if ROLE_RANK.get(user.role, -1) < ROLE_RANK[minimum]:
            raise forbidden(f"requires the {minimum} role")
        return user

    return _dep


Viewer = CurrentUser
Analyst = Annotated[models.User, Depends(require_role("analyst"))]
Admin = Annotated[models.User, Depends(require_role("admin"))]


def current_session_id(request: Request) -> uuid.UUID | None:
    auth = getattr(request.state, "auth_session", None)
    return auth.id if auth is not None else None

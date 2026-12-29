"""Session lifecycle: login, demo login, refresh rotation with reuse detection, logout, password change."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core import audit, sessions
from dectovar.core.config import get_settings
from dectovar.core.deps import ACCESS_COOKIE, REFRESH_COOKIE, client_ip, current_session_id, require_csrf_header
from dectovar.core.errors import conflict, forbidden, not_found, unauthenticated, validation
from dectovar.core.ratelimit import SlidingWindowLimiter
from dectovar.core.security import (
    ahash_password,
    averify_password,
    create_access_token,
    decode_access_token,
    needs_rehash,
    new_opaque_token,
    sha256_hex,
)
from dectovar.schemas import AuthUser, ChangePasswordIn, LoginIn, MePatch, TokenOut, User

ACCESS_PATH = "/api/v1"
REFRESH_PATH = "/api/v1/auth"
BAD_CREDENTIALS = "invalid email or password"
REUSE_GRACE_S = 10
THROTTLED = "too many failed sign-in attempts; try again later"

_s = get_settings()
pair_limiter = SlidingWindowLimiter(_s.login_pair_limit, _s.login_window_s)
ip_limiter = SlidingWindowLimiter(_s.login_ip_limit, _s.login_window_s)
account_limiter = SlidingWindowLimiter(_s.login_account_limit, _s.login_window_s)
password_limiter = SlidingWindowLimiter(5, _s.login_window_s)


def reset_limiters() -> None:
    for lim in (pair_limiter, ip_limiter, account_limiter, password_limiter):
        lim.clear()


def _now() -> datetime:
    return datetime.now(UTC)


def validate_password(password: str, email: str) -> None:
    if not 12 <= len(password) <= 128:
        raise validation("password must be 12 to 128 characters")
    if password.strip().lower() == email.strip().lower():
        raise validation("password must not be the account's email")


def _cookie_args() -> dict[str, object]:
    return {"httponly": True, "samesite": "strict", "secure": get_settings().cookie_secure}


def _set_cookies(response: Response, access: str, refresh: str) -> None:
    s = get_settings()
    response.set_cookie(ACCESS_COOKIE, access, max_age=s.access_ttl_s, path=ACCESS_PATH, **_cookie_args())  # type: ignore[arg-type]
    response.set_cookie(REFRESH_COOKIE, refresh, max_age=s.refresh_ttl_s, path=REFRESH_PATH, **_cookie_args())  # type: ignore[arg-type]


def clear_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path=ACCESS_PATH, **_cookie_args())  # type: ignore[arg-type]
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_PATH, **_cookie_args())  # type: ignore[arg-type]


def _new_session(db: AsyncSession, request: Request, user: models.User, kind: str, ttl_s: int) -> models.AuthSession:
    auth = models.AuthSession(
        id=uuid.uuid4(),
        user_id=user.id,
        kind=kind,
        expires_at=_now() + timedelta(seconds=ttl_s),
        ip=client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:300] or None,
    )
    db.add(auth)
    return auth


def _issue_refresh(db: AsyncSession, response: Response, user: models.User, auth: models.AuthSession) -> None:
    access, _ = create_access_token(user.id, auth.id)
    refresh = new_opaque_token()
    db.add(
        models.RefreshToken(
            session_id=auth.id,
            token_hash=sha256_hex(refresh),
            expires_at=_now() + timedelta(seconds=get_settings().refresh_ttl_s),
        )
    )
    _set_cookies(response, access, refresh)


async def _cookie_session(db: AsyncSession, request: Request, response: Response, user: models.User) -> None:
    auth = _new_session(db, request, user, "cookie", get_settings().refresh_ttl_s)
    await db.flush()
    _issue_refresh(db, response, user, auth)


async def _check_credentials(db: AsyncSession, request: Request, email: str, password: str) -> models.User:
    email = email.strip().lower()
    ip = client_ip(request) or "unknown"
    keys = ((pair_limiter, f"{email}|{ip}"), (ip_limiter, ip), (account_limiter, email))
    for lim, key in keys:
        lim.check(key, THROTTLED)

    user = (await db.execute(select(models.User).where(models.User.email == email))).scalar_one_or_none()
    ok = await averify_password(user.password_hash if user else None, password)
    if not ok or user is None or not user.is_active:
        for lim, key in keys:
            lim.hit(key)
        audit.record(
            db,
            "auth.login_failed",
            actor_id=user.id if user else None,
            target_type="user",
            target_id=user.id if user else None,
            ip=ip,
            detail={"email": email[:320]},
        )
        await db.commit()
        raise unauthenticated(BAD_CREDENTIALS)
    pair_limiter.reset(f"{email}|{ip}")
    if needs_rehash(user.password_hash):
        user.password_hash = await ahash_password(password)
    user.last_login_at = _now()
    return user


async def login(db: AsyncSession, request: Request, response: Response, body: LoginIn) -> AuthUser:
    user = await _check_credentials(db, request, body.email, body.password)
    await _cookie_session(db, request, response, user)
    audit.record(db, "auth.login", actor=user, target_type="user", target_id=user.id, request=request)
    await db.commit()
    return AuthUser(user=User.model_validate(user))


async def token(db: AsyncSession, request: Request, username: str, password: str) -> TokenOut:
    user = await _check_credentials(db, request, username, password)
    ttl = get_settings().access_ttl_s
    auth = _new_session(db, request, user, "bearer", ttl)
    await db.flush()
    access, ttl = create_access_token(user.id, auth.id)
    audit.record(db, "auth.token", actor=user, target_type="user", target_id=user.id, request=request)
    await db.commit()
    return TokenOut(access_token=access, expires_in=ttl)


async def demo(db: AsyncSession, request: Request, response: Response) -> AuthUser:
    if not get_settings().demo_mode:
        raise not_found()
    user = (
        await db.execute(
            select(models.User).where(models.User.is_demo.is_(True), models.User.is_active.is_(True)).limit(1)
        )
    ).scalar_one_or_none()
    if user is None:
        raise not_found("demo user (run `python -m dectovar.cli seed-demo`)")
    user.last_login_at = _now()
    await _cookie_session(db, request, response, user)
    audit.record(db, "auth.demo_login", actor=user, target_type="user", target_id=user.id, request=request)
    await db.commit()
    return AuthUser(user=User.model_validate(user))


async def refresh(db: AsyncSession, request: Request, response: Response) -> AuthUser:
    require_csrf_header(request)
    raw = request.cookies.get(REFRESH_COOKIE)
    if not raw:
        raise unauthenticated("no refresh token")
    row = (
        await db.execute(
            select(models.RefreshToken).where(models.RefreshToken.token_hash == sha256_hex(raw)).with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise unauthenticated("refresh token is not recognised")
    auth = await db.get(models.AuthSession, row.session_id)
    now = _now()
    if auth is None or auth.revoked_at is not None:
        raise unauthenticated("session has ended")
    if row.used_at is not None and (now - row.used_at).total_seconds() <= REUSE_GRACE_S:
        # Two tabs refreshing at once: the other request already rotated it. Nothing is issued or revoked.
        raise conflict("refresh token was just rotated by another request; retry with the new cookie")
    if row.used_at is not None:
        # A rotated token came back later: assume theft and end the session (the whole token family).
        ids = await sessions.revoke(db, reason="refresh_reuse", session_id=auth.id)
        audit.record(
            db, "auth.refresh_reuse", actor_id=auth.user_id, target_type="session", target_id=auth.id, request=request
        )
        await db.commit()
        sessions.notify_revoked(ids)
        raise unauthenticated("refresh token was already used; the session is revoked")
    if row.expires_at <= now or auth.expires_at <= now:
        raise unauthenticated("refresh token expired")
    user = await db.get(models.User, auth.user_id)
    if user is None or not user.is_active:
        raise unauthenticated("account is not active")
    row.used_at = now
    _issue_refresh(db, response, user, auth)
    await db.commit()
    return AuthUser(user=User.model_validate(user))


async def logout(db: AsyncSession, request: Request) -> Response:
    require_csrf_header(request)
    response = Response(status_code=204)
    ids: set[uuid.UUID] = set()
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        # A Bearer caller ends the session its token belongs to; cookies are ignored (contract: Bearer wins).
        claims = decode_access_token(authz[7:].strip())
        if claims is None:
            raise unauthenticated("access token is invalid or expired")
        ids = await sessions.revoke(db, reason="logout", session_id=claims.session_id)
        if ids:
            audit.record(
                db,
                "auth.logout",
                actor_id=claims.user_id,
                target_type="session",
                target_id=claims.session_id,
                request=request,
            )
        await db.commit()
        sessions.notify_revoked(ids)
        return response
    raw = request.cookies.get(REFRESH_COOKIE)
    if raw:
        row = (
            await db.execute(select(models.RefreshToken).where(models.RefreshToken.token_hash == sha256_hex(raw)))
        ).scalar_one_or_none()
        if row is not None:
            auth = await db.get(models.AuthSession, row.session_id)
            ids = await sessions.revoke(db, reason="logout", session_id=row.session_id)
            if ids and auth is not None:
                audit.record(
                    db, "auth.logout", actor_id=auth.user_id, target_type="session", target_id=auth.id, request=request
                )
            await db.commit()
    sessions.notify_revoked(ids)
    clear_cookies(response)
    return response


async def patch_me(db: AsyncSession, request: Request, user: models.User, body: MePatch) -> User:
    if user.is_demo:
        raise forbidden("the demo account cannot change its profile")
    old = user.name
    user.name = body.name.strip()
    if not user.name:
        raise validation("name must not be blank")
    audit.record(
        db,
        "user.update_self",
        actor=user,
        target_type="user",
        target_id=user.id,
        request=request,
        detail={"name": {"from": old, "to": user.name}},
    )
    await db.commit()
    return User.model_validate(user)


async def change_password(db: AsyncSession, request: Request, user: models.User, body: ChangePasswordIn) -> Response:
    if user.is_demo:
        raise forbidden("the demo account cannot change its password")
    key = f"pw:{user.id}"
    password_limiter.check(key, "too many password change attempts")
    if not await averify_password(user.password_hash, body.current_password):
        password_limiter.hit(key)
        audit.record(
            db, "auth.change_password_failed", actor=user, target_type="user", target_id=user.id, request=request
        )
        await db.commit()
        raise forbidden("current password is incorrect")
    validate_password(body.new_password, user.email)
    if body.new_password == body.current_password:
        raise validation("the new password must differ from the current one")
    user.password_hash = await ahash_password(body.new_password)
    ids = await sessions.revoke(
        db, reason="password_change", user_id=user.id, except_session=current_session_id(request)
    )
    audit.record(
        db,
        "auth.change_password",
        actor=user,
        target_type="user",
        target_id=user.id,
        request=request,
        detail={"sessions_ended": len(ids)},
    )
    await db.commit()
    sessions.notify_revoked(ids)
    return Response(status_code=204)

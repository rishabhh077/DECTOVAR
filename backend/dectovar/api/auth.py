"""Authentication: cookies for the browser, bearer tokens for scripts, single-use WebSocket tickets."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request, Response

from dectovar.api.common import AUTHED, responses
from dectovar.core import auth_service
from dectovar.core.config import get_settings
from dectovar.core.deps import CurrentUser, Session, current_session_id
from dectovar.core.security import tickets
from dectovar.schemas import AuthUser, ChangePasswordIn, LoginIn, MePatch, TokenOut, User, WsTicket

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=AuthUser, responses=responses(401, 422, 429))
async def login(body: LoginIn, request: Request, response: Response, session: Session) -> AuthUser:
    """Sign in with email and password; sets `dv_access` and `dv_refresh` cookies."""
    return await auth_service.login(session, request, response, body)


@router.post("/demo", response_model=AuthUser, responses=responses(404))
async def demo(request: Request, response: Response, session: Session) -> AuthUser:
    """Sign in as the seeded demo analyst. 404 unless `DEMO_MODE=true`."""
    return await auth_service.demo(session, request, response)


@router.post("/refresh", response_model=AuthUser, responses=responses(401, 403, 409))
async def refresh(request: Request, response: Response, session: Session) -> AuthUser:
    """Rotate the refresh cookie. Reuse within 10 s of rotation is 409 (nothing issued or revoked);
    later reuse revokes the session."""
    return await auth_service.refresh(session, request, response)


@router.post("/logout", status_code=204, responses=responses(403))
async def logout(request: Request, session: Session) -> Response:
    return await auth_service.logout(session, request)


@router.post("/token", response_model=TokenOut, responses=responses(401, 422, 429))
async def token(
    request: Request,
    session: Session,
    username: Annotated[str, Form(max_length=320)],
    password: Annotated[str, Form(max_length=1024)],
) -> TokenOut:
    """OAuth2 password form for scripts. Use the result as `Authorization: Bearer`."""
    return await auth_service.token(session, request, username, password)


@router.post("/ws-ticket", response_model=WsTicket, responses=AUTHED)
async def ws_ticket(user: CurrentUser, request: Request) -> WsTicket:
    """A single-use ticket, valid for 30 seconds, for `/api/v1/ws?ticket=`."""
    ttl = get_settings().ws_ticket_ttl_s
    sid = current_session_id(request)
    assert sid is not None
    return WsTicket(ticket=tickets.issue(user.id, sid, ttl), expires_in=ttl)


@router.get("/me", response_model=User, responses=AUTHED)
async def me(user: CurrentUser) -> User:
    return User.model_validate(user)


@router.patch("/me", response_model=User, responses=AUTHED)
async def patch_me(body: MePatch, user: CurrentUser, request: Request, session: Session) -> User:
    return await auth_service.patch_me(session, request, user, body)


@router.post("/change-password", status_code=204, responses=responses(401, 403, 422, 429))
async def change_password(body: ChangePasswordIn, user: CurrentUser, request: Request, session: Session) -> Response:
    """Changes the password and revokes every other session. 403 for the demo user."""
    return await auth_service.change_password(session, request, user, body)

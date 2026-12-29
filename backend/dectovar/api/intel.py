"""CIPHER: threat intelligence providers, IP reports, indicators, matches."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, Query

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, WindowQ, responses
from dectovar.cipher import service as svc
from dectovar.core.deps import Admin, Session, Viewer
from dectovar.schemas import IndicatorPage, IntelMatchPage, IpReport, Provider, ProviderPage

router = APIRouter(prefix="/intel", tags=["intel"])


@router.get("/providers", response_model=ProviderPage, responses=AUTHED)
async def list_providers(session: Session, user: Viewer) -> ProviderPage:
    return await svc.list_providers(session)


@router.post("/providers/{provider_id}/sync", response_model=Provider, responses=responses(401, 403, 404, 409))
async def sync_provider(provider_id: str, session: Session, user: Admin) -> Provider:
    """Downloads the feed now and returns the provider's new state (`error` with `last_error` on failure)."""
    return await svc.sync_provider(session, user, provider_id)


@router.get("/ip/{ip}", response_model=IpReport, responses=responses(401, 422))
async def ip_report(
    ip: Annotated[str, Path(description="IPv4 or IPv6 address")], session: Session, user: Viewer
) -> IpReport:
    """Local feed matches, plus keyed lookups when configured. Internal addresses are never sent out.
    `no_match` means no configured source lists it; it does not mean the address is safe."""
    return await svc.ip_report(session, ip)


@router.get("/indicators", response_model=IndicatorPage, responses=AUTHED)
async def list_indicators(
    session: Session,
    user: Viewer,
    q: Annotated[str | None, Query(max_length=64, description="IP or CIDR prefix")] = None,
    provider_id: str | None = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> IndicatorPage:
    return await svc.list_indicators(session, q=q, provider_id=provider_id, limit=limit, offset=offset)


@router.get("/matches", response_model=IntelMatchPage, responses=AUTHED)
async def list_matches(
    session: Session,
    user: Viewer,
    window: WindowQ = "1h",
    origin: OriginQ = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> IntelMatchPage:
    """Addresses seen in flows that match an indicator."""
    return await svc.list_matches(session, window=window, origin=origin, limit=limit, offset=offset)

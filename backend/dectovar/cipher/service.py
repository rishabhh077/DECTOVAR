"""CIPHER API service."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import IndicatorPage, IntelMatchPage, IpReport, Provider, ProviderPage


async def list_providers(session: AsyncSession) -> ProviderPage:
    raise not_implemented("intel providers")


async def sync_provider(session: AsyncSession, user: models.User, provider_id: str) -> Provider:
    raise not_implemented("intel sync")


async def ip_report(session: AsyncSession, ip: str) -> IpReport:
    raise not_implemented("ip report")


async def list_indicators(session: AsyncSession, **f: Any) -> IndicatorPage:
    raise not_implemented("indicators")


async def list_matches(session: AsyncSession, **f: Any) -> IntelMatchPage:
    raise not_implemented("intel matches")

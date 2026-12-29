"""Read side of GHOST: flows, auth events, network stats, topology."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar.core.errors import not_implemented
from dectovar.schemas import AuthEventPage, Flow, FlowPage, NetworkStats, Topology


async def list_flows(session: AsyncSession, **f: Any) -> FlowPage:
    raise not_implemented("flows")


async def get_flow(session: AsyncSession, flow_id: uuid.UUID) -> Flow:
    raise not_implemented("flows")


async def list_auth_events(session: AsyncSession, **f: Any) -> AuthEventPage:
    raise not_implemented("auth events")


async def network_stats(session: AsyncSession, window: str, origin: str | None) -> NetworkStats:
    raise not_implemented("network stats")


async def topology(session: AsyncSession, window: str, origin: str | None) -> Topology:
    raise not_implemented("topology")

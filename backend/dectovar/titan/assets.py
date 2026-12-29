"""Assets."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import AssetDetail, AssetPage, AssetPatch


async def list_assets(session: AsyncSession, **f: Any) -> AssetPage:
    raise not_implemented("assets")


async def get_asset(session: AsyncSession, asset_id: uuid.UUID) -> AssetDetail:
    raise not_implemented("assets")


async def patch_asset(session: AsyncSession, user: models.User, asset_id: uuid.UUID, body: AssetPatch) -> AssetDetail:
    raise not_implemented("assets")

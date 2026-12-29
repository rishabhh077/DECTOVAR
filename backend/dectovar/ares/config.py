"""Rule configuration stored in the database and applied to the running engine."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import Rule, RulePage, RulePatch


async def list_rules(session: AsyncSession) -> RulePage:
    raise not_implemented("rules")


async def patch_rule(session: AsyncSession, user: models.User, rule_id: str, body: RulePatch) -> Rule:
    raise not_implemented("rules")

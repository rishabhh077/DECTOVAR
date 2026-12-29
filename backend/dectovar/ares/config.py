"""Rule configuration stored in the database and applied to the running engine without a restart."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.ares.rules import RULES, RuleSettings
from dectovar.core import audit
from dectovar.core.errors import not_found, validation
from dectovar.orchestrator.pipeline import pipeline
from dectovar.schemas import Rule, RulePage, RuleParam, RulePatch


async def _counts(session: AsyncSession) -> dict[str, tuple[int, int]]:
    A = models.Alert
    since = datetime.now(UTC) - timedelta(hours=24)
    rows = (
        await session.execute(
            select(A.rule_id, func.count(), func.count().filter(A.status == "false_positive"))
            .where(A.created_at >= since)
            .group_by(A.rule_id)
        )
    ).all()
    return {r: (int(n), int(fp)) for r, n, fp in rows}


def _out(rule_id: str, s: RuleSettings, row: models.RuleConfig | None, n: tuple[int, int]) -> Rule:
    spec = RULES[rule_id]
    return Rule(
        id=rule_id,
        module=spec.module,
        name=spec.name,
        description=spec.description,  # type: ignore[arg-type]
        enabled=s.enabled,
        severity=s.severity,  # type: ignore[arg-type]
        params=[
            RuleParam(key=p.key, label=p.label, value=s.params.get(p.key, p.default), min=p.min, max=p.max, unit=p.unit)
            for p in spec.params
        ],
        mitre=spec.mitre,
        allowlist=list(s.allowlist),
        alerts_24h=n[0],
        false_positives_24h=n[1],  # type: ignore[arg-type]
        updated_at=row.updated_at if row else None,  # never changed: no date (contract v1.11)
    )


async def list_rules(session: AsyncSession) -> RulePage:
    rows = {r.id: r for r in (await session.execute(select(models.RuleConfig))).scalars()}
    n = await _counts(session)
    items = [_out(rid, pipeline.engine.settings[rid], rows.get(rid), n.get(rid, (0, 0))) for rid in RULES]
    return RulePage(items=items, total=len(items), limit=len(items), offset=0)


async def patch_rule(session: AsyncSession, user: models.User, rule_id: str, body: RulePatch) -> Rule:
    spec = RULES.get(rule_id)
    if spec is None:
        raise not_found("rule")
    cur = pipeline.engine.settings[rule_id]
    params = dict(cur.params)
    if body.params:
        known = {p.key: p for p in spec.params}
        errors = []
        for k, v in body.params.items():
            p = known.get(k)
            if p is None:
                errors.append({"loc": ["body", "params", k], "msg": "unknown parameter"})
            elif not p.min <= v <= p.max:
                errors.append({"loc": ["body", "params", k], "msg": f"must be between {p.min:g} and {p.max:g}"})
        if errors:
            raise validation("invalid rule parameters", errors)
        params.update(body.params)
    new = RuleSettings(
        body.enabled if body.enabled is not None else cur.enabled,
        body.severity or cur.severity,
        params,
        list(body.allowlist) if body.allowlist is not None else list(cur.allowlist),
    )
    row = await session.get(models.RuleConfig, rule_id, with_for_update=True)
    if row is None:
        row = models.RuleConfig(id=rule_id)
        session.add(row)
    row.enabled, row.severity, row.params, row.allowlist = new.enabled, new.severity, new.params, new.allowlist
    row.updated_at, row.updated_by_id = datetime.now(UTC), user.id
    audit.record(
        session,
        "rule.update",
        actor=user,
        target_type="rule",
        target_id=rule_id,
        detail=body.model_dump(exclude_unset=True),
    )
    await session.commit()
    pipeline.configure(rule_id, new)
    return _out(rule_id, new, row, (await _counts(session)).get(rule_id, (0, 0)))

"""Alerts (ARES, PHANTOM, CIPHER), rule configuration, and assets."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, responses
from dectovar.ares import config as rule_svc
from dectovar.core.deps import Admin, Analyst, Session, Viewer
from dectovar.schemas import (
    AlertDetail,
    AlertPage,
    AlertPatch,
    AlertStatus,
    AssetDetail,
    AssetKind,
    AssetPage,
    AssetPatch,
    EscalateIn,
    Incident,
    IpStr,
    Note,
    NoteIn,
    Rule,
    RulePage,
    RulePatch,
    Severity,
    Window,
)
from dectovar.titan import alerts as svc
from dectovar.titan import assets as asset_svc

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=AlertPage, responses=AUTHED)
async def list_alerts(
    session: Session,
    user: Viewer,
    window: Annotated[Window | None, Query(description="Omitted means all time")] = None,
    origin: OriginQ = None,
    run_id: uuid.UUID | None = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    module: Literal["ares", "phantom", "cipher"] | None = None,
    rule_id: str | None = None,
    src_ip: IpStr | None = None,
    dst_ip: IpStr | None = None,
    incident_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200, description="Searches title, description, rule id and IPs")] = None,
    sort: Literal["created_at", "risk_score", "last_seen"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> AlertPage:
    return await svc.list_alerts(
        session,
        window=window,
        origin=origin,
        run_id=run_id,
        severity=severity,
        status=status,
        module=module,
        rule_id=rule_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        incident_id=incident_id,
        q=q,
        sort=sort,
        order=order,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts/{alert_id}", response_model=AlertDetail, responses=responses(401, 404))
async def get_alert(alert_id: uuid.UUID, session: Session, user: Viewer) -> AlertDetail:
    return await svc.get_alert_detail(session, alert_id)


@router.patch("/alerts/{alert_id}", response_model=AlertDetail, responses=responses(401, 403, 404, 409, 422))
async def patch_alert(alert_id: uuid.UUID, body: AlertPatch, session: Session, user: Analyst) -> AlertDetail:
    return await svc.patch_alert(session, user, alert_id, body)


@router.post("/alerts/{alert_id}/notes", status_code=201, response_model=Note, responses=responses(401, 403, 404, 422))
async def add_alert_note(alert_id: uuid.UUID, body: NoteIn, session: Session, user: Analyst) -> Note:
    return await svc.add_note(session, user, alert_id, body)


@router.post("/alerts/{alert_id}/escalate", response_model=Incident, responses=responses(401, 403, 404, 409, 422))
async def escalate_alert(alert_id: uuid.UUID, body: EscalateIn, session: Session, user: Analyst) -> Incident:
    """Adds the alert to `incident_id`, or creates an incident for it when omitted."""
    return await svc.escalate(session, user, alert_id, body)


@router.get("/rules", response_model=RulePage, responses=AUTHED)
async def list_rules(session: Session, user: Viewer) -> RulePage:
    return await rule_svc.list_rules(session)


@router.patch("/rules/{rule_id}", response_model=Rule, responses=responses(401, 403, 404, 422))
async def patch_rule(rule_id: str, body: RulePatch, session: Session, user: Admin) -> Rule:
    """Applies to the running engine immediately."""
    return await rule_svc.patch_rule(session, user, rule_id, body)


@router.get("/assets", response_model=AssetPage, responses=AUTHED)
async def list_assets(
    session: Session,
    user: Viewer,
    origin: OriginQ = None,
    kind: AssetKind | None = None,
    q: Annotated[str | None, Query(max_length=200, description="Searches IP and hostname")] = None,
    sort: Literal["risk_score", "last_seen", "ip", "criticality"] = "risk_score",
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> AssetPage:
    return await asset_svc.list_assets(session, origin=origin, kind=kind, q=q, sort=sort, limit=limit, offset=offset)


@router.get("/assets/{asset_id}", response_model=AssetDetail, responses=responses(401, 404))
async def get_asset(asset_id: uuid.UUID, session: Session, user: Viewer) -> AssetDetail:
    return await asset_svc.get_asset(session, asset_id)


@router.patch("/assets/{asset_id}", response_model=AssetDetail, responses=responses(401, 403, 404, 422))
async def patch_asset(asset_id: uuid.UUID, body: AssetPatch, session: Session, user: Analyst) -> AssetDetail:
    return await asset_svc.patch_asset(session, user, asset_id, body)

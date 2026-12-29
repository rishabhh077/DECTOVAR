"""ORACLE: overview, analytics, reports."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter
from fastapi.responses import Response

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, WindowQ, responses
from dectovar.core.deps import Analyst, Session, Viewer
from dectovar.oracle import analytics, reports
from dectovar.schemas import (
    Detections,
    EvaluationSummary,
    Overview,
    Report,
    ReportCreate,
    ReportDetail,
    ReportPage,
    Trends,
)

router = APIRouter(tags=["analytics"])


@router.get("/overview", response_model=Overview, responses=AUTHED)
async def overview(session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None) -> Overview:
    return await analytics.overview(session, window, origin)


@router.get("/analytics/trends", response_model=Trends, responses=AUTHED)
async def trends(session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None) -> Trends:
    """Alert counts per time bucket, by severity."""
    return await analytics.trends(session, window, origin)


@router.get("/analytics/detections", response_model=Detections, responses=AUTHED)
async def detections(session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None) -> Detections:
    """Per rule. `false_positive_rate` is over triaged alerts, and null when none are triaged."""
    return await analytics.detections(session, window, origin)


@router.get("/analytics/evaluation", response_model=EvaluationSummary, responses=AUTHED)
async def evaluation(user: Viewer) -> EvaluationSummary:
    """Read from the files written by the evaluation and benchmark scripts; null where a file is absent."""
    return await analytics.evaluation()


@router.get("/reports", response_model=ReportPage, responses=AUTHED, tags=["reports"])
async def list_reports(
    session: Session, user: Viewer, origin: OriginQ = None, limit: LimitQ = 50, offset: OffsetQ = 0
) -> ReportPage:
    return await reports.list_reports(session, origin=origin, limit=limit, offset=offset)


@router.post(
    "/reports", status_code=201, response_model=Report, responses=responses(401, 403, 404, 422), tags=["reports"]
)
async def create_report(body: ReportCreate, session: Session, user: Analyst) -> Report:
    return await reports.create_report(session, user, body)


@router.get("/reports/{report_id}", response_model=ReportDetail, responses=responses(401, 404), tags=["reports"])
async def get_report(report_id: uuid.UUID, session: Session, user: Viewer) -> ReportDetail:
    return await reports.get_report(session, report_id)


@router.get(
    "/reports/{report_id}/download",
    responses={
        200: {
            "description": "The report file",
            "content": {"application/pdf": {}, "text/csv": {}, "application/json": {}},
        },
        **responses(401, 404, 422),
    },
    response_class=Response,
    tags=["reports"],
)
async def download_report(
    report_id: uuid.UUID, session: Session, user: Viewer, format: Literal["pdf", "csv", "json"] = "pdf"
) -> Response:
    """CSV cells are escaped against formula injection."""
    return await reports.download(session, report_id, format)

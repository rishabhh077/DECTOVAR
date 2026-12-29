"""Reports: build, store, render to PDF, CSV and JSON."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.core.errors import not_implemented
from dectovar.schemas import Report, ReportCreate, ReportDetail, ReportPage


async def list_reports(session: AsyncSession, **f: Any) -> ReportPage:
    raise not_implemented("reports")


async def create_report(session: AsyncSession, user: models.User, body: ReportCreate) -> Report:
    raise not_implemented("reports")


async def get_report(session: AsyncSession, report_id: uuid.UUID) -> ReportDetail:
    raise not_implemented("reports")


async def download(session: AsyncSession, report_id: uuid.UUID, fmt: str) -> Response:
    raise not_implemented("report download")

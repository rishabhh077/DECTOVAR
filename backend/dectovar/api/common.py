"""Query parameters shared by list and analytics endpoints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import Query

from dectovar.schemas import ErrorResponse, Origin, Window

WINDOW_SECONDS: dict[str, int] = {
    "15m": 15 * 60,
    "1h": 3600,
    "6h": 6 * 3600,
    "24h": 24 * 3600,
    "7d": 7 * 24 * 3600,
    "30d": 30 * 24 * 3600,
}
# bucket size for time series, chosen to give 30–60 points per window
BUCKET_SECONDS: dict[str, int] = {
    "15m": 30,
    "1h": 60,
    "6h": 600,
    "24h": 1800,
    "7d": 4 * 3600,
    "30d": 12 * 3600,
}

LimitQ = Annotated[int, Query(ge=1, le=200, description="Page size, default 50, max 200")]
OffsetQ = Annotated[int, Query(ge=0)]
WindowQ = Annotated[Window, Query(description="Time window, default 1h")]
OriginQ = Annotated[Origin | None, Query(description="Only this origin; omitted means all")]


def window_start(window: str, now: datetime | None = None) -> datetime:
    return (now or datetime.now(UTC)) - timedelta(seconds=WINDOW_SECONDS[window])


def responses(*codes: int) -> dict[int | str, dict[str, Any]]:
    """OpenAPI error responses in the contract's envelope."""
    desc = {
        401: "Not signed in",
        403: "Forbidden (role, or missing X-Requested-With header)",
        404: "Not found",
        409: "Conflict",
        422: "Validation error",
        429: "Rate limited; see Retry-After",
        501: "Not implemented yet",
    }
    return {c: {"model": ErrorResponse, "description": desc.get(c, "Error")} for c in codes}


AUTHED = responses(401, 403, 501)

"""GHOST: ingest, flows, auth events, network statistics and topology."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Header, Query, Request

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, OriginQ, WindowQ, responses
from dectovar.core.deps import Session, Viewer
from dectovar.ghost import ingest as ghost_ingest
from dectovar.ghost import queries
from dectovar.schemas import (
    AuthEventPage,
    ConnState,
    Flow,
    FlowPage,
    IngestResult,
    IpStr,
    NetworkStats,
    Protocol,
    Topology,
)

router = APIRouter(tags=["telemetry"])

INGEST_BODY = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/IngestIn"}}},
    }
}


@router.post(
    "/ingest",
    status_code=202,
    response_model=IngestResult,
    responses=responses(401, 409, 413, 422, 429),
    openapi_extra=INGEST_BODY,
)
async def ingest(
    request: Request,
    session: Session,
    x_sensor_key: Annotated[str | None, Header(alias="X-Sensor-Key")] = None,
) -> IngestResult:
    """Sensor ingest. At most 1000 rows in total. Rows are validated one by one: bad rows are listed in
    `rejected` and the rest are accepted. Events are stored with `origin: "live"`, except a `recording`
    (an imported pcap or Zeek log), which becomes its own replay run with `origin: "replay"`. A recording id that
    belongs to another sensor's import is 409."""
    return await ghost_ingest.handle_ingest(request, session, x_sensor_key)


@router.get("/flows", response_model=FlowPage, responses=AUTHED)
async def list_flows(
    session: Session,
    user: Viewer,
    window: WindowQ = "1h",
    origin: OriginQ = None,
    run_id: uuid.UUID | None = None,
    src_ip: IpStr | None = None,
    dst_ip: IpStr | None = None,
    ip: Annotated[IpStr | None, Query(description="Matches source or destination")] = None,
    dst_port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    protocol: Protocol | None = None,
    conn_state: ConnState | None = None,
    min_anomaly: Annotated[float | None, Query(ge=0, le=1)] = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> FlowPage:
    """Flows, newest first."""
    return await queries.list_flows(
        session,
        window=window,
        origin=origin,
        run_id=run_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip=ip,
        dst_port=dst_port,
        protocol=protocol,
        conn_state=conn_state,
        min_anomaly=min_anomaly,
        limit=limit,
        offset=offset,
    )


@router.get("/flows/{flow_id}", response_model=Flow, responses=responses(401, 404))
async def get_flow(flow_id: uuid.UUID, session: Session, user: Viewer) -> Flow:
    return await queries.get_flow(session, flow_id)


@router.get("/auth-events", response_model=AuthEventPage, responses=AUTHED)
async def list_auth_events(
    session: Session,
    user: Viewer,
    window: WindowQ = "1h",
    origin: OriginQ = None,
    src_ip: IpStr | None = None,
    dst_ip: IpStr | None = None,
    outcome: Literal["success", "failure"] | None = None,
    limit: LimitQ = 50,
    offset: OffsetQ = 0,
) -> AuthEventPage:
    return await queries.list_auth_events(
        session, window=window, origin=origin, src_ip=src_ip, dst_ip=dst_ip, outcome=outcome, limit=limit, offset=offset
    )


@router.get("/network/stats", response_model=NetworkStats, responses=AUTHED)
async def network_stats(session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None) -> NetworkStats:
    return await queries.network_stats(session, window, origin)


@router.get("/network/topology", response_model=Topology, responses=AUTHED)
async def network_topology(session: Session, user: Viewer, window: WindowQ = "1h", origin: OriginQ = None) -> Topology:
    """At most 60 nodes, chosen by bytes and risk; the rest are folded into aggregate nodes."""
    return await queries.topology(session, window, origin)

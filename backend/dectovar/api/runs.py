"""Simulation and replay runs. Events go through the same pipeline as sensor events."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Response

from dectovar.api.common import AUTHED, LimitQ, OffsetQ, responses
from dectovar.core.deps import Analyst, Session, Viewer
from dectovar.runs import service as svc
from dectovar.schemas import Run, RunCreate, RunPage, ScenarioPage

router = APIRouter(tags=["runs"])


@router.get("/scenarios", response_model=ScenarioPage, responses=AUTHED)
async def list_scenarios(user: Viewer) -> ScenarioPage:
    return svc.list_scenarios()


@router.post("/runs", status_code=201, response_model=Run, responses=responses(401, 403, 404, 409, 422))
async def start_run(body: RunCreate, session: Session, user: Analyst) -> Run:
    """409 while another run is running. No packets are sent."""
    return await svc.start_run(session, user, body)


@router.get("/runs", response_model=RunPage, responses=AUTHED)
async def list_runs(session: Session, user: Viewer, limit: LimitQ = 50, offset: OffsetQ = 0) -> RunPage:
    return await svc.list_runs(session, limit=limit, offset=offset)


@router.get("/runs/{run_id}", response_model=Run, responses=responses(401, 404))
async def get_run(run_id: uuid.UUID, session: Session, user: Viewer) -> Run:
    return await svc.get_run(session, run_id)


@router.post("/runs/{run_id}/stop", response_model=Run, responses=responses(401, 403, 404, 409))
async def stop_run(run_id: uuid.UUID, session: Session, user: Analyst) -> Run:
    """Whoever started the run, or an admin."""
    return await svc.stop_run(session, user, run_id)


@router.delete("/runs/{run_id}", status_code=204, responses=responses(401, 403, 404, 409))
async def delete_run(run_id: uuid.UUID, session: Session, user: Analyst) -> Response:
    """409 while running. Removes the run's events, alerts, incidents, and assets left without events.
    Never touches anything of another origin or run."""
    await svc.delete_run(session, user, run_id)
    return Response(status_code=204)

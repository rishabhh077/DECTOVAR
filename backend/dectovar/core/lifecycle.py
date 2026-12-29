"""Start and stop the in-process services: database engine, pipeline, WebSocket hub, run engine."""

from __future__ import annotations

import logging
import sys

from fastapi import FastAPI

from dectovar.core.db import dispose_engine, get_engine
from dectovar.core.dbcheck import SetupError, check_database

log = logging.getLogger("dectovar")

_starters: list = []
_stoppers: list = []


def on_startup(fn) -> None:  # type: ignore[no-untyped-def]
    _starters.append(fn)


def on_shutdown(fn) -> None:  # type: ignore[no-untyped-def]
    _stoppers.append(fn)


async def startup(app: FastAPI) -> None:
    engine = get_engine()
    try:
        await check_database(engine)
    except SetupError as e:
        print(f"\nDECTOVAR cannot start: {e}\n", file=sys.stderr)
        raise
    for fn in _starters:
        await fn(app)


async def shutdown(app: FastAPI) -> None:
    for fn in reversed(_stoppers):
        try:
            await fn(app)
        except Exception:  # noqa: BLE001
            log.exception("error during shutdown")
    await dispose_engine()

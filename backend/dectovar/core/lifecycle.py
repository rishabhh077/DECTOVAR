"""Start and stop the in-process services: database engine, pipeline, WebSocket hub, run engine."""

from __future__ import annotations

import logging
import sys

from fastapi import FastAPI

from dectovar.core.db import dispose_engine, get_engine
from dectovar.core.dbcheck import SetupError, check_database

log = logging.getLogger("dectovar")

_starters: list = []
_intel_stop = None
_intel_task = None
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
    from dectovar.ares.events import set_internal_cidrs
    from dectovar.core.config import get_settings
    from dectovar.core.db import sessionmaker
    from dectovar.core.ws import hub
    from dectovar.orchestrator import notify
    from dectovar.orchestrator.pipeline import pipeline

    set_internal_cidrs(get_settings().internal_cidrs)
    from dectovar.runs.engine import mark_interrupted

    await mark_interrupted()
    async with sessionmaker()() as db:
        await pipeline.load(db)
    notify.install()
    from dectovar.titan import correlate

    correlate.install()
    from dectovar.phantom.model import load_installed

    load_installed()
    from dectovar.cipher import index as intel_index

    async with sessionmaker()() as db:
        n = await intel_index.reload(db)
    log.info("CIPHER: %d indicators loaded", n)
    if get_settings().intel_auto_sync:
        import asyncio

        from dectovar.cipher.sync import auto_sync_loop

        global _intel_stop, _intel_task
        _intel_stop = asyncio.Event()
        _intel_task = asyncio.create_task(auto_sync_loop(_intel_stop))
    await hub.start()
    for fn in _starters:
        await fn(app)


async def shutdown(app: FastAPI) -> None:
    from dectovar.core.ws import hub
    from dectovar.runs.engine import manager

    await manager.shutdown()
    if _intel_task is not None and _intel_stop is not None:
        _intel_stop.set()
        _intel_task.cancel()
    await hub.stop()
    for fn in reversed(_stoppers):
        try:
            await fn(app)
        except Exception:  # noqa: BLE001
            log.exception("error during shutdown")
    await dispose_engine()

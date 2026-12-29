"""Start the API with one worker: `python -m dectovar.serve` (HOST and PORT from the environment)."""

import asyncio
import sys

import uvicorn

from dectovar.core.config import get_settings
from dectovar.core.db import dispose_engine, get_engine
from dectovar.core.dbcheck import SetupError, check_database


async def _preflight() -> None:
    try:
        await check_database(get_engine())
    finally:
        await dispose_engine()


def main() -> int:
    s = get_settings()
    try:
        s.check_startup()
        asyncio.run(_preflight())
    except (RuntimeError, SetupError) as e:
        # One line, no traceback: these are setup mistakes, not crashes.
        print(f"DECTOVAR cannot start: {e}", file=sys.stderr)
        return 3
    # One worker by design: engine windows and the WebSocket hub live in this process.
    uvicorn.run(
        "dectovar.main:app",
        host=s.host,
        port=s.port,
        workers=1,
        proxy_headers=False,
        log_level="info",
        server_header=False,  # D27: do not announce the server software
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

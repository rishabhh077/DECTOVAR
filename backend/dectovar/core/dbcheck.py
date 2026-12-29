"""Startup checks that turn common setup mistakes into one clear message."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from dectovar.core.config import BACKEND_DIR, get_settings


class SetupError(RuntimeError):
    """Raised with a message that says what to run."""


def head_revision() -> str:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(BACKEND_DIR) / "alembic"))
    head = ScriptDirectory.from_config(cfg).get_current_head()
    return head or ""


def _describe(url: str) -> tuple[str, str]:
    u = make_url(url)
    return f"{u.host or 'localhost'}:{u.port or 5432}", u.database or "?"


async def check_database(engine: AsyncEngine) -> None:
    where, dbname = _describe(get_settings().database_url)
    try:
        async with engine.connect() as conn:
            try:
                rev = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar_one_or_none()
            except ProgrammingError:
                rev = None
    except (OperationalError, DBAPIError, OSError) as e:
        msg = str(getattr(e, "orig", e)) or e.__class__.__name__
        if "does not exist" in msg and "database" in msg:
            raise SetupError(
                f"database {dbname!r} does not exist on {where}. Create it: createdb -h {where.split(':')[0]} {dbname}"
            ) from None
        if "password authentication failed" in msg or "role" in msg and "does not exist" in msg:
            raise SetupError(f"PostgreSQL at {where} refused the credentials in DATABASE_URL: {msg}") from None
        raise SetupError(
            f"cannot reach PostgreSQL at {where} ({msg}). Is it running? e.g. brew services start postgresql@16"
        ) from None
    head = head_revision()
    if rev is None:
        raise SetupError(f"database {dbname!r} has no schema. Run: cd backend && .venv/bin/alembic upgrade head")
    if rev != head:
        raise SetupError(
            f"database {dbname!r} is at migration {rev}, code expects {head}. Run: .venv/bin/alembic upgrade head"
        )

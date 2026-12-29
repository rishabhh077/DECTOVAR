"""Command line: `python -m dectovar.cli <command>`.

create-admin   create the first admin (or another one)
seed-demo      create the demo analyst and demo data
sync-intel     download the keyless threat-intelligence feeds
check          check the database connection and migrations
migrate        create or upgrade the database schema (alembic upgrade head)
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys

from sqlalchemy import select

from dectovar import models
from dectovar.core.auth_service import validate_password
from dectovar.core.db import dispose_engine, get_engine, sessionmaker
from dectovar.core.dbcheck import SetupError, check_database
from dectovar.core.errors import ApiError
from dectovar.core.security import hash_password


async def _check() -> None:
    await check_database(get_engine())


def migrate() -> int:
    """Upgrade to head. Unreachable server, missing database or bad credentials give one clear message."""
    from alembic.config import Config

    from alembic import command
    from dectovar.core.config import BACKEND_DIR, get_settings

    async def reach() -> None:
        try:
            await check_database(get_engine())
        except SetupError as e:
            if "no schema" not in str(e) and "is at migration" not in str(e):
                raise
        finally:
            await dispose_engine()

    try:
        asyncio.run(reach())
    except SetupError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    command.upgrade(cfg, "head")
    from dectovar.core.dbcheck import head_revision

    s = get_settings()
    print(f"database migrated to {head_revision()}" + (f" (schema {s.database_schema})" if s.database_schema else ""))
    return 0


async def create_admin(email: str, name: str, password: str | None) -> int:
    await _check()
    email = email.strip().lower()
    if password is None:
        password = os.environ.get("DECTOVAR_ADMIN_PASSWORD")
    if password is None:
        password = getpass.getpass("Password (12-128 characters): ")
        if password != getpass.getpass("Repeat: "):
            print("passwords do not match", file=sys.stderr)
            return 2
    try:
        validate_password(password, email)
    except ApiError as e:
        print(e.message, file=sys.stderr)
        return 2
    async with sessionmaker()() as db:
        existing = (await db.execute(select(models.User).where(models.User.email == email))).scalar_one_or_none()
        if existing is not None:
            print(f"a user with email {email} already exists", file=sys.stderr)
            return 1
        user = models.User(email=email, name=name, role="admin", password_hash=hash_password(password))
        db.add(user)
        db.add(models.AuditLog(action="user.create", target_type="user", detail={"email": email, "via": "cli"}))
        await db.commit()
        print(f"created admin {email} ({user.id})")
    return 0


async def _run(args: argparse.Namespace) -> int:
    try:
        if args.cmd == "check":
            await _check()
            print("database ok, migrations at head")
            return 0
        if args.cmd == "create-admin":
            return await create_admin(args.email, args.name, None)
        if args.cmd == "seed-demo":
            from dectovar.seed import seed_demo

            await _check()
            return await seed_demo(with_runs=not args.no_runs)
        if args.cmd == "sync-intel":
            from dectovar.cipher.sync import sync_all

            await _check()
            return await sync_all(args.provider)
    except SetupError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    finally:
        await dispose_engine()
    return 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m dectovar.cli", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("create-admin", help="create an admin; password from DECTOVAR_ADMIN_PASSWORD or a prompt")
    a.add_argument("--email", required=True)
    a.add_argument("--name", default="Administrator")
    d = sub.add_parser("seed-demo", help="create the demo analyst and run the demo scenarios")
    d.add_argument("--no-runs", action="store_true", help="only create the demo user")
    s = sub.add_parser("sync-intel", help="download keyless intelligence feeds")
    s.add_argument("--provider", default=None, help="one provider id; default all")
    sub.add_parser("check", help="check database connection and migrations")
    sub.add_parser("migrate", help="create or upgrade the database schema")
    args = p.parse_args(argv)
    if args.cmd == "migrate":  # alembic runs its own event loop
        return migrate()
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())

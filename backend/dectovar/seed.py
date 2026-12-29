"""`python -m dectovar.cli seed-demo`: the demo analyst, default rule rows, and (optionally) demo runs."""

from __future__ import annotations

import secrets

from sqlalchemy import select

from dectovar import models
from dectovar.core.db import sessionmaker
from dectovar.core.security import hash_password

DEMO_EMAIL = "demo@dectovar.local"
DEMO_NAME = "Demo Analyst"


async def ensure_demo_user() -> models.User:
    async with sessionmaker()() as db:
        user = (await db.execute(select(models.User).where(models.User.email == DEMO_EMAIL))).scalar_one_or_none()
        if user is None:
            # Nobody signs in to the demo account with a password: /auth/demo does it. The random hash locks it.
            user = models.User(
                email=DEMO_EMAIL,
                name=DEMO_NAME,
                role="analyst",
                is_demo=True,
                password_hash=hash_password(secrets.token_urlsafe(32)),
            )
            db.add(user)
            db.add(
                models.AuditLog(
                    action="user.create", target_type="user", detail={"email": DEMO_EMAIL, "via": "seed-demo"}
                )
            )
        else:
            user.is_demo, user.is_active, user.role = True, True, "analyst"
        await db.commit()
        return user


async def seed_demo(with_runs: bool = True) -> int:
    """Exit status: 0 when every step succeeded, 1 when any failed (and the failure is printed)."""
    import sys

    user = await ensure_demo_user()
    print(f"demo analyst ready: {user.email} (sign in with POST /api/v1/auth/demo when DEMO_MODE=true)")
    if not with_runs:
        return 0
    from dectovar.runs.seed import seed_runs

    try:
        failed = await seed_runs(user)
    except Exception as e:  # noqa: BLE001 - report any failure, then exit non-zero
        print(f"error: demo runs failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    if failed:
        print(f"error: {failed} demo run(s) failed; see the runs list for the error", file=sys.stderr)
        return 1
    return 0

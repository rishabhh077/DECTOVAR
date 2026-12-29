"""Download keyless feeds into the indicator table.

    python -m dectovar.cli sync-intel [--provider spamhaus_drop]

A sync replaces one provider's indicators in a single transaction, so a failed download or a file in an unexpected
format leaves the previous set in place and records the error. Downloads closer together than the provider's own
limit are refused (Spamhaus: one hour), whether they come from the CLI, the API or the background job.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import sys
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.cipher.feeds import PROVIDERS, USER_AGENT, FeedFormatError, ProviderSpec, dedupe
from dectovar.core.config import get_settings

log = logging.getLogger("dectovar.cipher")

MAX_BYTES = 20 * 1024 * 1024


class TooSoon(Exception):
    def __init__(self, spec: ProviderSpec, next_at: datetime) -> None:
        self.spec, self.next_at = spec, next_at
        mins = max(1, round(spec.min_interval_s / 60))
        super().__init__(
            f"{spec.name} asks for at least {mins} minutes between downloads; next download allowed at "
            f"{next_at.isoformat(timespec='seconds').replace('+00:00', 'Z')}"
        )


class NotAFeed(Exception):
    pass


async def http_get(url: str) -> bytes:
    import httpx

    timeout = get_settings().intel_http_timeout_s
    client = httpx.AsyncClient(timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
    async with client as c, c.stream("GET", url) as r:
        r.raise_for_status()
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > MAX_BYTES:
                raise FeedFormatError(f"download larger than {MAX_BYTES // (1024 * 1024)} MiB")
        return bytes(buf)


fetch: Callable[[str], Awaitable[bytes]] = http_get  # tests replace this; nothing in tests touches the network


async def provider_row(db: AsyncSession, pid: str, *, lock: bool = False) -> models.IntelProvider:
    stmt = select(models.IntelProvider).where(models.IntelProvider.id == pid)
    if lock:
        stmt = stmt.with_for_update()
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        row = models.IntelProvider(id=pid)
        db.add(row)
        await db.flush()
        if lock:
            row = (await db.execute(stmt)).scalar_one()
    return row


def _cache_path(spec: ProviderSpec) -> Path:
    return Path(get_settings().data_dir) / "cache" / "intel" / f"{spec.id}.download"


async def sync_provider(db: AsyncSession, pid: str, *, now: datetime | None = None) -> models.IntelProvider:
    """Download and store one feed. Raises KeyError (unknown), NotAFeed, TooSoon; download errors are recorded
    on the provider row (state `error`) and do not raise."""
    spec = PROVIDERS[pid]
    if spec.kind != "feed" or spec.url is None or spec.parse is None:
        raise NotAFeed(f"{spec.name} is a lookup service; it has no list to download")
    now = now or datetime.now(UTC)
    row = await provider_row(db, pid, lock=True)
    if row.last_attempt_at is not None and spec.min_interval_s:
        next_at = row.last_attempt_at + timedelta(seconds=spec.min_interval_s)
        if now < next_at:
            await db.rollback()
            raise TooSoon(spec, next_at)
    row.last_attempt_at = now
    await db.commit()  # the attempt counts against the provider's limit even if the download then fails

    try:
        raw = await fetch(spec.url)
        items, info = spec.parse(raw)
        if not items and not spec.allow_empty:
            raise FeedFormatError("the download contained no indicators")
    except Exception as e:  # noqa: BLE001 - any failure is recorded on the provider and the old set kept
        msg = _describe(e)
        log.warning("intel sync %s failed: %s", pid, msg)
        row = await provider_row(db, pid, lock=True)
        row.last_error = msg[:500]
        await db.commit()
        return row

    digest = hashlib.sha256(raw).hexdigest()
    path = _cache_path(spec)
    try:  # kept as downloaded, copyright and date lines included
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    except OSError:
        log.warning("could not keep a copy of %s at %s", pid, path)
    as_of = info.get("as_of") or now
    items = dedupe(items)  # whatever the parser, one row per value
    try:
        row = await provider_row(db, pid, lock=True)
        await db.execute(delete(models.Indicator).where(models.Indicator.provider_id == pid))
        if items:
            await db.execute(
                insert(models.Indicator),
                [
                    {
                        "value": i.value,
                        "type": i.type,
                        "provider_id": pid,
                        "categories": i.categories,
                        "first_seen": i.first_seen,
                        "as_of": as_of,
                    }
                    for i in items
                ],
            )
        row.indicators = len(items)
        row.last_success_at = now
        row.last_error = None
        row.source_sha256 = digest
        await db.commit()
    except Exception as e:  # noqa: BLE001 - storing failed: record it like a failed download, keep the old set
        await db.rollback()
        log.exception("intel sync %s: storing %d indicators failed", pid, len(items))
        row = await provider_row(db, pid, lock=True)
        row.last_error = f"downloaded, but storing the indicators failed ({type(e).__name__}); the previous set is kept"
        await db.commit()
        return row
    log.info("intel sync %s: %d indicators (sha256 %s)", pid, len(items), digest[:12])
    from dectovar.cipher import index

    await index.reload(db)
    return row


def _describe(e: BaseException) -> str:
    import httpx

    if isinstance(e, httpx.HTTPStatusError):
        return f"HTTP {e.response.status_code} from {e.request.url.host}"
    if isinstance(e, httpx.TimeoutException):
        return "the download timed out"
    if isinstance(e, httpx.TransportError):
        return f"could not connect ({type(e).__name__})"
    if isinstance(e, FeedFormatError):
        return f"unexpected file format: {e}"
    return f"{type(e).__name__}: {e}"


async def sync_all(provider: str | None = None) -> int:
    """CLI entry. Exit 0 when every requested feed synced or was skipped for its interval, 1 on any error."""
    from dectovar.core.db import sessionmaker

    ids = [provider] if provider else [p.id for p in PROVIDERS.values() if p.kind == "feed"]
    if provider and provider not in PROVIDERS:
        print(f"error: unknown provider {provider!r}; known: {', '.join(PROVIDERS)}", file=sys.stderr)
        return 2
    failed = 0
    for pid in ids:
        async with sessionmaker()() as db:
            try:
                row = await sync_provider(db, pid)
            except NotAFeed as e:
                print(f"{pid}: skipped, {e}")
                continue
            except TooSoon as e:
                print(f"{pid}: skipped, {e}")
                continue
            if row.last_error:
                failed += 1
                print(
                    f"{pid}: failed, {row.last_error}; the previous {row.indicators or 0} indicators are kept",
                    file=sys.stderr,
                )
            else:
                print(f"{pid}: {row.indicators} indicators (sha256 {(row.source_sha256 or '')[:16]}…)")
    return 1 if failed else 0


async def auto_sync_loop(stop: asyncio.Event, every_s: float = 3600.0) -> None:
    """INTEL_AUTO_SYNC=true: once an hour, sync each feed that is stale or never synced."""
    from dectovar.cipher.service import provider_state
    from dectovar.core.db import sessionmaker

    while not stop.is_set():
        for spec in PROVIDERS.values():
            if spec.kind != "feed":
                continue
            try:
                async with sessionmaker()() as db:
                    row = await provider_row(db, spec.id)
                    await db.commit()
                    if provider_state(spec, row) in ("stale", "never_synced", "error"):
                        await sync_provider(db, spec.id)
            except TooSoon:
                pass
            except Exception:  # noqa: BLE001 - the loop must survive anything
                log.exception("auto sync of %s failed", spec.id)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=every_s)

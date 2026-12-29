"""The local indicator set in memory, and the `cipher.indicator_match` detector.

Ingest never waits on a provider: matching uses only this index, which is rebuilt from the database at startup
and after every sync. Hosts are a dict lookup; networks are grouped by prefix length, so a lookup costs one dict
probe per distinct prefix length (DROP uses about twenty).
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import models
from dectovar.ares.events import Event, is_internal

log = logging.getLogger("dectovar.cipher")


@dataclass(frozen=True)
class Hit:
    indicator_id: str
    provider_id: str
    value: str
    type: str
    categories: tuple[str, ...]


class IndicatorIndex:
    def __init__(self) -> None:
        self.hosts: dict[int, dict[int, list[Hit]]] = {4: {}, 6: {}}
        self.nets: dict[int, dict[int, dict[int, list[Hit]]]] = {4: {}, 6: {}}  # version -> prefixlen -> net
        self.size = 0

    def add(self, hit: Hit) -> None:
        if hit.type == "ip":
            a = ipaddress.ip_address(hit.value)
            self.hosts[a.version].setdefault(int(a), []).append(hit)
        else:
            n = ipaddress.ip_network(hit.value, strict=False)
            self.nets[n.version].setdefault(n.prefixlen, {}).setdefault(int(n.network_address), []).append(hit)
        self.size += 1

    def lookup(self, ip: str | None) -> list[Hit]:
        if not ip:
            return []
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return []
        v, x = a.version, int(a)
        out = list(self.hosts[v].get(x, ()))
        bits = 32 if v == 4 else 128
        for plen, table in self.nets[v].items():
            mask = ((1 << plen) - 1) << (bits - plen) if plen else 0
            out.extend(table.get(x & mask, ()))
        return out


index = IndicatorIndex()


async def reload(db: AsyncSession) -> int:
    """Rebuild the index from the database and point the pipeline at it."""
    global index
    new = IndicatorIndex()
    rows = await db.execute(
        select(
            models.Indicator.id,
            models.Indicator.provider_id,
            models.Indicator.value,
            models.Indicator.type,
            models.Indicator.categories,
        )
    )
    for iid, pid, value, typ, cats in rows.all():
        try:
            new.add(Hit(str(iid), pid, value, typ, tuple(cats or ())))
        except ValueError:
            log.warning("skipping malformed indicator %s from %s", value, pid)
    index = new
    install()
    return new.size


def listed(ip: str) -> bool:
    return bool(index.lookup(ip))


def match(ev: Event) -> Any:
    """A `cipher.indicator_match` candidate for a flow whose external address is listed, else None."""
    from dectovar.ares.engine import confidence_for, obs
    from dectovar.cipher.feeds import PROVIDERS
    from dectovar.orchestrator.core import Candidate
    from dectovar.orchestrator.pipeline import pipeline

    if index.size == 0:
        return None
    s = pipeline.engine.settings.get("cipher.indicator_match")
    if s is None or not s.enabled:
        return None
    sides: list[tuple[str, str, str | None]] = []  # (external address, role, internal peer)
    if ev.dst_ip and not is_internal(ev.dst_ip):
        sides.append((ev.dst_ip, "destination", ev.src_ip if is_internal(ev.src_ip) else None))
    if ev.src_ip and not is_internal(ev.src_ip) and s.params.get("enabled_inbound", 1) >= 1:
        sides.append((ev.src_ip, "source", ev.dst_ip if is_internal(ev.dst_ip) else None))
    for ext, role, peer in sides:
        if s.allowed(ext):  # the allowlist applies to the external address
            continue
        hits = index.lookup(ext)
        if not hits:
            continue
        names = sorted({PROVIDERS[h.provider_id].name if h.provider_id in PROVIDERS else h.provider_id for h in hits})
        entries = sorted({h.value for h in hits})
        cats = sorted({c for h in hits for c in h.categories})
        direction = "to" if role == "destination" else "from"
        return Candidate(
            rule_id="cipher.indicator_match",
            module="cipher",
            severity=s.severity,
            crossing=True,
            context=ev.context,
            origin=ev.origin,
            run_id=ev.run_id,
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            dst_port=ev.dst_port,
            first_seen=ev.ts,
            last_seen=ev.ts,
            event_count=1,
            title=f"Traffic {direction} a listed address: {ext}",
            description=f"The {role} {ext} is listed by {', '.join(names)} (entry {', '.join(entries)}). "
            "A listing says the address or network was reported; check its category and age before acting.",
            summary=f"{ext} matches {len(hits)} indicator{'' if len(hits) == 1 else 's'} in the local set.",
            observations=[
                obs("listed_by", "Listed by", ", ".join(names), None, None, None),
                obs("list_entry", "List entry", ", ".join(entries), None, None, None),
                obs("categories", "Categories", ", ".join(cats) or "none given", None, None, None),
                obs("external_role", "Listed address is the", role, None, None, None),
            ],
            ratio=1.0,
            confidence=confidence_for(1.0, base=0.75),
            sample_flow_ids=[ev.id],
            sample_auth_event_ids=[],
            trigger_id=ev.id,
            trigger_received_at=ev.received_at,
            trigger_ts=ev.ts,
            dedupe_key=f"cipher.indicator_match|{ev.context}|{ext}|{peer or ''}",
            extra={},
        )
    return None


def install() -> None:
    from dectovar.orchestrator.pipeline import pipeline

    pipeline.intel_matcher = match
    pipeline.intel_listed = listed

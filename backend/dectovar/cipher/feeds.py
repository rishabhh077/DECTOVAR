"""Intelligence providers: what each one is, where it is downloaded from, and how its file is read.

Terms were read on 2026-12-29 (docs/DETECTION.md, "Threat intelligence"):

* Spamhaus DROP: free for all, no fee; when used in a product, credit The Spamhaus Project and keep the date and
  copyright text with the data; automated downloads at least one hour apart (about once a day is enough). Each
  installation downloads the list itself; DECTOVAR never ships or redistributes it. The downloaded file is kept as
  is, copyright line included, under backend/data/cache/intel/.
* abuse.ch Feodo Tracker (recommended IP blocklist): CC0, commercial and non-commercial use; regenerated every
  5 minutes. At the time of writing abuse.ch reports the dataset as empty, so 0 indicators is a valid result.
* AbuseIPDB: a keyed lookup, off without ABUSEIPDB_API_KEY. Only external addresses are ever sent.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


class FeedFormatError(ValueError):
    pass


@dataclass(frozen=True)
class Parsed:
    value: str
    type: str  # "ip" | "cidr"
    categories: list[str]
    first_seen: datetime | None = None


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    name: str
    kind: str  # "feed" | "lookup"
    homepage: str
    stale_after_hours: int
    url: str | None = None
    min_interval_s: int = 0  # the provider's own limit between automated downloads
    parse: Callable[[bytes], tuple[list[Parsed], dict[str, Any]]] | None = None
    allow_empty: bool = False
    attribution: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _norm(value: str) -> Parsed | None:
    """An address or network as stored: hosts as `ip`, wider networks as `cidr`; anything else is skipped."""
    value = value.strip()
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return Parsed(str(net.network_address), "ip", [])
            return Parsed(str(net), "cidr", [])
        return Parsed(str(ipaddress.ip_address(value)), "ip", [])
    except ValueError:
        return None


def dedupe(items: list[Parsed]) -> list[Parsed]:
    """One entry per value, categories merged and the earliest first_seen kept. Published lists can repeat an entry
    (DROP listed 45.221.116.0/22 twice on 2026-12-29), and the table holds one row per provider and value."""
    by: dict[str, Parsed] = {}
    for i in items:
        prev = by.get(i.value)
        if prev is None:
            by[i.value] = i
            continue
        cats = list(dict.fromkeys([*prev.categories, *i.categories]))
        first = min((t for t in (prev.first_seen, i.first_seen) if t), default=None)
        by[i.value] = Parsed(i.value, i.type, cats, first)
    return list(by.values())


def parse_spamhaus_drop(raw: bytes) -> tuple[list[Parsed], dict[str, Any]]:
    """drop_v4.json: one JSON object per line, `{"cidr": ..., "sblid": ..., "rir": ...}`, then a metadata line."""
    out: list[Parsed] = []
    meta: dict[str, Any] = {}
    records = 0
    for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise FeedFormatError(f"line {n} is not JSON") from e
        if not isinstance(obj, dict):
            raise FeedFormatError(f"line {n} is not an object")
        if obj.get("type") == "metadata":
            meta = obj
            continue
        records += 1
        p = _norm(str(obj.get("cidr", "")))
        if p is None:
            continue
        cats = ["drop"] + ([f"sbl:{obj['sblid']}"] if obj.get("sblid") else [])
        out.append(Parsed(p.value, p.type, cats))
    if not meta:
        raise FeedFormatError("no metadata line; the DROP format may have changed")
    if isinstance(meta.get("records"), int) and meta["records"] != records:
        raise FeedFormatError(f"metadata says {meta['records']} records, found {records}")
    out = dedupe(out)
    info: dict[str, Any] = {"copyright": meta.get("copyright"), "terms": meta.get("terms"), "records": records}
    ts = meta.get("timestamp")
    if isinstance(ts, (int, float)):
        info["as_of"] = datetime.fromtimestamp(ts, UTC)
    return out, info


def _feodo_time(s: Any) -> datetime | None:
    if not isinstance(s, str) or not s.strip():
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(s.strip(), fmt).replace(tzinfo=UTC)
        except ValueError:
            pass
    return None


def parse_feodo(raw: bytes) -> tuple[list[Parsed], dict[str, Any]]:
    """ipblocklist_recommended.json: a JSON array of `{ip_address, port, status, malware, first_seen, ...}`."""
    try:
        data = json.loads(raw.decode("utf-8", "replace") or "[]")
    except json.JSONDecodeError as e:
        raise FeedFormatError("not JSON") from e
    if isinstance(data, dict):  # tolerate an object wrapper or an "empty" notice
        data = data.get("data") or data.get("items") or []
    if not isinstance(data, list):
        raise FeedFormatError("expected a JSON array")
    seen: dict[str, Parsed] = {}
    for obj in data:
        if not isinstance(obj, dict):
            continue
        p = _norm(str(obj.get("ip_address", "")))
        if p is None or p.type != "ip":
            continue
        cats = ["botnet_c2"]
        if obj.get("malware"):
            cats.append(str(obj["malware"]).strip().lower()[:60])
        prev = seen.get(p.value)
        first = _feodo_time(obj.get("first_seen"))
        if prev is not None:
            cats = sorted(set(prev.categories) | set(cats), key=lambda c: (c != "botnet_c2", c))
            first = min((t for t in (prev.first_seen, first) if t), default=None)
        seen[p.value] = Parsed(p.value, "ip", cats, first)
    return list(seen.values()), {}


PROVIDERS: dict[str, ProviderSpec] = {
    p.id: p
    for p in (
        ProviderSpec(
            id="spamhaus_drop",
            name="Spamhaus DROP (The Spamhaus Project)",
            kind="feed",
            homepage="https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            url="https://www.spamhaus.org/drop/drop_v4.json",
            stale_after_hours=48,
            min_interval_s=3600,
            parse=parse_spamhaus_drop,
            attribution="DROP list © The Spamhaus Project SLU",
        ),
        ProviderSpec(
            id="feodo_tracker",
            name="abuse.ch Feodo Tracker botnet C2 IP blocklist",
            kind="feed",
            homepage="https://feodotracker.abuse.ch/blocklist/",
            url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
            stale_after_hours=6,
            min_interval_s=300,
            parse=parse_feodo,
            allow_empty=True,
            attribution="Feodo Tracker by abuse.ch, CC0",
        ),
        ProviderSpec(
            id="abuseipdb",
            name="AbuseIPDB",
            kind="lookup",
            homepage="https://www.abuseipdb.com/",
            stale_after_hours=24,
            extra={"url": "https://api.abuseipdb.com/api/v2/check", "max_age_days": 90},
        ),
    )
}

USER_AGENT = "DECTOVAR/1.0 (threat-intel sync)"

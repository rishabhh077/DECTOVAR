"""CIPHER: feed parsing, sync (replacement, failure keeps the old set, provider limits), live matching, API.
Downloads are replaced by fixture bytes in each provider's documented format; no test touches the network."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests.conftest import Api, H
from tests.test_ingest import INGEST, flow, setup

DROP = (
    "\n".join(
        json.dumps(x)
        for x in [
            {"cidr": "203.0.113.0/25", "sblid": "SBL000001", "rir": "test"},
            {"cidr": "198.18.0.0/16", "sblid": "SBL000002", "rir": "test"},
            {
                "type": "metadata",
                "timestamp": 1767000000,
                "size": 2,
                "records": 2,
                "copyright": "(c) 2026 The Spamhaus Project SLU",
                "terms": "https://www.spamhaus.org/drop/terms/",
            },
        ]
    )
    + "\n"
).encode()
FEODO = json.dumps(
    [
        {
            "ip_address": "192.0.2.66",
            "port": 443,
            "status": "online",
            "malware": "QakBot",
            "first_seen": "2026-12-01 10:00:00",
        }
    ]
).encode()


@pytest.fixture
def feeds(monkeypatch: Any) -> dict[str, Any]:
    import dectovar.cipher.sync as sync

    served: dict[str, Any] = {
        "https://www.spamhaus.org/drop/drop_v4.json": DROP,
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json": FEODO,
    }
    calls: list[str] = []

    async def fake(url: str) -> bytes:
        calls.append(url)
        v = served[url]
        if isinstance(v, Exception):
            raise v
        return v

    monkeypatch.setattr(sync, "fetch", fake)
    served["calls"] = calls
    yield served
    from dectovar.cipher import index

    index.index = index.IndicatorIndex()
    index.install()


def test_parsers() -> None:
    from dectovar.cipher.feeds import FeedFormatError, parse_feodo, parse_spamhaus_drop

    items, info = parse_spamhaus_drop(DROP)
    assert [(i.value, i.type) for i in items] == [("203.0.113.0/25", "cidr"), ("198.18.0.0/16", "cidr")]
    assert items[0].categories == ["drop", "sbl:SBL000001"] and "Spamhaus" in info["copyright"]
    with pytest.raises(FeedFormatError, match="metadata"):
        parse_spamhaus_drop(b'{"cidr": "203.0.113.0/24"}\n')
    with pytest.raises(FeedFormatError, match="records"):
        parse_spamhaus_drop(DROP.replace(b'"records": 2', b'"records": 3'))
    f, _ = parse_feodo(FEODO)
    assert f[0].value == "192.0.2.66" and f[0].categories == ["botnet_c2", "qakbot"] and f[0].first_seen
    assert parse_feodo(b"[]")[0] == []  # abuse.ch currently publishes an empty list
    with pytest.raises(FeedFormatError):
        parse_feodo(b"<html>")


def test_index_lookup() -> None:
    from dectovar.cipher.index import Hit, IndicatorIndex

    ix = IndicatorIndex()
    ix.add(Hit("1", "p", "203.0.113.0/25", "cidr", ()))
    ix.add(Hit("2", "p", "192.0.2.66", "ip", ()))
    ix.add(Hit("3", "p", "2001:db8::/32", "cidr", ()))
    assert [h.indicator_id for h in ix.lookup("203.0.113.127")] == ["1"]
    assert ix.lookup("203.0.113.128") == [] and ix.lookup("192.0.2.67") == []
    assert [h.indicator_id for h in ix.lookup("192.0.2.66")] == ["2"]
    assert [h.indicator_id for h in ix.lookup("2001:db8::1")] == ["3"] and ix.lookup("not-an-ip") == []


def test_providers_before_sync(api: Api) -> None:
    api.make_user("v@x.test", "viewer")
    v = api.login("v@x.test")
    ps = {p["id"]: p for p in v.get("/api/v1/intel/providers").json()["items"]}
    assert ps["spamhaus_drop"]["state"] == "never_synced" and ps["spamhaus_drop"]["indicators"] is None
    assert ps["abuseipdb"]["state"] == "unconfigured" and ps["abuseipdb"]["kind"] == "lookup"
    r = v.get("/api/v1/intel/ip/203.0.113.5").json()
    assert r["verdict"] == "unavailable" and r["is_internal"] is False
    assert {s["provider_id"]: s["listed"] for s in r["sources"]} == {
        "spamhaus_drop": None,
        "feodo_tracker": None,
        "abuseipdb": None,
    }
    assert v.get("/api/v1/intel/ip/not-an-ip").status_code == 422
    assert v.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H).status_code == 403


def test_sync_match_and_api(api: Api, feeds: dict[str, Any]) -> None:
    admin, key = setup(api)
    r = admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H)
    assert r.status_code == 200 and r.json()["state"] == "ok" and r.json()["indicators"] == 2
    assert r.json()["attribution"] == "DROP list © The Spamhaus Project SLU"
    assert r.json()["data_as_of"] == "2025-12-29T09:20:00.000Z"  # the list's own metadata timestamp
    # Spamhaus asks for an hour between downloads: a second sync is refused without downloading
    r = admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H)
    assert r.status_code == 409 and "60 minutes" in r.json()["error"]["message"]
    assert feeds["calls"].count("https://www.spamhaus.org/drop/drop_v4.json") == 1
    assert admin.post("/api/v1/intel/providers/abuseipdb/sync", headers=H).status_code == 409
    assert admin.post("/api/v1/intel/providers/nope/sync", headers=H).status_code == 404
    assert admin.post("/api/v1/intel/providers/feodo_tracker/sync", headers=H).json()["indicators"] == 1

    t0 = datetime.now(UTC) - timedelta(seconds=20)
    flows = [
        flow(0, t0, src_ip="10.0.1.5", dst_ip="203.0.113.9", dst_port=443, conn_state="SF"),  # outbound to DROP
        flow(1, t0, src_ip="10.0.1.5", dst_ip="203.0.113.9", dst_port=443, conn_state="SF"),  # same pair: dedupe
        flow(2, t0, src_ip="192.0.2.66", dst_ip="10.0.0.20", dst_port=22, conn_state="SF"),  # inbound from C2
        flow(3, t0, src_ip="10.0.1.5", dst_ip="203.0.113.200", dst_port=443, conn_state="SF"),  # outside /25
        flow(4, t0, src_ip="10.0.1.6", dst_ip="10.0.0.20", dst_port=22, conn_state="SF"),  # internal only
    ]
    assert admin.post(INGEST, json={"flows": flows}, headers={"X-Sensor-Key": key}).status_code == 202
    alerts = admin.get("/api/v1/alerts?module=cipher").json()["items"]
    by_ip = {(a["src_ip"], a["dst_ip"]): a for a in alerts}
    assert set(by_ip) == {("10.0.1.5", "203.0.113.9"), ("192.0.2.66", "10.0.0.20")}
    a = by_ip[("10.0.1.5", "203.0.113.9")]
    assert a["event_count"] == 2 and a["rule_id"] == "cipher.indicator_match" and a["severity"] == "high"
    d = admin.get(f"/api/v1/alerts/{a['id']}").json()
    obs = {o["key"]: o for o in d["evidence"]["observations"]}
    assert obs["list_entry"]["observed"] == "203.0.113.0/25" and obs["external_role"]["observed"] == "destination"
    assert any("threat-intelligence list" in f["label"] for f in d["evidence"]["risk_factors"])

    rep = admin.get("/api/v1/intel/ip/203.0.113.9").json()
    assert rep["verdict"] == "malicious" and rep["activity"]["flows"] == 2 and rep["activity"]["alerts"] == 1
    src = {s["provider_id"]: s for s in rep["sources"]}
    assert src["spamhaus_drop"]["listed"] is True and "Spamhaus" in src["spamhaus_drop"]["detail"]
    assert src["feodo_tracker"]["listed"] is False and src["abuseipdb"]["state"] == "unconfigured"
    assert rep["related_alerts"][0]["id"] == a["id"]
    clean = admin.get("/api/v1/intel/ip/203.0.113.200").json()
    assert clean["verdict"] == "no_match"  # not "safe": only that no synced source lists it
    assert admin.get("/api/v1/intel/ip/10.0.0.20").json()["is_internal"] is True

    ind = admin.get("/api/v1/intel/indicators?q=203.0.113.9").json()  # an address finds its network
    assert [i["value"] for i in ind["items"]] == ["203.0.113.0/25"]
    assert admin.get("/api/v1/intel/indicators?provider_id=feodo_tracker").json()["total"] == 1
    m = admin.get("/api/v1/intel/matches?window=15m").json()
    got = {(x["ip"], x["indicator"]["value"]): x for x in m["items"]}
    assert set(got) == {("203.0.113.9", "203.0.113.0/25"), ("192.0.2.66", "192.0.2.66")}
    assert got[("203.0.113.9", "203.0.113.0/25")]["flows"] == 2 and got[("203.0.113.9", "203.0.113.0/25")]["alert_id"]

    # allowlist on the external address, and the inbound switch
    admin.patch(
        "/api/v1/rules/cipher.indicator_match",
        json={"allowlist": ["203.0.113.0/24"], "params": {"enabled_inbound": 0}},
        headers=H,
    )
    more = [
        flow(5, t0, src_ip="10.0.1.7", dst_ip="203.0.113.10", dst_port=443, conn_state="SF"),
        flow(6, t0, src_ip="192.0.2.66", dst_ip="10.0.0.21", dst_port=22, conn_state="SF"),
    ]
    admin.post(INGEST, json={"flows": more}, headers={"X-Sensor-Key": key})
    assert admin.get("/api/v1/alerts?module=cipher").json()["total"] == 2


def test_failed_sync_keeps_old_set(api: Api, feeds: dict[str, Any]) -> None:
    import httpx

    from dectovar.cipher.sync import sync_provider
    from dectovar.core.db import sessionmaker

    admin, _ = setup(api)
    assert admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H).json()["indicators"] == 2
    later = datetime.now(UTC) + timedelta(hours=2)
    for bad, msg in (
        (b"<html>maintenance</html>", "unexpected file format"),
        (
            httpx.HTTPStatusError(
                "503", request=httpx.Request("GET", "https://www.spamhaus.org/x"), response=httpx.Response(503)
            ),
            "HTTP 503 from www.spamhaus.org",
        ),
    ):
        feeds["https://www.spamhaus.org/drop/drop_v4.json"] = bad

        async def go(when: datetime = later) -> Any:
            async with sessionmaker()() as db:
                return await sync_provider(db, "spamhaus_drop", now=when)

        row = api.run(go)
        assert msg in row.last_error and row.indicators == 2
        later += timedelta(hours=2)
    p = {x["id"]: x for x in admin.get("/api/v1/intel/providers").json()["items"]}["spamhaus_drop"]
    assert p["state"] == "error" and p["indicators"] == 2 and "HTTP 503" in p["last_error"]
    assert admin.get("/api/v1/intel/indicators?provider_id=spamhaus_drop").json()["total"] == 2
    assert admin.get("/api/v1/intel/ip/203.0.113.9").json()["verdict"] == "malicious"  # old set still matches


def test_cli_sync(api: Api, feeds: dict[str, Any], capsys: Any) -> None:
    from dectovar.cipher.sync import sync_all

    assert api.run(lambda: sync_all(None)) == 0
    out = capsys.readouterr().out
    assert "spamhaus_drop: 2 indicators" in out and "feodo_tracker: 1 indicators" in out
    assert api.run(lambda: sync_all(None)) == 0  # within the limits: skipped, not an error
    assert "skipped" in capsys.readouterr().out
    assert api.run(lambda: sync_all("nope")) == 2


def test_internal_never_sent_to_lookup(api: Api, monkeypatch: Any) -> None:
    import httpx

    from dectovar.core.config import get_settings

    sent: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(req.url.params["ipAddress"])
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90, "totalReports": 12}})

    real = httpx.AsyncClient

    def client(*a: Any, **kw: Any) -> httpx.AsyncClient:
        kw.setdefault("transport", httpx.MockTransport(handler))  # only our lookup client has none
        return real(*a, **kw)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    monkeypatch.setattr(get_settings(), "abuseipdb_api_key", "test-key-not-real")
    api.make_user("v@x.test", "viewer")
    v = api.login("v@x.test")
    r = v.get("/api/v1/intel/ip/10.0.0.5").json()
    assert sent == [] and r["is_internal"]
    r = v.get("/api/v1/intel/ip/198.51.100.40").json()
    assert sent == ["198.51.100.40"] and r["verdict"] == "malicious"
    ab = {s["provider_id"]: s for s in r["sources"]}["abuseipdb"]
    assert ab["listed"] is True and ab["score"] == 90 and "12 reports" in ab["detail"]
    v.get("/api/v1/intel/ip/198.51.100.40")
    assert sent == ["198.51.100.40"]  # cached for 24 hours


DROP_DUP = (
    "\n".join(
        json.dumps(x)
        for x in [
            {"cidr": "45.221.116.0/22", "sblid": "SBL000010", "rir": "test"},
            {"cidr": "203.0.113.0/25", "sblid": "SBL000001", "rir": "test"},
            {"cidr": "45.221.116.0/22", "sblid": "SBL000011", "rir": "test"},  # the real list repeated this one
            {
                "type": "metadata",
                "timestamp": 1767000000,
                "size": 3,
                "records": 3,
                "copyright": "(c) 2026 The Spamhaus Project SLU",
            },
        ]
    )
    + "\n"
).encode()


def test_repeated_entry_is_merged_not_a_500(api: Api, feeds: dict[str, Any]) -> None:
    """EREN, 2026-12-29: DROP listed 45.221.116.0/22 twice and the sync failed with a 500 on the unique key."""
    from dectovar.cipher.feeds import parse_spamhaus_drop

    items, info = parse_spamhaus_drop(DROP_DUP)
    assert info["records"] == 3 and [i.value for i in items] == ["45.221.116.0/22", "203.0.113.0/25"]
    assert items[0].categories == ["drop", "sbl:SBL000010", "sbl:SBL000011"]
    feeds["https://www.spamhaus.org/drop/drop_v4.json"] = DROP_DUP
    admin, _ = setup(api)
    r = admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H)
    assert r.status_code == 200 and r.json()["state"] == "ok" and r.json()["indicators"] == 2
    rep = admin.get("/api/v1/intel/ip/45.221.117.1").json()
    src = {s["provider_id"]: s for s in rep["sources"]}["spamhaus_drop"]
    assert rep["verdict"] == "malicious" and src["categories"] == ["drop", "sbl:SBL000010", "sbl:SBL000011"]


def test_storage_failure_is_recorded_not_a_500(api: Api, feeds: dict[str, Any], monkeypatch: Any) -> None:
    import dectovar.cipher.sync as sync
    from dectovar.cipher.feeds import Parsed

    admin, _ = setup(api)
    # a parser bug that slips past de-duplication: two rows that normalise differently but collide in the table
    real_dedupe = sync.dedupe
    monkeypatch.setattr(sync, "dedupe", lambda items: [*real_dedupe(items), Parsed("198.18.0.0/16", "cidr", [])])
    r = admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H)
    assert r.status_code == 200
    p = r.json()
    assert p["state"] == "error" and "storing the indicators failed" in p["last_error"]
    assert p["indicators"] is None and admin.get("/api/v1/intel/indicators").json()["total"] == 0


def test_source_as_of_is_the_list_date_listed_or_not(api: Api, feeds: dict[str, Any]) -> None:
    """D34 (EREN) / contract v1.14: `sources[].as_of` is the list's own date for a listed and an unlisted address
    alike; it was our download time when unlisted, so an old list looked new. Feodo gives no date: download time."""
    admin, _ = setup(api)
    assert admin.post("/api/v1/intel/providers/spamhaus_drop/sync", headers=H).status_code == 200
    feodo = admin.post("/api/v1/intel/providers/feodo_tracker/sync", headers=H).json()

    def src(ip: str, pid: str) -> dict[str, Any]:
        return {s["provider_id"]: s for s in admin.get(f"/api/v1/intel/ip/{ip}").json()["sources"]}[pid]

    listed, unlisted = src("203.0.113.5", "spamhaus_drop"), src("203.0.113.200", "spamhaus_drop")
    assert listed["listed"] is True and unlisted["listed"] is False
    assert listed["as_of"] == unlisted["as_of"] == "2025-12-29T09:20:00.000Z"  # the DROP metadata timestamp
    f = src("203.0.113.200", "feodo_tracker")
    assert f["listed"] is False and f["as_of"] == feodo["data_as_of"] == feodo["last_success_at"]

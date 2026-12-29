"""Send flows to DECTOVAR's ingest API in batches, with retries. The key comes from DECTOVAR_SENSOR_KEY."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

log = logging.getLogger("dectovar.sensor")

BATCH = 1000  # the API's limit per request
Post = Callable[[dict[str, Any]], tuple[int, dict[str, Any]]]  # the request body → (status, response body)


class SendError(RuntimeError):
    pass


def http_poster(api: str, key: str, timeout_s: float = 20.0) -> Post:
    import httpx

    client = httpx.Client(
        base_url=api.rstrip("/"), timeout=timeout_s, headers={"X-Sensor-Key": key, "User-Agent": "dectovar-sensor/1.0"}
    )

    def post(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        r = client.post("/api/v1/ingest", json=body)
        try:
            body = r.json()
        except ValueError:
            body = {}
        return r.status_code, body

    return post


def new_recording(path: str) -> dict[str, str]:
    """A pcap or Zeek import is a recording (contract v1.8): one id for the whole import, the base name only."""
    import os
    import uuid

    return {"id": str(uuid.uuid4()), "name": os.path.basename(path)[:120] or "recording"}


class Sender:
    """Batches of at most 1000. Each batch has its own `batch_id`, reused on retry, so a request that timed out
    after the server stored it is not stored twice. `recording` is sent with every batch of an import."""

    def __init__(
        self, post: Post, *, recording: dict[str, str] | None = None, retries: int = 5, backoff_s: float = 1.0
    ) -> None:
        self.post, self.retries, self.backoff_s = post, retries, backoff_s
        self.recording = recording
        self.sent = self.accepted = self.rejected = self.batches = 0
        self.buf: list[dict[str, Any]] = []

    def add(self, flows: Iterable[dict[str, Any]]) -> None:
        for f in flows:
            self.buf.append(f)
            if len(self.buf) >= BATCH:
                self.flush()

    def flush(self) -> None:
        while self.buf:
            batch, self.buf = self.buf[:BATCH], self.buf[BATCH:]
            self._send(batch)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        import uuid

        req: dict[str, Any] = {"flows": batch, "batch_id": str(uuid.uuid4())}
        if self.recording is not None:
            req["recording"] = self.recording
        delay = self.backoff_s
        for attempt in range(self.retries + 1):
            try:
                status, body = self.post(req)
            except Exception as e:  # noqa: BLE001 - connection errors are retried
                status, body = 0, {"error": {"message": f"{type(e).__name__}: {e}"}}
            if status == 202:
                self.batches += 1
                self.sent += len(batch)
                self.accepted += int(body.get("accepted", 0))
                rej = body.get("rejected") or []
                self.rejected += len(rej)
                for r in rej[:5]:
                    log.warning("row %s rejected: %s", r.get("index"), r.get("reason"))
                return
            msg = (body.get("error") or {}).get("message", "") if isinstance(body, dict) else ""
            if status == 401:
                raise SendError("the API refused the sensor key (401). Check DECTOVAR_SENSOR_KEY.")
            if status in (400, 403, 404, 409, 413, 422):
                raise SendError(f"the API rejected the batch ({status}): {msg}")
            if attempt == self.retries:
                raise SendError(f"giving up after {self.retries + 1} attempts ({status or 'no connection'}): {msg}")
            log.warning("ingest failed (%s), retrying in %.0fs", status or "no connection", delay)
            time.sleep(delay)
            delay = min(delay * 2, 30.0)


def rebase(
    flows: Iterable[dict[str, Any]], first_ts: datetime, now: datetime | None = None, end_ts: datetime | None = None
) -> Iterable[dict[str, Any]]:
    """Shift times so that the capture ends now (keeps it inside the dashboard's windows)."""
    now = now or datetime.now(UTC)
    shift = now - (end_ts or first_ts)
    for f in flows:
        t = datetime.fromisoformat(f["ts"].replace("Z", "+00:00")) + shift
        yield {**f, "ts": t.isoformat(timespec="milliseconds").replace("+00:00", "Z")}


def capture_span(flows: list[dict[str, Any]]) -> tuple[datetime, datetime]:
    ts = [datetime.fromisoformat(f["ts"].replace("Z", "+00:00")) for f in flows]
    end = max(
        datetime.fromisoformat(f["ts"].replace("Z", "+00:00")) + timedelta(milliseconds=f["duration_ms"]) for f in flows
    )
    return min(ts), end

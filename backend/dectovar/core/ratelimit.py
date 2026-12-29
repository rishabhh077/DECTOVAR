"""In-memory sliding-window rate limiter with bounded memory."""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque

from dectovar.core.errors import ApiError


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_s: float, max_keys: int = 50_000) -> None:
        self.limit = limit
        self.window_s = window_s
        self.max_keys = max_keys
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._hits.get(key)
        if q is None:
            q = deque()
            self._hits[key] = q
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
        else:
            self._hits.move_to_end(key)
        cutoff = now - self.window_s
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int | None:
        """Seconds until another hit is allowed, or None if allowed now."""
        now = time.monotonic()
        q = self._prune(key, now)
        if len(q) < self.limit:
            return None
        return max(1, math.ceil(q[0] + self.window_s - now))

    def hit(self, key: str) -> None:
        now = time.monotonic()
        self._prune(key, now).append(now)

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)

    def check(self, key: str, message: str = "too many requests") -> None:
        ra = self.retry_after(key)
        if ra is not None:
            raise ApiError(429, "rate_limited", message, {"retry_after_s": ra}, {"Retry-After": str(ra)})

    def clear(self) -> None:
        self._hits.clear()

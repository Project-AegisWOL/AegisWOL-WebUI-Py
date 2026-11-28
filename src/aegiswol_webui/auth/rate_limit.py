"""Memory-bounded sliding-window rate limiter for login and registration endpoints."""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque


class SlidingWindowLimiter:
    """In-memory sliding-window rate limiter with hard bucket cap."""

    def __init__(
        self,
        *,
        max_events: int,
        window_seconds: float,
        max_keys: int = 4096,
    ) -> None:
        self.max_events = max_events
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _prune(self, key: str, now: float) -> deque[float] | None:
        q = self._buckets.get(key)
        if q is None:
            return None
        cutoff = now - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if not q:
            self._buckets.pop(key, None)
            return None
        return q

    def check(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        """Record an event if under limit; return (allowed, retry_after_seconds)."""
        ts = time.monotonic() if now is None else now
        q = self._prune(key, ts)
        if q is not None and len(q) >= self.max_events:
            retry = max(1, math.ceil((q[0] + self.window_seconds) - ts))
            return False, retry

        if q is None:
            while len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
            q = deque()
            self._buckets[key] = q
        else:
            self._buckets.move_to_end(key)

        q.append(ts)
        return True, 0

"""In-memory sliding-window limiter for authentication attempts.

Scope: one API process (the MVP runs a single uvicorn worker; see docs/limitations.md).
State resets on restart. Keys are hashed so raw emails are not held in memory longer than
needed for a request.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import deque
from collections.abc import Callable


class SlidingWindowLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(*parts: str) -> str:
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()

    def _prune(self, key: str, now: float) -> deque[float]:
        events = self._events.get(key)
        if events is None:
            return deque()
        while events and events[0] <= now - self.window:
            events.popleft()
        if not events:
            del self._events[key]
        return events

    def retry_after(self, *parts: str) -> int:
        """Seconds until another attempt is allowed; 0 means allowed now."""
        key, now = self._key(*parts), self._clock()
        with self._lock:
            events = self._prune(key, now)
            if len(events) < self.limit:
                return 0
            return max(1, math.ceil(events[0] + self.window - now))

    def hit(self, *parts: str) -> None:
        key, now = self._key(*parts), self._clock()
        with self._lock:
            if key not in self._events and len(self._events) >= self._max_keys:
                # Bounded memory: evict the stalest key rather than grow without limit.
                oldest = min(self._events, key=lambda k: self._events[k][-1])
                del self._events[oldest]
            self._events.setdefault(key, deque()).append(now)

    def reset(self, *parts: str) -> None:
        with self._lock:
            self._events.pop(self._key(*parts), None)

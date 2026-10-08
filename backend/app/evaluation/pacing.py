from __future__ import annotations

import os
import time
from collections.abc import Callable

from app.ai.provider import LLMProvider, StructuredGeneration
from app.ai.schemas import TaskKind

DEFAULT_REQUEST_INTERVAL_SECONDS = 10.0
INTERVAL_ENV = "LLM_REQUEST_INTERVAL_SECONDS"


def request_interval_seconds() -> float:
    raw = os.environ.get(INTERVAL_ENV)
    if raw is None or not str(raw).strip():
        return DEFAULT_REQUEST_INTERVAL_SECONDS
    try:
        value = float(str(raw).strip())
    except ValueError:
        return DEFAULT_REQUEST_INTERVAL_SECONDS
    if value < 0:
        return DEFAULT_REQUEST_INTERVAL_SECONDS
    return value


class PacedLLMProvider:
    """Delegates to an inner LLMProvider and waits between generate_structured calls."""

    def __init__(
        self,
        inner: LLMProvider,
        interval: float | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.inner = inner
        self.config = getattr(inner, "config", None)
        self.interval = request_interval_seconds() if interval is None else interval
        self._sleeper = sleeper
        self._clock = clock
        self._last: float | None = None

    def generate_structured(self, system: str, user: str, task: TaskKind) -> StructuredGeneration:
        if self.interval > 0 and self._last is not None:
            wait = self.interval - (self._clock() - self._last)
            if wait > 0:
                self._sleeper(wait)
        result = self.inner.generate_structured(system, user, task)
        self._last = self._clock()
        return result

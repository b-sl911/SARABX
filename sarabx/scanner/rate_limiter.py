"""Conservative async rate limiter, request budget, and concurrency controller.

Enforces ``RequestLimitsConfig`` caps (`requests_per_second`, `max_requests`,
`concurrency`) and integrates directly with ``EmergencyStop`` so waiting
coroutines abort immediately when a stop signal is received.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from pydantic import BaseModel, ConfigDict

from sarabx.config.settings import RequestLimitsConfig
from sarabx.core.exceptions import RateLimitError
from sarabx.scanner.emergency_stop import EmergencyStop


class RateLimitStats(BaseModel):
    """Snapshot of current rate-limiter utilization and remaining budget."""

    model_config = ConfigDict(frozen=True)

    requests_made: int
    max_requests: int
    remaining_requests: int
    requests_per_second: float
    concurrency: int
    active_requests: int
    total_wait_seconds: float


class AsyncRateLimiter:
    """Async rate limiter enforcing request cadence, total request budget, and concurrency."""

    def __init__(
        self,
        config: RequestLimitsConfig,
        *,
        emergency_stop: EmergencyStop | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._config = config
        self._emergency_stop = emergency_stop
        self._clock: Callable[[], float] = clock or time.monotonic
        self._sleep_fn = sleep_fn

        self._min_interval: float = 1.0 / config.requests_per_second
        self._lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(config.concurrency)

        self._next_allowed_at: float | None = None
        self._requests_made: int = 0
        self._active_requests: int = 0
        self._total_wait_seconds: float = 0.0

    @property
    def config(self) -> RequestLimitsConfig:
        """Return the underlying ``RequestLimitsConfig``."""
        return self._config

    def stats(self) -> RateLimitStats:
        """Return an immutable snapshot of request budget and pacing statistics."""
        remaining = max(0, self._config.max_requests - self._requests_made)
        return RateLimitStats(
            requests_made=self._requests_made,
            max_requests=self._config.max_requests,
            remaining_requests=remaining,
            requests_per_second=self._config.requests_per_second,
            concurrency=self._config.concurrency,
            active_requests=self._active_requests,
            total_wait_seconds=round(self._total_wait_seconds, 6),
        )

    async def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self._sleep_fn is not None:
            await self._sleep_fn(seconds)
            if self._emergency_stop is not None:
                self._emergency_stop.check()
            return
        if self._emergency_stop is not None:
            await self._emergency_stop.wait_or_sleep(seconds)
        else:
            await asyncio.sleep(seconds)

    async def acquire(self) -> None:
        """Wait for the next rate-limit window and consume one request from the budget.

        Raises:
            EmergencyStopError: If emergency stop is triggered before or during wait.
            RateLimitError: If ``max_requests`` budget has been exhausted.
        """
        if self._emergency_stop is not None:
            self._emergency_stop.check()

        async with self._lock:
            if self._emergency_stop is not None:
                self._emergency_stop.check()

            if self._requests_made >= self._config.max_requests:
                raise RateLimitError(
                    f"Maximum request budget reached ({self._config.max_requests} requests)."
                )

            now = self._clock()
            wait_seconds = 0.0
            if self._next_allowed_at is not None and now < self._next_allowed_at:
                wait_seconds = self._next_allowed_at - now

            if wait_seconds > 0:
                await self._sleep(wait_seconds)
                self._total_wait_seconds += wait_seconds
                now = self._clock()

            if self._emergency_stop is not None:
                self._emergency_stop.check()

            self._next_allowed_at = now + self._min_interval
            self._requests_made += 1

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        """Acquire both a concurrency slot and a rate-limited request budget token."""
        if self._emergency_stop is not None:
            self._emergency_stop.check()

        await self._semaphore.acquire()
        self._active_requests += 1
        try:
            await self.acquire()
            yield
        finally:
            self._active_requests -= 1
            self._semaphore.release()

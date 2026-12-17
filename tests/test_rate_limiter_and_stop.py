"""Automated tests for SARABX EmergencyStop and AsyncRateLimiter."""

from __future__ import annotations

import asyncio
import signal

import pytest

from sarabx.config.settings import RequestLimitsConfig
from sarabx.core.exceptions import EmergencyStopError, RateLimitError
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.rate_limiter import AsyncRateLimiter


def test_emergency_stop_lifecycle_and_signal_guard() -> None:
    stop = EmergencyStop()
    assert stop.is_triggered is False
    assert stop.reason is None
    assert stop.triggered_at is None
    stop.check()

    stop.trigger("Operator halt")
    assert stop.is_triggered is True
    assert stop.reason == "Operator halt"
    assert stop.triggered_at is not None

    with pytest.raises(EmergencyStopError, match="Operator halt"):
        stop.check()

    stop.reset()
    assert stop.is_triggered is False
    assert stop.reason is None

    original_sigint = signal.getsignal(signal.SIGINT)
    with stop.signal_guard():
        assert signal.getsignal(signal.SIGINT) is not original_sigint
    assert signal.getsignal(signal.SIGINT) is original_sigint


@pytest.mark.asyncio
async def test_emergency_stop_interrupts_wait_immediately() -> None:
    stop = EmergencyStop()

    async def trigger_soon() -> None:
        await asyncio.sleep(0.02)
        stop.trigger("Interrupt during wait")

    task = asyncio.create_task(trigger_soon())
    with pytest.raises(EmergencyStopError, match="Interrupt during wait"):
        await stop.wait_or_sleep(5.0)
    await task


@pytest.mark.asyncio
async def test_rate_limiter_enforces_pacing_and_budget() -> None:
    now = 100.0
    recorded_sleeps: list[float] = []

    def fake_clock() -> float:
        return now

    async def fake_sleep(seconds: float) -> None:
        nonlocal now
        recorded_sleeps.append(seconds)
        now += seconds

    limiter = AsyncRateLimiter(
        RequestLimitsConfig(max_requests=3, requests_per_second=2.0, concurrency=2),
        clock=fake_clock,
        sleep_fn=fake_sleep,
    )

    await limiter.acquire()
    await limiter.acquire()
    await limiter.acquire()

    assert recorded_sleeps == [pytest.approx(0.5), pytest.approx(0.5)]
    stats = limiter.stats()
    assert stats.requests_made == 3
    assert stats.remaining_requests == 0
    assert stats.total_wait_seconds == pytest.approx(1.0)

    with pytest.raises(RateLimitError, match="Maximum request budget reached"):
        await limiter.acquire()


@pytest.mark.asyncio
async def test_rate_limiter_enforces_concurrency_cap() -> None:
    limiter = AsyncRateLimiter(
        RequestLimitsConfig(max_requests=10, requests_per_second=50.0, concurrency=2),
        sleep_fn=lambda _s: asyncio.sleep(0),
    )

    active = 0
    peak_active = 0

    async def worker() -> None:
        nonlocal active, peak_active
        async with limiter.slot():
            active += 1
            peak_active = max(peak_active, active)
            await asyncio.sleep(0.01)
            active -= 1

    await asyncio.gather(*(worker() for _ in range(6)))

    assert peak_active <= 2
    assert limiter.stats().active_requests == 0
    assert limiter.stats().requests_made == 6


@pytest.mark.asyncio
async def test_rate_limiter_aborts_on_emergency_stop() -> None:
    stop = EmergencyStop()
    limiter = AsyncRateLimiter(
        RequestLimitsConfig(max_requests=10, requests_per_second=1.0, concurrency=2),
        emergency_stop=stop,
    )

    await limiter.acquire()
    assert limiter.stats().requests_made == 1

    async def trigger_during_wait() -> None:
        await asyncio.sleep(0.02)
        stop.trigger("Emergency halt test")

    task = asyncio.create_task(trigger_during_wait())
    with pytest.raises(EmergencyStopError, match="Emergency halt test"):
        await limiter.acquire()
    await task

    # Aborted request must not consume budget.
    assert limiter.stats().requests_made == 1

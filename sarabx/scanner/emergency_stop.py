"""Emergency stop coordination for safe immediate halting of SARABX operations.

Supports programmatic triggers, OS interrupt signals (SIGINT / SIGTERM), and
interruptible async waits so active rate-limited tasks terminate immediately.
"""

from __future__ import annotations

import asyncio
import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from types import FrameType
from typing import Any

from sarabx.core.exceptions import EmergencyStopError
from sarabx.core.logging import get_logger

logger = get_logger("scanner.emergency_stop")


class EmergencyStop:
    """Thread-safe and asyncio-aware emergency stop coordinator."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._state_lock = threading.Lock()
        self._reason: str | None = None
        self._triggered_at: datetime | None = None
        self._waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []

    @property
    def is_triggered(self) -> bool:
        """Return True if an emergency stop has been requested."""
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        """Return the reason supplied when the emergency stop was triggered."""
        with self._state_lock:
            return self._reason

    @property
    def triggered_at(self) -> datetime | None:
        """Return the UTC timestamp when the emergency stop was triggered."""
        with self._state_lock:
            return self._triggered_at

    def trigger(self, reason: str = "Emergency stop triggered.") -> None:
        """Activate the emergency stop and wake any waiting async operations."""
        with self._state_lock:
            if not self._event.is_set():
                self._reason = reason
                self._triggered_at = datetime.now(UTC)
                self._event.set()
            waiters = list(self._waiters)

        for loop, async_event in waiters:
            if not loop.is_closed():
                loop.call_soon_threadsafe(async_event.set)

        logger.warning(
            "Emergency stop activated: %s",
            reason,
            extra={"structured": {"event": "emergency_stop", "reason": reason}},
        )

    def reset(self) -> None:
        """Clear the emergency stop state for a fresh session."""
        with self._state_lock:
            self._event.clear()
            self._reason = None
            self._triggered_at = None
            self._waiters.clear()

    def check(self) -> None:
        """Raise ``EmergencyStopError`` if the stop signal has been triggered."""
        if self._event.is_set():
            raise EmergencyStopError(self.reason or "Emergency stop triggered.")

    async def wait_or_sleep(self, seconds: float) -> None:
        """Sleep for ``seconds`` unless interrupted immediately by an emergency stop.

        Raises:
            EmergencyStopError: If the stop is already triggered or triggers during sleep.
        """
        self.check()
        if seconds <= 0:
            return

        loop = asyncio.get_running_loop()
        async_event = asyncio.Event()
        entry = (loop, async_event)

        with self._state_lock:
            if self._event.is_set():
                raise EmergencyStopError(self._reason or "Emergency stop triggered.")
            self._waiters.append(entry)

        try:
            await asyncio.wait_for(async_event.wait(), timeout=seconds)
        except TimeoutError:
            self.check()
            return
        finally:
            with self._state_lock:
                if entry in self._waiters:
                    self._waiters.remove(entry)

        self.check()

    @contextmanager
    def signal_guard(self) -> Iterator[EmergencyStop]:
        """Install SIGINT/SIGTERM handlers that trigger this stop, restoring on exit."""
        if threading.current_thread() is not threading.main_thread():
            yield self
            return

        handled_signals: list[signal.Signals] = [signal.SIGINT]
        if hasattr(signal, "SIGTERM"):
            handled_signals.append(signal.SIGTERM)

        previous_handlers: dict[signal.Signals, Any] = {}

        def _handle_signal(signum: int, _frame: FrameType | None) -> None:
            try:
                sig_name = signal.Signals(signum).name
            except ValueError:
                sig_name = str(signum)
            self.trigger(f"Received OS signal {sig_name}")

        for sig in handled_signals:
            try:
                previous_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                continue

        try:
            yield self
        finally:
            for sig, prev in previous_handlers.items():
                try:
                    signal.signal(sig, prev)
                except (OSError, ValueError):
                    continue

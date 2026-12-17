"""Scope-enforced, rate-limited async HTTP client for SARABX.

Every outbound request and every HTTP redirect hop is validated against
``ScopeGuard`` and throttled through ``AsyncRateLimiter`` with immediate
``EmergencyStop`` support.
"""

from __future__ import annotations

import time
from types import TracebackType
from typing import Any
from urllib.parse import urljoin

import httpx
from pydantic import BaseModel, ConfigDict, Field

from sarabx.config.settings import RequestLimitsConfig
from sarabx.core.exceptions import NetworkError, ScopeViolationError
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.rate_limiter import AsyncRateLimiter
from sarabx.scanner.scope import ScopeGuard

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class HttpResponseData(BaseModel):
    """Normalized immutable representation of an HTTP response."""

    model_config = ConfigDict(frozen=True)

    url: str
    final_url: str
    method: str
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    content_type: str = ""
    text: str = ""
    elapsed_ms: float = 0.0
    redirect_chain: list[str] = Field(default_factory=list)


class SafeHttpClient:
    """Async HTTP client that enforces scope, rate limits, redirect safety, and emergency stop."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        rate_limiter: AsyncRateLimiter,
        limits: RequestLimitsConfig,
        *,
        emergency_stop: EmergencyStop | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._scope_guard = scope_guard
        self._rate_limiter = rate_limiter
        self._limits = limits
        self._emergency_stop = emergency_stop
        self._max_response_bytes = max_response_bytes
        self._client = httpx.AsyncClient(
            headers={"User-Agent": limits.user_agent},
            timeout=httpx.Timeout(limits.timeout_seconds),
            follow_redirects=False,
            transport=transport,
        )
        self._closed = False

    async def __aenter__(self) -> SafeHttpClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying ``httpx.AsyncClient``."""
        if not self._closed:
            self._closed = True
            await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponseData:
        """Execute a scope-checked, rate-limited HTTP request with safe redirect handling."""
        if self._emergency_stop is not None:
            self._emergency_stop.check()

        normalized_method = method.upper()
        current_url = url
        current_method = normalized_method
        current_params = params
        current_data = data
        redirect_chain: list[str] = []
        started = time.monotonic()

        for hop in range(self._limits.max_redirects + 1):
            if self._emergency_stop is not None:
                self._emergency_stop.check()

            # Mandatory pre-flight scope enforcement on initial URL and every redirect hop.
            self._scope_guard.assert_in_scope(current_url)

            async with self._rate_limiter.slot():
                try:
                    response = await self._client.request(
                        current_method,
                        current_url,
                        params=current_params,
                        data=current_data,
                        headers=headers,
                    )
                except httpx.HTTPError as exc:
                    raise NetworkError(
                        f"HTTP request failed for {current_method} {current_url}: {exc}"
                    ) from exc

            if response.status_code in REDIRECT_STATUS_CODES:
                location = response.headers.get("location")
                if not location:
                    break
                if hop >= self._limits.max_redirects:
                    raise NetworkError(
                        f"Maximum redirects ({self._limits.max_redirects}) exceeded for {url}"
                    )
                next_url = urljoin(current_url, location.strip())
                # Verify redirect target stays strictly in scope before following.
                self._scope_guard.assert_in_scope(next_url)
                redirect_chain.append(current_url)
                current_url = next_url
                # Standard HTTP semantics: 303 (and 301/302 for POST) switch to GET.
                if response.status_code == 303 or (
                    response.status_code in {301, 302} and current_method == "POST"
                ):
                    current_method = "GET"
                    current_data = None
                current_params = None
                continue

            raw_bytes = response.content[: self._max_response_bytes]
            encoding = response.encoding or "utf-8"
            body_text = raw_bytes.decode(encoding, errors="replace")
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            resp_headers: dict[str, str] = {
                str(k).lower(): str(v) for k, v in response.headers.items()
            }

            return HttpResponseData(
                url=url,
                final_url=str(response.url),
                method=normalized_method,
                status_code=response.status_code,
                headers=resp_headers,
                content_type=resp_headers.get("content-type", ""),
                text=body_text,
                elapsed_ms=elapsed_ms,
                redirect_chain=redirect_chain,
            )

        raise ScopeViolationError(f"Unable to complete request for {url}.")

    async def get(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponseData:
        """Execute a scoped, rate-limited HTTP GET request."""
        return await self.request("GET", url, params=params, headers=headers)

    async def post(
        self,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponseData:
        """Execute a scoped, rate-limited HTTP POST request."""
        return await self.request("POST", url, data=data, headers=headers)

    @property
    def rate_limiter(self) -> AsyncRateLimiter:
        """Expose the underlying rate limiter for telemetry."""
        return self._rate_limiter

    def _debug_info(self) -> dict[str, Any]:
        return {"closed": self._closed, "stats": self._rate_limiter.stats().model_dump()}

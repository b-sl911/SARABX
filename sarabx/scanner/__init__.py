"""Scan orchestration safety primitives for SARABX (V1.1+).

Provides strict scope enforcement, emergency stop coordination, and
conservative async rate limiting shared across discovery and analysis engines.
"""

from __future__ import annotations

from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import HttpResponseData, SafeHttpClient
from sarabx.scanner.rate_limiter import AsyncRateLimiter, RateLimitStats
from sarabx.scanner.scope import (
    ALLOWED_SCHEMES,
    LAB_HOST_SUFFIXES,
    ScopeDecision,
    ScopeGuard,
    is_lab_host,
    normalize_and_validate_domain,
)

__all__ = [
    "ALLOWED_SCHEMES",
    "LAB_HOST_SUFFIXES",
    "AsyncRateLimiter",
    "EmergencyStop",
    "HttpResponseData",
    "RateLimitStats",
    "SafeHttpClient",
    "ScopeDecision",
    "ScopeGuard",
    "is_lab_host",
    "normalize_and_validate_domain",
]

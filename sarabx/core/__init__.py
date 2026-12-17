"""Core foundation components for SARABX."""

from __future__ import annotations

from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    EmergencyStopError,
    NetworkError,
    RateLimitError,
    SarabxError,
    ScopeViolationError,
    StorageError,
)
from sarabx.core.logging import configure_logging, get_logger
from sarabx.core.models import (
    EndpointRecord,
    FindingRecord,
    ScanSession,
    ScanType,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)

__all__ = [
    "AuthorizationError",
    "ConfigurationError",
    "DatabaseManager",
    "EmergencyStopError",
    "EndpointRecord",
    "FindingRecord",
    "NetworkError",
    "RateLimitError",
    "SarabxError",
    "ScanSession",
    "ScanType",
    "ScopeViolationError",
    "Severity",
    "StorageError",
    "VerificationStatus",
    "VulnerabilityType",
    "configure_logging",
    "get_logger",
]

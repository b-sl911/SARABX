"""Structured exception hierarchy for SARABX."""

from __future__ import annotations


class SarabxError(Exception):
    """Base exception for all SARABX errors."""

    exit_code: int = 1


class ConfigurationError(SarabxError):
    """Raised when configuration is missing, invalid, or cannot be loaded."""

    exit_code: int = 2


class AuthorizationError(SarabxError):
    """Raised when explicit scan authorization has not been granted."""

    exit_code: int = 3


class ScopeViolationError(SarabxError):
    """Raised when a target or discovered URL falls outside the authorized scope."""

    exit_code: int = 4


class RateLimitError(SarabxError):
    """Raised when configured request limits or rate caps are exceeded."""

    exit_code: int = 5


class EmergencyStopError(SarabxError):
    """Raised when an emergency stop signal halts an active operation."""

    exit_code: int = 130


class NetworkError(SarabxError):
    """Raised on unrecoverable HTTP or transport-level errors."""

    exit_code: int = 6


class StorageError(SarabxError):
    """Raised when SQLite or filesystem persistence fails."""

    exit_code: int = 7

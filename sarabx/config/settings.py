"""Pydantic-based configuration management for SARABX.

Enforces conservative safety defaults: explicit authorization required,
strict domain allowlisting, conservative request caps, rate limiting,
and optional local lab mode for isolated testing.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from sarabx.core.exceptions import ConfigurationError

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class ScopeConfig(BaseModel):
    """Authorization and strict domain allowlist settings."""

    authorized: bool = Field(
        default=False,
        description="Explicit confirmation that scanning the configured scope is authorized.",
    )
    allowed_domains: list[str] = Field(
        default_factory=list,
        description="Strict allowlist of authorized hostnames or domains.",
    )
    allow_subdomains: bool = Field(
        default=False,
        description="Whether subdomains of allowlisted domains are in scope.",
    )
    lab_mode: bool = Field(
        default=False,
        description="Restricts targets to local loopback/lab hosts for isolated research.",
    )

    @field_validator("allowed_domains", mode="before")
    @classmethod
    def _normalize_domains(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            raw_items = [item.strip() for item in value.split(",")]
        elif isinstance(value, list):
            raw_items = [str(item).strip() for item in value]
        else:
            raise ValueError("allowed_domains must be a list of hostnames")
        normalized: list[str] = []
        for item in raw_items:
            cleaned = item.lower().rstrip(".")
            if cleaned and cleaned not in normalized:
                normalized.append(cleaned)
        return normalized


class RequestLimitsConfig(BaseModel):
    """Conservative HTTP transport, concurrency, and rate-limiting defaults."""

    max_requests: int = Field(default=200, ge=1, le=5000)
    requests_per_second: float = Field(default=2.0, gt=0.0, le=50.0)
    concurrency: int = Field(default=3, ge=1, le=20)
    timeout_seconds: float = Field(default=10.0, gt=0.5, le=120.0)
    max_redirects: int = Field(default=5, ge=0, le=15)
    user_agent: str = Field(default="SARABX/1.8 (Authorized Web Security Research)")


class StorageConfig(BaseModel):
    """Filesystem paths for SQLite state, reports, and structured logs."""

    database_path: Path = Field(default=Path("sarabx.db"))
    reports_dir: Path = Field(default=Path("reports"))
    log_file: Path | None = Field(default=None)


class SarabxSettings(BaseModel):
    """Root configuration model for SARABX."""

    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    limits: RequestLimitsConfig = Field(default_factory=RequestLimitsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    log_level: LogLevel = Field(default="INFO")
    show_banner: bool = Field(default=True)

    @classmethod
    def from_file(cls, path: Path) -> SarabxSettings:
        """Load and validate SARABX settings from a JSON configuration file."""
        if not path.exists():
            raise ConfigurationError(f"Configuration file not found: {path}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError(f"Unable to read configuration file {path}: {exc}") from exc
        try:
            return cls.model_validate(raw)
        except ValidationError as exc:
            raise ConfigurationError(f"Invalid configuration in {path}: {exc}") from exc

    @classmethod
    def from_env(cls) -> SarabxSettings:
        """Build settings with optional ``SARABX_*`` environment overrides."""
        config_path_env = os.getenv("SARABX_CONFIG")
        base = cls.from_file(Path(config_path_env)) if config_path_env else cls()

        data = base.model_dump()
        if env_level := os.getenv("SARABX_LOG_LEVEL"):
            data["log_level"] = env_level.upper()
        if env_db := os.getenv("SARABX_DB_PATH"):
            data["storage"]["database_path"] = Path(env_db)
        if env_reports := os.getenv("SARABX_REPORTS_DIR"):
            data["storage"]["reports_dir"] = Path(env_reports)
        if env_lab := os.getenv("SARABX_LAB_MODE"):
            data["scope"]["lab_mode"] = env_lab.lower() in {"1", "true", "yes"}
        if env_auth := os.getenv("SARABX_AUTHORIZED"):
            data["scope"]["authorized"] = env_auth.lower() in {"1", "true", "yes"}
        if env_subdomains := os.getenv("SARABX_ALLOW_SUBDOMAINS"):
            data["scope"]["allow_subdomains"] = env_subdomains.lower() in {"1", "true", "yes"}
        if env_domains := os.getenv("SARABX_ALLOWED_DOMAINS"):
            data["scope"]["allowed_domains"] = env_domains

        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise ConfigurationError(f"Invalid environment configuration: {exc}") from exc

    def save(self, path: Path) -> None:
        """Persist validated settings to a JSON file."""
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            raise ConfigurationError(f"Unable to write configuration file {path}: {exc}") from exc

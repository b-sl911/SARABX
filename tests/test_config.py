"""Automated tests for SARABX Pydantic configuration management."""

from __future__ import annotations

from pathlib import Path

import pytest

from sarabx.config import RequestLimitsConfig, SarabxSettings, ScopeConfig
from sarabx.core.exceptions import ConfigurationError


def test_default_settings_enforce_conservative_safety_defaults() -> None:
    settings = SarabxSettings()
    assert settings.scope.authorized is False
    assert settings.scope.allowed_domains == []
    assert settings.scope.allow_subdomains is False
    assert settings.scope.lab_mode is False
    assert settings.limits.max_requests == 200
    assert settings.limits.requests_per_second == 2.0
    assert settings.limits.concurrency == 3


def test_domain_normalization_and_deduplication() -> None:
    settings = SarabxSettings(
        scope=ScopeConfig(
            authorized=True,
            allowed_domains=[" Example.COM. ", "example.com", "LAB.LOCAL"],
        )
    )
    assert settings.scope.allowed_domains == ["example.com", "lab.local"]


def test_save_and_load_settings_file(tmp_path: Path) -> None:
    config_file = tmp_path / "sarabx.json"
    original = SarabxSettings(
        scope=ScopeConfig(
            authorized=True,
            allowed_domains=["127.0.0.1"],
            lab_mode=True,
        ),
        limits=RequestLimitsConfig(max_requests=50, requests_per_second=1.0),
        log_level="DEBUG",
    )
    original.save(config_file)

    loaded = SarabxSettings.from_file(config_file)
    assert loaded == original


def test_missing_config_file_raises_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="not found"):
        SarabxSettings.from_file(tmp_path / "missing.json")


def test_invalid_json_raises_configuration_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{invalid json", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Unable to read"):
        SarabxSettings.from_file(bad_file)


def test_env_overrides(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SARABX_LOG_LEVEL", "WARNING")
    monkeypatch.setenv("SARABX_LAB_MODE", "true")
    monkeypatch.setenv("SARABX_ALLOWED_DOMAINS", "localhost, 127.0.0.1")
    monkeypatch.setenv("SARABX_DB_PATH", str(tmp_path / "custom.db"))

    settings = SarabxSettings.from_env()
    assert settings.log_level == "WARNING"
    assert settings.scope.lab_mode is True
    assert settings.scope.allowed_domains == ["localhost", "127.0.0.1"]
    assert settings.storage.database_path == tmp_path / "custom.db"

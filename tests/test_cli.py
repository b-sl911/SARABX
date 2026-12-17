"""Automated tests for the SARABX Typer CLI (V1.0)."""

from __future__ import annotations

from typer.testing import CliRunner

from sarabx import __focus__, __subtitle__, __title__, __version__
from sarabx.cli import app

runner = CliRunner()


def test_cli_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "SARABX" in result.output
    assert "version" in result.output
    assert "config-show" in result.output


def test_cli_version_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __title__ in result.output
    assert __version__ in result.output


def test_cli_version_subcommand_displays_banner_and_metadata() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __title__ in result.output
    assert __subtitle__ in result.output
    assert __focus__ in result.output
    assert __version__ in result.output


def test_cli_no_banner_suppresses_art() -> None:
    result = runner.invoke(app, ["--no-banner", "version"])
    assert result.exit_code == 0
    assert __version__ in result.output
    assert "/)" not in result.output


def test_cli_config_show_outputs_valid_json() -> None:
    result = runner.invoke(app, ["config-show"])
    assert result.exit_code == 0
    assert '"authorized": false' in result.output
    assert '"max_requests": 200' in result.output

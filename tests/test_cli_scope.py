"""Automated tests for SARABX V1.1 CLI scope management commands."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from sarabx.cli import app
from sarabx.config import SarabxSettings
from sarabx.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    ScopeViolationError,
)

runner = CliRunner()


def test_scope_init_show_and_config_show(tmp_path: Path) -> None:
    cfg = tmp_path / "lab.json"

    res_init = runner.invoke(
        app,
        [
            "scope",
            "init",
            "--output",
            str(cfg),
            "--domain",
            "127.0.0.1",
            "--domain",
            "localhost",
            "--lab-mode",
            "--max-requests",
            "75",
            "--rate",
            "1.5",
        ],
    )
    assert res_init.exit_code == 0, res_init.output
    assert cfg.exists()

    loaded = SarabxSettings.from_file(cfg)
    assert loaded.scope.authorized is False
    assert loaded.scope.lab_mode is True
    assert loaded.scope.allowed_domains == ["127.0.0.1", "localhost"]
    assert loaded.limits.max_requests == 75
    assert loaded.limits.requests_per_second == 1.5

    # Refuses overwrite without --force.
    res_dup = runner.invoke(app, ["scope", "init", "--output", str(cfg)])
    assert res_dup.exit_code == ConfigurationError.exit_code

    # Displays policy table via global --config option.
    res_show = runner.invoke(app, ["--config", str(cfg), "scope", "show"])
    assert res_show.exit_code == 0
    assert "127.0.0.1" in res_show.output
    assert "DENIED" in res_show.output

    # config-show respects --config.
    res_cfg = runner.invoke(app, ["--config", str(cfg), "config-show"])
    assert res_cfg.exit_code == 0
    assert '"max_requests": 75' in res_cfg.output


def test_scope_init_blocks_public_domain_in_lab_mode(tmp_path: Path) -> None:
    cfg = tmp_path / "bad_lab.json"
    res = runner.invoke(
        app,
        [
            "scope",
            "init",
            "--output",
            str(cfg),
            "--domain",
            "example.com",
            "--lab-mode",
        ],
    )
    assert res.exit_code == ScopeViolationError.exit_code
    assert not cfg.exists()


def test_scope_add_remove_authorize_revoke_and_check(tmp_path: Path) -> None:
    cfg = tmp_path / "scope.json"
    init_res = runner.invoke(
        app,
        ["scope", "init", "-o", str(cfg), "-d", "127.0.0.1", "--lab-mode"],
    )
    assert init_res.exit_code == 0

    # Adding a public domain fails in lab mode.
    add_bad = runner.invoke(app, ["scope", "add", "example.com", "-c", str(cfg)])
    assert add_bad.exit_code == ScopeViolationError.exit_code

    # Adding a lab domain succeeds.
    add_ok = runner.invoke(app, ["scope", "add", "dvwa.local", "-c", str(cfg)])
    assert add_ok.exit_code == 0
    assert "dvwa.local" in SarabxSettings.from_file(cfg).scope.allowed_domains

    # Check fails with AuthorizationError exit code before authorization.
    chk_unauth = runner.invoke(
        app, ["scope", "check", "http://127.0.0.1:8080/login", "-c", str(cfg)]
    )
    assert chk_unauth.exit_code == AuthorizationError.exit_code
    assert "UNAUTHORIZED" in chk_unauth.output

    # Authorize requires --confirm.
    auth_no_confirm = runner.invoke(app, ["scope", "authorize", "-c", str(cfg)])
    assert auth_no_confirm.exit_code == AuthorizationError.exit_code

    # Authorize with --confirm succeeds.
    auth_ok = runner.invoke(app, ["scope", "authorize", "--confirm", "-c", str(cfg)])
    assert auth_ok.exit_code == 0
    assert SarabxSettings.from_file(cfg).scope.authorized is True

    # Validate passes now.
    val_ok = runner.invoke(app, ["scope", "validate", "-c", str(cfg)])
    assert val_ok.exit_code == 0

    # Check in-scope URL succeeds.
    chk_ok = runner.invoke(
        app, ["scope", "check", "http://127.0.0.1:8080/login", "-c", str(cfg)]
    )
    assert chk_ok.exit_code == 0
    assert "IN SCOPE" in chk_ok.output

    # Check out-of-scope URL returns ScopeViolationError exit code.
    chk_out = runner.invoke(app, ["scope", "check", "https://example.com/", "-c", str(cfg)])
    assert chk_out.exit_code == ScopeViolationError.exit_code
    assert "OUT OF SCOPE" in chk_out.output

    # Remove domain works.
    rem_ok = runner.invoke(app, ["scope", "remove", "dvwa.local", "-c", str(cfg)])
    assert rem_ok.exit_code == 0
    assert "dvwa.local" not in SarabxSettings.from_file(cfg).scope.allowed_domains

    # Revoke authorization disables scanning again.
    rev_ok = runner.invoke(app, ["scope", "revoke", "-c", str(cfg)])
    assert rev_ok.exit_code == 0
    assert SarabxSettings.from_file(cfg).scope.authorized is False

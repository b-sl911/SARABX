"""Typer CLI application for SARABX (V1.6 — Reporting)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from sarabx import __brand__, __focus__, __subtitle__, __title__, __version__
from sarabx.branding import create_console, render_banner
from sarabx.cli.audit_cmd import audit_command
from sarabx.cli.discover_cmd import discover_command
from sarabx.cli.findings_cmd import findings_app
from sarabx.cli.report_cmd import report_command
from sarabx.cli.scope_cmd import scope_app
from sarabx.cli.sqli_cmd import audit_sqli_command
from sarabx.cli.xss_cmd import audit_xss_command
from sarabx.config import SarabxSettings
from sarabx.core.exceptions import SarabxError

app = typer.Typer(
    name="sarabx",
    help=(
        "SARABX — Specialized Web Security Research Scanner for authorized "
        "XSS and SQL Injection analysis."
    ),
    no_args_is_help=False,
    add_completion=False,
    rich_markup_mode="rich",
)

app.add_typer(scope_app, name="scope")
app.add_typer(findings_app, name="findings")
app.command("audit")(audit_command)
app.command("discover")(discover_command)
app.command("audit-xss")(audit_xss_command)
app.command("audit-sqli")(audit_sqli_command)
app.command("report")(report_command)


def _version_callback(value: bool) -> None:
    if value:
        console = create_console()
        console.print(f"{__title__} {__version__} ({__brand__} | {__focus__})")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            callback=_version_callback,
            is_eager=True,
            help="Show SARABX version information and exit.",
        ),
    ] = False,
    no_banner: Annotated[
        bool,
        typer.Option(
            "--no-banner",
            help="Suppress the SARABX ASCII banner output.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to a SARABX JSON configuration file.",
        ),
    ] = None,
) -> None:
    """SARABX command-line interface."""
    ctx.ensure_object(dict)
    ctx.obj["no_banner"] = no_banner
    ctx.obj["config_path"] = config

    if ctx.invoked_subcommand is None:
        console = create_console()
        if not no_banner:
            render_banner(console=console)
        console.print(
            "[sarab.muted]Run 'sarabx --help' to inspect available commands and options.[/]"
        )


@app.command("version")
def version_command(ctx: typer.Context) -> None:
    """Display SARABX version, branding, and build metadata."""
    console = create_console()
    no_banner = bool((ctx.obj or {}).get("no_banner", False))
    if not no_banner:
        render_banner(console=console)

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="sarab.version")
    table.add_column("Value", style="sarab.subtitle")
    table.add_row("Project", __title__)
    table.add_row("Brand", __brand__)
    table.add_row("Category", __subtitle__)
    table.add_row("Focus", __focus__)
    table.add_row("Version", __version__)
    console.print(table)


@app.command("config-show")
def config_show_command(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Display the active SARABX configuration (file or defaults plus environment overrides)."""
    console = create_console()
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_path = config or obj.get("config_path")
    try:
        settings = (
            SarabxSettings.from_file(target_path)
            if isinstance(target_path, Path)
            else SarabxSettings.from_env()
        )
    except SarabxError as exc:
        err_console = create_console(stderr=True)
        err_console.print(f"[sarab.error] ERROR [/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    console.print_json(settings.model_dump_json(indent=2))

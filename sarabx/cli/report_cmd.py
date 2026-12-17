"""Typer CLI command for generating multi-format reports (`sarabx report`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from sarabx.analyzer.repository import FindingsRepository
from sarabx.branding import create_console
from sarabx.config import SarabxSettings
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import ConfigurationError, SarabxError, StorageError
from sarabx.reporting.exporter import ReportExporter
from sarabx.reporting.models import ReportFormat


def report_command(
    ctx: typer.Context,
    scan_id: Annotated[
        str | None,
        typer.Argument(help="Scan ID to export (defaults to the most recent scan)."),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Report format: json | markdown | html | pdf | all.",
        ),
    ] = "all",
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            "-o",
            help=(
                "Directory to write generated report files "
                "(defaults to settings.storage.reports_dir)."
            ),
        ),
    ] = None,
    raw: Annotated[
        bool,
        typer.Option("--raw", help="Include raw findings without deduplication."),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Export JSON, Markdown, HTML, and/or PDF reports for a stored scan session."""
    console = create_console()
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_cfg = config or obj.get("config_path")

    fmt_lower = fmt.strip().lower()
    format_map: dict[str, list[ReportFormat]] = {
        "json": [ReportFormat.JSON],
        "md": [ReportFormat.MARKDOWN],
        "markdown": [ReportFormat.MARKDOWN],
        "html": [ReportFormat.HTML],
        "pdf": [ReportFormat.PDF],
        "all": [
            ReportFormat.JSON,
            ReportFormat.MARKDOWN,
            ReportFormat.HTML,
            ReportFormat.PDF,
        ],
    }

    try:
        selected_formats = format_map.get(fmt_lower)
        if selected_formats is None:
            raise ConfigurationError(
                f"Unsupported report format {fmt!r}. Choose: json, markdown, html, pdf, or all."
            )

        settings = (
            SarabxSettings.from_file(target_cfg)
            if isinstance(target_cfg, Path)
            else SarabxSettings.from_env()
        )
        repo = FindingsRepository(DatabaseManager(settings.storage.database_path))

        target_scan_id = scan_id
        if target_scan_id is None:
            latest = repo.get_latest_scan()
            if latest is None:
                raise StorageError("No scan sessions found in the database.")
            target_scan_id = latest.scan_id

        bundle = ReportExporter.build_bundle(repo, target_scan_id, deduplicate=not raw)
        dest_dir = output_dir or settings.storage.reports_dir
        written = ReportExporter.export(bundle, output_dir=dest_dir, formats=selected_formats)
    except SarabxError as exc:
        err_console = create_console(stderr=True)
        err_console.print(f"[sarab.error] ERROR [/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    table = Table(
        title=f"[sarab.title]Generated Reports ({target_scan_id})[/]",
        border_style="sarab.border",
        header_style="sarab.version",
    )
    table.add_column("Format", style="sarab.title", no_wrap=True)
    table.add_column("Path", style="sarab.subtitle")
    table.add_column("Size", style="sarab.version", justify="right")

    for report_fmt, path in written.items():
        table.add_row(report_fmt.value.upper(), str(path), f"{path.stat().st_size} B")

    console.print(table)

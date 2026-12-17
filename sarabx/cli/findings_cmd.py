"""Typer CLI subcommands for inspecting and verifying stored findings (`sarabx findings`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.panel import Panel
from rich.table import Table

from sarabx.analyzer.repository import FindingsRepository
from sarabx.branding import create_console
from sarabx.config import SarabxSettings
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import ConfigurationError, SarabxError, StorageError
from sarabx.core.models import Severity, VerificationStatus, VulnerabilityType

findings_app = typer.Typer(
    name="findings",
    help="Inspect recorded scan sessions, correlated findings, evidence, and verification states.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


def _exit_with_error(exc: SarabxError) -> NoReturn:
    console = create_console(stderr=True)
    console.print(f"[sarab.error] ERROR [/] {exc}")
    raise typer.Exit(code=exc.exit_code)


def _load_repository(ctx: typer.Context, config: Path | None) -> FindingsRepository:
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_cfg = config or obj.get("config_path")
    settings = (
        SarabxSettings.from_file(target_cfg)
        if isinstance(target_cfg, Path)
        else SarabxSettings.from_env()
    )
    return FindingsRepository(DatabaseManager(settings.storage.database_path))


@findings_app.command("scans")
def findings_scans_command(
    ctx: typer.Context,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", min=1, max=200, help="Maximum scan sessions to list."),
    ] = 20,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """List recorded SARABX scan sessions stored in SQLite."""
    console = create_console()
    try:
        repo = _load_repository(ctx, config)
        scans = repo.list_scans(limit=limit)
    except SarabxError as exc:
        _exit_with_error(exc)

    if not scans:
        console.print("[sarab.muted]No scan sessions found in the database.[/]")
        return

    table = Table(
        title="[sarab.title]Recorded Scan Sessions[/]",
        border_style="sarab.border",
        header_style="sarab.version",
    )
    table.add_column("Scan ID", style="sarab.title", no_wrap=True)
    table.add_column("Type", style="sarab.focus", no_wrap=True)
    table.add_column("Target", style="sarab.subtitle")
    table.add_column("Status", style="sarab.version")
    table.add_column("Started (UTC)", style="sarab.muted")

    for s in scans:
        table.add_row(
            s.scan_id,
            s.scan_type.value,
            s.target_url,
            s.status,
            s.started_at.strftime("%Y-%m-%d %H:%M:%S"),
        )

    console.print(table)


@findings_app.command("list")
def findings_list_command(
    ctx: typer.Context,
    scan_id: Annotated[
        str | None,
        typer.Argument(help="Scan ID to inspect (defaults to the most recent scan)."),
    ] = None,
    min_confidence: Annotated[
        float,
        typer.Option("--min-confidence", min=0.0, max=1.0, help="Minimum confidence threshold."),
    ] = 0.0,
    min_severity: Annotated[
        Severity | None,
        typer.Option(
            "--min-severity",
            help="Minimum severity filter (Info/Low/Medium/High/Critical).",
        ),
    ] = None,
    vuln_type: Annotated[
        VulnerabilityType | None,
        typer.Option("--type", help="Filter by vulnerability type (XSS or SQLi)."),
    ] = None,
    raw: Annotated[
        bool,
        typer.Option("--raw", help="Disable finding deduplication."),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """List correlated findings and summary statistics for a scan session."""
    console = create_console()
    try:
        repo = _load_repository(ctx, config)
        target_scan_id = scan_id
        if target_scan_id is None:
            latest = repo.get_latest_scan()
            if latest is None:
                raise StorageError("No scan sessions found in the database.")
            target_scan_id = latest.scan_id

        findings = repo.get_scan_findings(
            target_scan_id,
            deduplicate=not raw,
            min_confidence=min_confidence,
            min_severity=min_severity,
            vulnerability_type=vuln_type,
        )
        summary = repo.get_scan_summary(target_scan_id, deduplicate=not raw)
    except SarabxError as exc:
        _exit_with_error(exc)

    summary_table = Table(show_header=False, box=None, padding=(0, 2))
    summary_table.add_column("Field", style="sarab.version")
    summary_table.add_column("Value", style="sarab.subtitle")
    summary_table.add_row("Scan ID", target_scan_id)
    summary_table.add_row("Total Findings", str(summary.total_findings))
    summary_table.add_row(
        "Highest Severity",
        summary.highest_severity.value if summary.highest_severity else "None",
    )
    summary_table.add_row("Average Confidence", f"{summary.average_confidence:.2f}")
    console.print(
        Panel(
            summary_table,
            title="[sarab.title]Findings Summary[/]",
            border_style="sarab.border",
        )
    )

    if not findings:
        console.print("[sarab.muted]No findings match the requested filters.[/]")
        return

    table = Table(
        title="[sarab.title]Correlated Findings[/]",
        border_style="sarab.border",
        header_style="sarab.version",
    )
    table.add_column("Finding ID", style="sarab.title", no_wrap=True)
    table.add_column("Type", style="sarab.focus", no_wrap=True)
    table.add_column("Severity", style="sarab.title", no_wrap=True)
    table.add_column("Conf", style="sarab.version", justify="right")
    table.add_column("Affected URL", style="sarab.subtitle", overflow="fold")
    table.add_column("Indicator", style="sarab.focus")
    table.add_column("Status", style="sarab.muted")

    for f in findings:
        url_cell = (
            f"[link={f.affected_url}]{f.affected_url}[/link]"
            if f.affected_url.startswith(("http://", "https://"))
            else f.affected_url
        )
        table.add_row(
            f.finding_id,
            f.vulnerability_type.value,
            f.severity.value,
            f"{f.confidence_score:.2f}",
            url_cell,
            f.parameter,
            f.verification_status.value,
        )

    console.print(table)


@findings_app.command("show")
def findings_show_command(
    ctx: typer.Context,
    finding_id: Annotated[str, typer.Argument(help="Finding ID (e.g. SARABX-1A2B3C4D).")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Display full evidence, metadata, and remediation for a single finding."""
    console = create_console()
    try:
        repo = _load_repository(ctx, config)
        finding = repo.get_finding(finding_id)
        if finding is None:
            raise StorageError(f"Finding not found: {finding_id}")
    except SarabxError as exc:
        _exit_with_error(exc)

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="sarab.version")
    table.add_column("Value", style="sarab.subtitle")
    table.add_row("Finding ID", finding.finding_id)
    table.add_row("Scan ID", finding.scan_id)
    table.add_row("Type", finding.vulnerability_type.value)
    table.add_row("Severity", finding.severity.value)
    table.add_row("Confidence", f"{finding.confidence_score:.2f}")
    table.add_row("Verification", finding.verification_status.value)
    table.add_row("URL", finding.affected_url)
    table.add_row("Endpoint", f"{finding.http_method} {finding.endpoint}")
    table.add_row("Parameter", finding.parameter)
    table.add_row("Technique", finding.detection_technique)
    table.add_row("Evidence", finding.evidence)
    table.add_row("Remediation", finding.remediation)

    console.print(
        Panel(
            table,
            title=f"[sarab.title]Finding Details ({finding.finding_id})[/]",
            border_style="sarab.border",
        )
    )


@findings_app.command("verify")
def findings_verify_command(
    ctx: typer.Context,
    finding_id: Annotated[str, typer.Argument(help="Finding ID to update.")],
    status: Annotated[
        str,
        typer.Option(
            "--status",
            "-s",
            help="New status: potential | verified | inconclusive.",
        ),
    ],
    note: Annotated[
        str | None,
        typer.Option("--note", "-n", help="Optional researcher verification note."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Update the verification status of a finding after manual/lab review."""
    console = create_console()
    status_map: dict[str, VerificationStatus] = {
        "potential": VerificationStatus.POTENTIAL,
        "verified": VerificationStatus.VERIFIED_CONTROLLED,
        "verified in controlled testing": VerificationStatus.VERIFIED_CONTROLLED,
        "inconclusive": VerificationStatus.INCONCLUSIVE,
    }
    try:
        resolved = status_map.get(status.strip().lower())
        if resolved is None:
            raise ConfigurationError(
                f"Invalid status {status!r}. Choose: potential, verified, or inconclusive."
            )
        repo = _load_repository(ctx, config)
        updated = repo.update_verification_status(finding_id, resolved, note=note)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(
        f"[sarab.title]Updated {updated.finding_id}[/] -> "
        f"[sarab.subtitle]{updated.verification_status.value}[/]"
    )

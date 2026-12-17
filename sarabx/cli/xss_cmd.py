"""Typer CLI command for passive/static XSS auditing (`sarabx audit-xss`)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx
import typer
from rich.panel import Panel
from rich.table import Table

from sarabx.branding import create_console
from sarabx.config import SarabxSettings
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import ConfigurationError, SarabxError
from sarabx.core.models import ScanSession, ScanType
from sarabx.discovery.crawler import DiscoveryConfig, EndpointDiscoveryEngine
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import SafeHttpClient
from sarabx.scanner.rate_limiter import AsyncRateLimiter
from sarabx.scanner.scope import ScopeGuard
from sarabx.xss.auditor import PassiveXssAuditor, PassiveXssConfig, PassiveXssResult


async def run_passive_xss_workflow(
    url: str,
    settings: SarabxSettings,
    discovery_config: DiscoveryConfig,
    xss_config: PassiveXssConfig,
    *,
    emergency_stop: EmergencyStop,
    transport: httpx.AsyncBaseTransport | None = None,
) -> PassiveXssResult:
    """Discover in-scope GET pages and run passive DOM sink + header auditing."""
    scope_guard = ScopeGuard(settings.scope)
    scope_guard.validate_policy()
    scope_guard.assert_in_scope(url)

    rate_limiter = AsyncRateLimiter(settings.limits, emergency_stop=emergency_stop)
    async with SafeHttpClient(
        scope_guard,
        rate_limiter,
        settings.limits,
        emergency_stop=emergency_stop,
        transport=transport,
    ) as client:
        discovery = EndpointDiscoveryEngine(
            client,
            scope_guard,
            config=discovery_config,
            emergency_stop=emergency_stop,
        )
        disc_result = await discovery.discover(url)
        auditor = PassiveXssAuditor(xss_config)
        return await auditor.audit_endpoints(
            client,
            scope_guard,
            disc_result.endpoints,
            scan_id=disc_result.scan_id,
            emergency_stop=emergency_stop,
        )


def _render_xss_result(result: PassiveXssResult, target_label: str) -> None:
    console = create_console()

    summary = Table(show_header=False, box=None, padding=(0, 2))
    summary.add_column("Field", style="sarab.version")
    summary.add_column("Value", style="sarab.subtitle")
    summary.add_row("Scan ID", result.scan_id)
    summary.add_row("Target", target_label)
    summary.add_row("Targets Audited", str(result.targets_audited))
    summary.add_row("Findings", str(len(result.findings)))
    summary.add_row("Status", result.stopped_reason or "completed")

    console.print(
        Panel(
            summary,
            title="[sarab.title]Passive XSS Audit Summary[/]",
            border_style="sarab.border",
        )
    )

    if not result.findings:
        console.print("[sarab.muted]No passive XSS or header issues detected.[/]")
        return

    table = Table(
        title="[sarab.title]Passive XSS Findings[/]",
        border_style="sarab.border",
        header_style="sarab.version",
    )
    table.add_column("Severity", style="sarab.title", no_wrap=True)
    table.add_column("Affected URL", style="sarab.subtitle", overflow="fold")
    table.add_column("Indicator", style="sarab.focus")
    table.add_column("Status", style="sarab.version")

    for finding in result.findings:
        url_cell = (
            f"[link={finding.affected_url}]{finding.affected_url}[/link]"
            if finding.affected_url.startswith(("http://", "https://"))
            else finding.affected_url
        )
        table.add_row(
            finding.severity.value,
            url_cell,
            finding.parameter,
            finding.verification_status.value,
        )

    console.print(table)


def audit_xss_command(
    ctx: typer.Context,
    url: Annotated[
        str | None,
        typer.Argument(help="Authorized in-scope URL for passive XSS & header audit."),
    ] = None,
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="Local HTML/template file to audit statically offline."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=0, max=5, help="Maximum discovery depth for URL mode."),
    ] = 1,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, max=500, help="Maximum pages to fetch for URL mode."),
    ] = 25,
    save_db: Annotated[
        bool,
        typer.Option("--save-db/--no-save-db", help="Persist findings to the SQLite database."),
    ] = True,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Optional path to export audit results as JSON."),
    ] = None,
) -> None:
    """Run strictly passive/static XSS DOM-sink and security-header auditing."""
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_cfg = config or obj.get("config_path")

    try:
        if file is None and url is None:
            raise ConfigurationError("Provide either a target URL or --file <path> to audit.")
        if file is not None and url is not None:
            raise ConfigurationError("Specify either a target URL or --file, not both.")

        settings = (
            SarabxSettings.from_file(target_cfg)
            if isinstance(target_cfg, Path)
            else SarabxSettings.from_env()
        )
        xss_cfg = PassiveXssConfig()

        if file is not None:
            if not file.exists():
                raise ConfigurationError(f"Input file not found: {file}")
            auditor = PassiveXssAuditor(xss_cfg)
            result = auditor.audit_file(file)
            target_label = str(file)
        else:
            assert url is not None
            disc_cfg = DiscoveryConfig(
                max_depth=max_depth,
                max_pages=max_pages,
                include_robots_txt=False,
            )
            stop = EmergencyStop()
            with stop.signal_guard():
                result = asyncio.run(
                    run_passive_xss_workflow(
                        url,
                        settings,
                        disc_cfg,
                        xss_cfg,
                        emergency_stop=stop,
                    )
                )
            target_label = url

        if save_db:
            db = DatabaseManager(settings.storage.database_path)
            db.initialize()
            session = ScanSession(
                scan_id=result.scan_id,
                target_url=target_label,
                scan_type=ScanType.XSS,
                allowed_domains=list(settings.scope.allowed_domains),
                lab_mode=settings.scope.lab_mode,
                completed_at=datetime.now(UTC),
                status=result.stopped_reason or "completed",
            )
            db.save_scan(session)
            db.save_findings(result.findings)

        if json_out is not None:
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    except SarabxError as exc:
        err_console = create_console(stderr=True)
        err_console.print(f"[sarab.error] ERROR [/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    _render_xss_result(result, target_label)

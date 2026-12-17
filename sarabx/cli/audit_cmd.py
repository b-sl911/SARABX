"""Unified passive audit CLI command (`sarabx audit <url>`).

Runs in-scope endpoint discovery, passive XSS DOM/header auditing, and passive
SQLi error-fingerprint auditing under a single ``ScanSession`` ID, printing
clickable affected URLs and optionally generating reports immediately.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx
import typer
from pydantic import BaseModel, ConfigDict, Field
from rich.panel import Panel
from rich.table import Table

from sarabx.analyzer.correlator import FindingsCorrelator
from sarabx.analyzer.repository import FindingsRepository
from sarabx.branding import create_console
from sarabx.config import SarabxSettings
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import SarabxError
from sarabx.core.models import EndpointRecord, FindingRecord, ScanSession, ScanType
from sarabx.discovery.crawler import DiscoveryConfig, EndpointDiscoveryEngine
from sarabx.reporting.exporter import ReportExporter
from sarabx.reporting.models import ReportFormat
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import SafeHttpClient
from sarabx.scanner.rate_limiter import AsyncRateLimiter
from sarabx.scanner.scope import ScopeGuard
from sarabx.sqli.auditor import PassiveSqliAuditor
from sarabx.xss.auditor import PassiveXssAuditor, PassiveXssConfig


class UnifiedAuditResult(BaseModel):
    """Combined output of discovery + passive XSS + passive SQLi under one scan ID."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    target_url: str
    pages_crawled: int
    endpoints: list[EndpointRecord] = Field(default_factory=list)
    findings: list[FindingRecord] = Field(default_factory=list)
    stopped_reason: str | None = None


async def run_unified_audit_workflow(
    url: str,
    settings: SarabxSettings,
    discovery_config: DiscoveryConfig,
    *,
    emergency_stop: EmergencyStop,
    transport: httpx.AsyncBaseTransport | None = None,
) -> UnifiedAuditResult:
    """Execute discovery, passive XSS audit, and passive SQLi audit under one scan ID."""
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

        xss_result = await PassiveXssAuditor(PassiveXssConfig()).audit_endpoints(
            client,
            scope_guard,
            disc_result.endpoints,
            scan_id=disc_result.scan_id,
            emergency_stop=emergency_stop,
        )
        sqli_result = await PassiveSqliAuditor().audit_endpoints(
            client,
            scope_guard,
            disc_result.endpoints,
            scan_id=disc_result.scan_id,
            emergency_stop=emergency_stop,
        )

    correlated = FindingsCorrelator().deduplicate([*xss_result.findings, *sqli_result.findings])
    stopped = sqli_result.stopped_reason or xss_result.stopped_reason or disc_result.stopped_reason

    return UnifiedAuditResult(
        scan_id=disc_result.scan_id,
        target_url=disc_result.target_url,
        pages_crawled=disc_result.pages_crawled,
        endpoints=disc_result.endpoints,
        findings=correlated,
        stopped_reason=stopped,
    )


def audit_command(
    ctx: typer.Context,
    url: Annotated[str, typer.Argument(help="Authorized in-scope URL to audit.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=0, max=5, help="Maximum discovery depth."),
    ] = 2,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, max=500, help="Maximum pages to crawl."),
    ] = 30,
    report_dir: Annotated[
        Path | None,
        typer.Option(
            "--report-dir",
            "-o",
            help="If set, immediately export JSON/MD/HTML/PDF reports to this directory.",
        ),
    ] = None,
) -> None:
    """Run unified discovery + passive XSS + passive SQLi audit under one Scan ID."""
    console = create_console()
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_cfg = config or obj.get("config_path")

    try:
        settings = (
            SarabxSettings.from_file(target_cfg)
            if isinstance(target_cfg, Path)
            else SarabxSettings.from_env()
        )
        disc_cfg = DiscoveryConfig(
            max_depth=max_depth,
            max_pages=max_pages,
            include_robots_txt=True,
        )
        stop = EmergencyStop()
        with stop.signal_guard():
            result = asyncio.run(
                run_unified_audit_workflow(
                    url,
                    settings,
                    disc_cfg,
                    emergency_stop=stop,
                )
            )

        db = DatabaseManager(settings.storage.database_path)
        db.initialize()
        db.save_scan(
            ScanSession(
                scan_id=result.scan_id,
                target_url=result.target_url,
                scan_type=ScanType.ALL,
                allowed_domains=list(settings.scope.allowed_domains),
                lab_mode=settings.scope.lab_mode,
                completed_at=datetime.now(UTC),
                status=result.stopped_reason or "completed",
            )
        )
        db.save_endpoints(result.endpoints)
        db.save_findings(result.findings)

        written_reports: dict[ReportFormat, Path] = {}
        if report_dir is not None:
            repo = FindingsRepository(db)
            bundle = ReportExporter.build_bundle(repo, result.scan_id)
            written_reports = ReportExporter.export(
                bundle,
                output_dir=report_dir,
                formats=[
                    ReportFormat.JSON,
                    ReportFormat.MARKDOWN,
                    ReportFormat.HTML,
                    ReportFormat.PDF,
                ],
            )
    except SarabxError as exc:
        err_console = create_console(stderr=True)
        err_console.print(f"[sarab.error] ERROR [/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    summary = Table(show_header=False, box=None, padding=(0, 2))
    summary.add_column("Field", style="sarab.version")
    summary.add_column("Value", style="sarab.subtitle")
    summary.add_row("Scan ID", result.scan_id)
    summary.add_row("Target URL", result.target_url)
    summary.add_row("Pages Crawled", str(result.pages_crawled))
    summary.add_row("Endpoints Found", str(len(result.endpoints)))
    summary.add_row("Findings", str(len(result.findings)))
    summary.add_row("Status", result.stopped_reason or "completed")
    console.print(
        Panel(
            summary,
            title="[sarab.title]Unified SARABX Audit Summary[/]",
            border_style="sarab.border",
        )
    )

    if result.endpoints:
        ep_table = Table(
            title="[sarab.title]Discovered Endpoints & Input Parameters[/]",
            border_style="sarab.border",
            header_style="sarab.version",
        )
        ep_table.add_column("Method", style="sarab.title", no_wrap=True)
        ep_table.add_column("URL", style="sarab.subtitle", overflow="fold")
        ep_table.add_column("Parameters", style="sarab.focus")
        ep_table.add_column("Status", style="sarab.version", justify="right")

        for ep in result.endpoints:
            ep_url_cell = (
                f"[link={ep.url}]{ep.url}[/link]"
                if ep.url.startswith(("http://", "https://"))
                else ep.url
            )
            params_str = ", ".join(ep.parameters) if ep.parameters else "-"
            status_str = str(ep.status_code) if ep.status_code is not None else "-"
            ep_table.add_row(ep.method, ep_url_cell, params_str, status_str)
        console.print(ep_table)

    if result.findings:
        table = Table(
            title="[sarab.title]Correlated Findings (Clickable URLs)[/]",
            border_style="sarab.border",
            header_style="sarab.version",
        )
        table.add_column("ID", style="sarab.title", no_wrap=True)
        table.add_column("Type", style="sarab.focus", no_wrap=True)
        table.add_column("Severity", style="sarab.title", no_wrap=True)
        table.add_column("Affected URL", style="sarab.subtitle", overflow="fold")
        table.add_column("Indicator", style="sarab.focus")
        table.add_column("Status", style="sarab.muted")

        for f in result.findings:
            url_cell = (
                f"[link={f.affected_url}]{f.affected_url}[/link]"
                if f.affected_url.startswith(("http://", "https://"))
                else f.affected_url
            )
            table.add_row(
                f.finding_id,
                f.vulnerability_type.value,
                f.severity.value,
                url_cell,
                f.parameter,
                f.verification_status.value,
            )
        console.print(table)
    else:
        console.print("[sarab.muted]No passive XSS or SQLi findings detected.[/]")

    if written_reports:
        console.print(
            f"[sarab.title]Reports exported to[/] [sarab.subtitle]{report_dir}[/] "
            f"[sarab.muted]({len(written_reports)} formats)[/]"
        )

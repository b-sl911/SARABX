"""Typer CLI command for in-scope endpoint discovery (`sarabx discover`)."""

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
from sarabx.core.exceptions import SarabxError
from sarabx.core.models import ScanSession, ScanType
from sarabx.discovery.crawler import (
    DiscoveryConfig,
    DiscoveryResult,
    EndpointDiscoveryEngine,
)
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import SafeHttpClient
from sarabx.scanner.rate_limiter import AsyncRateLimiter
from sarabx.scanner.scope import ScopeGuard


async def run_discovery_workflow(
    url: str,
    settings: SarabxSettings,
    discovery_config: DiscoveryConfig,
    *,
    emergency_stop: EmergencyStop,
    transport: httpx.AsyncBaseTransport | None = None,
) -> DiscoveryResult:
    """Execute the async endpoint discovery workflow with full safety guards."""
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
        engine = EndpointDiscoveryEngine(
            client,
            scope_guard,
            config=discovery_config,
            emergency_stop=emergency_stop,
        )
        return await engine.discover(url)


def _render_discovery_output(result: DiscoveryResult, saved_to_db: Path | None) -> None:
    console = create_console()

    summary = Table(show_header=False, box=None, padding=(0, 2))
    summary.add_column("Field", style="sarab.version")
    summary.add_column("Value", style="sarab.subtitle")
    summary.add_row("Scan ID", result.scan_id)
    summary.add_row("Target URL", result.target_url)
    summary.add_row("Pages Crawled", str(result.pages_crawled))
    summary.add_row("Endpoints Found", str(len(result.endpoints)))
    summary.add_row("Forms Found", str(len(result.forms)))
    summary.add_row("Out-of-Scope Skipped", str(result.out_of_scope_skipped))
    summary.add_row("Status", result.stopped_reason or "completed")
    if saved_to_db is not None:
        summary.add_row("Database", str(saved_to_db))

    console.print(
        Panel(
            summary,
            title="[sarab.title]Endpoint Discovery Summary[/]",
            border_style="sarab.border",
        )
    )

    if not result.endpoints:
        console.print("[sarab.muted]No in-scope endpoints were recorded.[/]")
        return

    ep_table = Table(
        title="[sarab.title]Discovered In-Scope Endpoints[/]",
        border_style="sarab.border",
        header_style="sarab.version",
    )
    ep_table.add_column("Method", style="sarab.title", no_wrap=True)
    ep_table.add_column("Path", style="sarab.subtitle")
    ep_table.add_column("Parameters", style="sarab.focus")
    ep_table.add_column("Status", style="sarab.version", justify="right")

    for ep in result.endpoints:
        params_str = ", ".join(ep.parameters) if ep.parameters else "-"
        status_str = str(ep.status_code) if ep.status_code is not None else "-"
        ep_table.add_row(ep.method, ep.path, params_str, status_str)

    console.print(ep_table)


def discover_command(
    ctx: typer.Context,
    url: Annotated[str, typer.Argument(help="Authorized in-scope starting URL to discover.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=0, max=5, help="Maximum crawl link depth."),
    ] = 2,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, max=1000, help="Maximum number of pages to fetch."),
    ] = 50,
    no_robots: Annotated[
        bool,
        typer.Option("--no-robots", help="Skip passive /robots.txt endpoint hints."),
    ] = False,
    save_db: Annotated[
        bool,
        typer.Option("--save-db/--no-save-db", help="Persist discovered endpoints to SQLite."),
    ] = True,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Optional path to export discovery results as JSON."),
    ] = None,
) -> None:
    """Discover in-scope endpoints, HTML forms, and GET/POST parameters."""
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    target_cfg = config or obj.get("config_path")

    try:
        settings = (
            SarabxSettings.from_file(target_cfg)
            if isinstance(target_cfg, Path)
            else SarabxSettings.from_env()
        )
        discovery_cfg = DiscoveryConfig(
            max_depth=max_depth,
            max_pages=max_pages,
            include_robots_txt=not no_robots,
        )
        stop = EmergencyStop()
        with stop.signal_guard():
            result = asyncio.run(
                run_discovery_workflow(
                    url,
                    settings,
                    discovery_cfg,
                    emergency_stop=stop,
                )
            )

        saved_db_path: Path | None = None
        if save_db:
            db = DatabaseManager(settings.storage.database_path)
            db.initialize()
            session = ScanSession(
                scan_id=result.scan_id,
                target_url=result.target_url,
                scan_type=ScanType.ALL,
                allowed_domains=list(settings.scope.allowed_domains),
                lab_mode=settings.scope.lab_mode,
                completed_at=datetime.now(UTC),
                status=result.stopped_reason or "completed",
            )
            db.save_scan(session)
            db.save_endpoints(result.endpoints)
            saved_db_path = settings.storage.database_path

        if json_out is not None:
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    except SarabxError as exc:
        err_console = create_console(stderr=True)
        err_console.print(f"[sarab.error] ERROR [/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    _render_discovery_output(result, saved_db_path)

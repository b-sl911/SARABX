"""Typer CLI subcommands for scope, authorization, and lab-mode management."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.panel import Panel
from rich.table import Table

from sarabx.branding import create_console
from sarabx.config.settings import RequestLimitsConfig, SarabxSettings, ScopeConfig
from sarabx.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    SarabxError,
    ScopeViolationError,
)
from sarabx.scanner.scope import (
    ScopeGuard,
    is_lab_host,
    normalize_and_validate_domain,
)

scope_app = typer.Typer(
    name="scope",
    help="Manage authorized scan scope, domain allowlists, lab mode, and policy checks.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


def _exit_with_error(exc: SarabxError) -> NoReturn:
    console = create_console(stderr=True)
    console.print(f"[sarab.error] ERROR [/] {exc}")
    raise typer.Exit(code=exc.exit_code)


def _resolve_config_path(ctx: typer.Context, local_config: Path | None) -> Path | None:
    if local_config is not None:
        return local_config
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    global_cfg = obj.get("config_path")
    return global_cfg if isinstance(global_cfg, Path) else None


def _load_settings(ctx: typer.Context, local_config: Path | None) -> SarabxSettings:
    config_path = _resolve_config_path(ctx, local_config)
    if config_path is not None:
        return SarabxSettings.from_file(config_path)
    return SarabxSettings.from_env()


def _render_scope_table(settings: SarabxSettings, title: str = "SARABX Scope Policy") -> Panel:
    scope = settings.scope
    limits = settings.limits

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="sarab.version")
    table.add_column("Value", style="sarab.subtitle")

    auth_text = "[sarab.title]AUTHORIZED[/]" if scope.authorized else "[sarab.warn]DENIED[/]"
    lab_text = "ENABLED (local/private hosts only)" if scope.lab_mode else "DISABLED"
    sub_text = "YES" if scope.allow_subdomains else "NO"

    if scope.allowed_domains:
        domains_display = ", ".join(
            f"{d} [sarab.muted](lab)[/]" if is_lab_host(d) else d for d in scope.allowed_domains
        )
    else:
        domains_display = "[sarab.muted](none configured)[/]"

    table.add_row("Authorization", auth_text)
    table.add_row("Lab Mode", lab_text)
    table.add_row("Allow Subdomains", sub_text)
    table.add_row("Allowed Domains", domains_display)
    table.add_row("Max Requests", str(limits.max_requests))
    table.add_row("Rate Limit", f"{limits.requests_per_second} req/s")
    table.add_row("Concurrency", str(limits.concurrency))
    table.add_row("Timeout", f"{limits.timeout_seconds}s")

    return Panel(table, title=f"[sarab.title]{title}[/]", border_style="sarab.border")


@scope_app.command("init")
def scope_init_command(
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Path to write the SARABX JSON configuration file."),
    ] = Path("sarabx.json"),
    domains: Annotated[
        list[str] | None,
        typer.Option(
            "--domain",
            "-d",
            help="Allowed domain or IP (may be specified multiple times).",
        ),
    ] = None,
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized/--no-authorized",
            help="Explicitly confirm authorization to scan the configured scope.",
        ),
    ] = False,
    lab_mode: Annotated[
        bool,
        typer.Option(
            "--lab-mode/--no-lab-mode",
            help="Restrict targets strictly to local loopback and private lab hosts.",
        ),
    ] = False,
    allow_subdomains: Annotated[
        bool,
        typer.Option(
            "--allow-subdomains/--no-allow-subdomains",
            help="Permit subdomains of allowlisted domains.",
        ),
    ] = False,
    max_requests: Annotated[
        int,
        typer.Option("--max-requests", min=1, max=5000, help="Maximum total HTTP requests."),
    ] = 200,
    rate: Annotated[
        float,
        typer.Option("--rate", min=0.1, max=50.0, help="Maximum requests per second."),
    ] = 2.0,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", min=1, max=20, help="Maximum concurrent requests."),
    ] = 3,
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Overwrite an existing configuration file."),
    ] = False,
) -> None:
    """Initialize a new SARABX scope and rate-limit configuration file."""
    console = create_console()
    try:
        if output.exists() and not force:
            raise ConfigurationError(
                f"Configuration file already exists: {output} (use --force to overwrite)."
            )

        validated_domains: list[str] = []
        for raw_domain in domains or []:
            normalized = normalize_and_validate_domain(raw_domain)
            if lab_mode and not is_lab_host(normalized):
                raise ScopeViolationError(
                    f"Lab mode is enabled; cannot add non-lab domain {normalized!r}."
                )
            if normalized not in validated_domains:
                validated_domains.append(normalized)

        settings = SarabxSettings(
            scope=ScopeConfig(
                authorized=authorized,
                allowed_domains=validated_domains,
                allow_subdomains=allow_subdomains,
                lab_mode=lab_mode,
            ),
            limits=RequestLimitsConfig(
                max_requests=max_requests,
                requests_per_second=rate,
                concurrency=concurrency,
            ),
        )
        settings.save(output)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(_render_scope_table(settings, title=f"Initialized Scope ({output})"))


@scope_app.command("show")
def scope_show_command(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Display the active scope, authorization status, and rate limits."""
    console = create_console()
    try:
        settings = _load_settings(ctx, config)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(_render_scope_table(settings))


@scope_app.command("add")
def scope_add_command(
    ctx: typer.Context,
    domain: Annotated[str, typer.Argument(help="Domain or IP address to add to the allowlist.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Configuration file to update (default: sarabx.json)."),
    ] = None,
) -> None:
    """Validate and add a domain or IP address to a configuration file's allowlist."""
    console = create_console()
    target_path = _resolve_config_path(ctx, config) or Path("sarabx.json")
    try:
        normalized = normalize_and_validate_domain(domain)
        settings = SarabxSettings.from_file(target_path)
        if settings.scope.lab_mode and not is_lab_host(normalized):
            raise ScopeViolationError(
                f"Lab mode is enabled in {target_path}; cannot add non-lab host {normalized!r}."
            )
        if normalized in settings.scope.allowed_domains:
            console.print(f"[sarab.muted]Domain already in allowlist:[/] {normalized}")
            return
        settings.scope.allowed_domains.append(normalized)
        settings.save(target_path)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(f"[sarab.title]Added domain[/] {normalized} [sarab.muted]to {target_path}[/]")


@scope_app.command("remove")
def scope_remove_command(
    ctx: typer.Context,
    domain: Annotated[str, typer.Argument(help="Domain or IP address to remove from allowlist.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Configuration file to update (default: sarabx.json)."),
    ] = None,
) -> None:
    """Remove a domain or IP address from a configuration file's allowlist."""
    console = create_console()
    target_path = _resolve_config_path(ctx, config) or Path("sarabx.json")
    try:
        normalized = normalize_and_validate_domain(domain)
        settings = SarabxSettings.from_file(target_path)
        if normalized not in settings.scope.allowed_domains:
            raise ScopeViolationError(f"Domain {normalized!r} is not present in {target_path}.")
        settings.scope.allowed_domains.remove(normalized)
        settings.save(target_path)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(f"[sarab.title]Removed domain[/] {normalized} [sarab.muted]from {target_path}[/]")


@scope_app.command("authorize")
def scope_authorize_command(
    ctx: typer.Context,
    confirm: Annotated[
        bool,
        typer.Option(
            "--confirm",
            help="Explicitly confirm written authorization for the configured scope.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Configuration file to update (default: sarabx.json)."),
    ] = None,
) -> None:
    """Record explicit scan authorization in a SARABX configuration file."""
    console = create_console()
    target_path = _resolve_config_path(ctx, config) or Path("sarabx.json")
    try:
        if not confirm:
            raise AuthorizationError(
                "Explicit confirmation required: re-run with --confirm to authorize this scope."
            )
        settings = SarabxSettings.from_file(target_path)
        candidate_scope = settings.scope.model_copy(update={"authorized": True})
        ScopeGuard(candidate_scope).validate_policy()
        settings.scope.authorized = True
        settings.save(target_path)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(f"[sarab.title]Authorization recorded[/] [sarab.muted]in {target_path}[/]")


@scope_app.command("revoke")
def scope_revoke_command(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Configuration file to update (default: sarabx.json)."),
    ] = None,
) -> None:
    """Revoke scan authorization in a SARABX configuration file."""
    console = create_console()
    target_path = _resolve_config_path(ctx, config) or Path("sarabx.json")
    try:
        settings = SarabxSettings.from_file(target_path)
        settings.scope.authorized = False
        settings.save(target_path)
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(f"[sarab.warn]Authorization revoked[/] [sarab.muted]in {target_path}[/]")


@scope_app.command("validate")
def scope_validate_command(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Validate that the active scope policy is authorized and ready for research."""
    console = create_console()
    try:
        settings = _load_settings(ctx, config)
        guard = ScopeGuard(settings.scope)
        guard.validate_policy()
    except SarabxError as exc:
        _exit_with_error(exc)

    console.print(_render_scope_table(settings, title="Scope Policy Validated"))


@scope_app.command("check")
def scope_check_command(
    ctx: typer.Context,
    url: Annotated[str, typer.Argument(help="Target URL to evaluate against the active scope.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to a SARABX JSON configuration file."),
    ] = None,
) -> None:
    """Evaluate whether a target URL is authorized and strictly within scope."""
    console = create_console()
    try:
        settings = _load_settings(ctx, config)
        guard = ScopeGuard(settings.scope)
        decision = guard.evaluate_url(url)
    except SarabxError as exc:
        _exit_with_error(exc)

    if decision.in_scope:
        verdict = "[sarab.title]IN SCOPE[/]"
    elif not decision.authorized:
        verdict = "[sarab.error] UNAUTHORIZED [/]"
    else:
        verdict = "[sarab.error] OUT OF SCOPE [/]"

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="sarab.version")
    table.add_column("Value", style="sarab.subtitle")
    table.add_row("Verdict", verdict)
    table.add_row("Target URL", decision.url)
    table.add_row("Host", decision.normalized_host or "(invalid)")
    table.add_row("Authorized", "YES" if decision.authorized else "NO")
    table.add_row("Lab Mode", "ENABLED" if decision.lab_mode else "DISABLED")
    table.add_row("Lab Host", "YES" if decision.lab_host else "NO")
    table.add_row("Matched Domain", decision.matched_domain or "(none)")
    table.add_row("Reason", decision.reason)

    console.print(Panel(table, title="[sarab.title]Scope Check[/]", border_style="sarab.border"))

    if not decision.authorized:
        raise typer.Exit(code=AuthorizationError.exit_code)
    if not decision.in_scope:
        raise typer.Exit(code=ScopeViolationError.exit_code)

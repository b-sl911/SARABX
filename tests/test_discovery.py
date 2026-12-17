"""Automated tests for SARABX V1.2 HTTP client, HTML parser, discovery crawler, and DB."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from sarabx.cli import app
from sarabx.cli import discover_cmd as discover_cmd_module
from sarabx.config import RequestLimitsConfig, SarabxSettings, ScopeConfig, StorageConfig
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import (
    AuthorizationError,
    EmergencyStopError,
    ScopeViolationError,
)
from sarabx.core.models import ScanSession, ScanType
from sarabx.discovery import (
    DiscoveryConfig,
    DiscoveryResult,
    EndpointDiscoveryEngine,
    extract_query_parameters,
    is_static_asset_url,
    normalize_url,
    parse_html_inventory,
    parse_robots_txt,
)
from sarabx.scanner import (
    AsyncRateLimiter,
    EmergencyStop,
    SafeHttpClient,
    ScopeGuard,
)

runner = CliRunner()


def _lab_scope() -> ScopeConfig:
    return ScopeConfig(
        authorized=True,
        allowed_domains=["127.0.0.1"],
        lab_mode=True,
    )


def _fast_limits(max_requests: int = 100) -> RequestLimitsConfig:
    return RequestLimitsConfig(
        max_requests=max_requests,
        requests_per_second=50.0,
        concurrency=4,
    )


def _mock_lab_transport() -> httpx.MockTransport:
    pages: dict[str, tuple[int, str, dict[str, str]]] = {
        "/": (
            200,
            """
            <html><body>
              <a href="/search?q=hello">Search</a>
              <a href="/login">Login</a>
              <a href="/static/style.css">CSS</a>
              <a href="https://evil.example.com/phish">External</a>
              <a href="javascript:alert(1)">JS</a>
            </body></html>
            """,
            {"content-type": "text/html; charset=utf-8"},
        ),
        "/robots.txt": (
            200,
            "User-agent: *\nDisallow: /admin/panel\nDisallow: /private/*\n",
            {"content-type": "text/plain"},
        ),
        "/search": (
            200,
            """
            <html><body>
              <form action="/search" method="GET">
                <input type="text" name="q" value="">
                <select name="category"></select>
                <input type="submit" value="Go">
              </form>
              <a href="/search?q=second">More</a>
            </body></html>
            """,
            {"content-type": "text/html"},
        ),
        "/login": (
            200,
            """
            <html><body>
              <form action="/auth/login" method="POST">
                <input type="text" name="username">
                <input type="password" name="password">
                <input type="hidden" name="csrf_token" value="abc">
                <button type="submit">Sign In</button>
              </form>
            </body></html>
            """,
            {"content-type": "text/html"},
        ),
        "/admin/panel": (
            200,
            "<html><body><h1>Admin</h1></body></html>",
            {"content-type": "text/html"},
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.1", f"Out-of-scope host requested: {request.url}"
        path = request.url.path
        if path in pages:
            status, body, headers = pages[path]
            return httpx.Response(status, text=body, headers=headers, request=request)
        return httpx.Response(404, text="Not Found", request=request)

    return httpx.MockTransport(handler)


def test_parser_url_normalization_and_html_extraction() -> None:
    assert normalize_url("/search?q=1#top", "http://127.0.0.1:80/index") == (
        "http://127.0.0.1/search?q=1"
    )
    assert normalize_url("javascript:void(0)", "http://127.0.0.1/") is None
    assert extract_query_parameters("http://127.0.0.1/items?id=1&sort=asc&id=2") == ["id", "sort"]
    assert is_static_asset_url("http://127.0.0.1/assets/app.css") is True
    assert is_static_asset_url("http://127.0.0.1/search.php") is False

    html = """
    <html>
      <head><base href="http://127.0.0.1:8000/app/"></head>
      <body>
        <a href="profile?id=7">Profile</a>
        <form action="submit" method="post">
          <input name="comment" type="text">
          <textarea name="notes"></textarea>
          <input name="btn" type="submit">
        </form>
      </body>
    </html>
    """
    parsed = parse_html_inventory(html, "http://127.0.0.1:8000/")
    assert parsed.links == ["http://127.0.0.1:8000/app/profile?id=7"]
    assert len(parsed.forms) == 1
    assert parsed.forms[0].method == "POST"
    assert parsed.forms[0].action_url == "http://127.0.0.1:8000/app/submit"
    assert parsed.forms[0].parameter_names == ["comment", "notes"]

    robots = parse_robots_txt("Disallow: /secret\nAllow: /public\nDisallow: /tmp/*", "http://127.0.0.1/")
    assert robots == ["http://127.0.0.1/secret", "http://127.0.0.1/public"]


@pytest.mark.asyncio
async def test_safe_http_client_blocks_out_of_scope_redirects() -> None:
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hop-in":
            return httpx.Response(302, headers={"location": "/final"}, request=request)
        if request.url.path == "/final":
            return httpx.Response(200, text="OK", request=request)
        if request.url.path == "/hop-out":
            return httpx.Response(
                302, headers={"location": "https://evil.example.com/steal"}, request=request
            )
        return httpx.Response(404, request=request)

    guard = ScopeGuard(_lab_scope())
    limiter = AsyncRateLimiter(_fast_limits())

    async with SafeHttpClient(
        guard, limiter, _fast_limits(), transport=httpx.MockTransport(redirect_handler)
    ) as client:
        ok = await client.get("http://127.0.0.1:8000/hop-in")
        assert ok.status_code == 200
        assert ok.final_url == "http://127.0.0.1:8000/final"
        assert ok.redirect_chain == ["http://127.0.0.1:8000/hop-in"]

        with pytest.raises(ScopeViolationError):
            await client.get("http://127.0.0.1:8000/hop-out")


@pytest.mark.asyncio
async def test_discovery_engine_crawls_in_scope_and_deduplicates() -> None:
    guard = ScopeGuard(_lab_scope())
    limiter = AsyncRateLimiter(_fast_limits())

    async with SafeHttpClient(
        guard, limiter, _fast_limits(), transport=_mock_lab_transport()
    ) as client:
        engine = EndpointDiscoveryEngine(
            client,
            guard,
            config=DiscoveryConfig(max_depth=2, max_pages=20, include_robots_txt=True),
        )
        result = await engine.discover("http://127.0.0.1:8000/")

    assert result.stopped_reason is None
    assert result.pages_crawled == 4  # /, /admin/panel, /search?q=hello, /login
    assert result.out_of_scope_skipped == 1  # https://evil.example.com/phish

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert ("GET", "/") in by_key
    assert ("GET", "/search") in by_key
    assert set(by_key[("GET", "/search")].parameters) == {"q", "category"}
    assert ("POST", "/auth/login") in by_key
    assert set(by_key[("POST", "/auth/login")].parameters) == {
        "username",
        "password",
        "csrf_token",
    }
    assert ("GET", "/admin/panel") in by_key
    assert ("GET", "/static/style.css") not in by_key


@pytest.mark.asyncio
async def test_discovery_engine_respects_rate_limit_and_emergency_stop() -> None:
    guard = ScopeGuard(_lab_scope())
    tight_limits = _fast_limits(max_requests=2)
    limiter = AsyncRateLimiter(tight_limits)

    async with SafeHttpClient(
        guard, limiter, tight_limits, transport=_mock_lab_transport()
    ) as client:
        engine = EndpointDiscoveryEngine(
            client,
            guard,
            config=DiscoveryConfig(max_depth=2, max_pages=20, include_robots_txt=False),
        )
        partial = await engine.discover("http://127.0.0.1:8000/")
    assert partial.stopped_reason == "rate_limit_reached"
    assert partial.pages_crawled == 2

    stop = EmergencyStop()
    stop.trigger("Operator abort")
    limiter2 = AsyncRateLimiter(_fast_limits(), emergency_stop=stop)
    async with SafeHttpClient(
        guard, limiter2, _fast_limits(), emergency_stop=stop, transport=_mock_lab_transport()
    ) as client2:
        engine2 = EndpointDiscoveryEngine(client2, guard, emergency_stop=stop)
        with pytest.raises(EmergencyStopError):
            await engine2.discover("http://127.0.0.1:8000/")


def test_database_persists_scan_and_endpoints(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "sarabx.db")
    db.initialize()

    session = ScanSession(
        scan_id="scan001",
        target_url="http://127.0.0.1:8000/",
        scan_type=ScanType.ALL,
        allowed_domains=["127.0.0.1"],
        lab_mode=True,
        status="completed",
    )
    db.save_scan(session)
    loaded_session = db.get_scan("scan001")
    assert loaded_session is not None
    assert loaded_session.target_url == "http://127.0.0.1:8000/"
    assert loaded_session.lab_mode is True

    from sarabx.core.models import EndpointRecord

    endpoints = [
        EndpointRecord(
            scan_id="scan001",
            url="http://127.0.0.1:8000/search",
            path="/search",
            method="GET",
            parameters=["q"],
            status_code=200,
        ),
        EndpointRecord(
            scan_id="scan001",
            url="http://127.0.0.1:8000/auth/login",
            path="/auth/login",
            method="POST",
            parameters=["username", "password"],
            status_code=None,
        ),
    ]
    assert db.save_endpoints(endpoints) == 2
    loaded_eps = db.list_endpoints("scan001")
    assert len(loaded_eps) == 2
    assert loaded_eps[0].path == "/auth/login"
    assert loaded_eps[1].parameters == ["q"]


def test_cli_discover_enforces_scope_and_saves_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "lab.json"
    db_path = tmp_path / "state.db"
    json_out = tmp_path / "discovery.json"

    settings = SarabxSettings(
        scope=ScopeConfig(authorized=False, allowed_domains=["127.0.0.1"], lab_mode=True),
        limits=_fast_limits(),
        storage=StorageConfig(database_path=db_path),
    )
    settings.save(cfg_path)

    # Unauthorized config is rejected immediately.
    unauth = runner.invoke(app, ["discover", "http://127.0.0.1:8000/", "-c", str(cfg_path)])
    assert unauth.exit_code == AuthorizationError.exit_code

    # Authorize and test out-of-scope rejection.
    settings.scope.authorized = True
    settings.save(cfg_path)
    out_scope = runner.invoke(app, ["discover", "https://example.com/", "-c", str(cfg_path)])
    assert out_scope.exit_code == ScopeViolationError.exit_code

    # Inject MockTransport for end-to-end CLI discovery run.
    original_workflow = discover_cmd_module.run_discovery_workflow

    async def patched_workflow(
        url: str,
        cfg: SarabxSettings,
        discovery_cfg: DiscoveryConfig,
        *,
        emergency_stop: EmergencyStop,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> DiscoveryResult:
        return await original_workflow(
            url,
            cfg,
            discovery_cfg,
            emergency_stop=emergency_stop,
            transport=_mock_lab_transport(),
        )

    monkeypatch.setattr(discover_cmd_module, "run_discovery_workflow", patched_workflow)

    res = runner.invoke(
        app,
        [
            "discover",
            "http://127.0.0.1:8000/",
            "-c",
            str(cfg_path),
            "--json-out",
            str(json_out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "/search" in res.output
    assert "/auth/login" in res.output
    assert json_out.exists()

    exported = json.loads(json_out.read_text(encoding="utf-8"))
    assert exported["pages_crawled"] == 4

    db = DatabaseManager(db_path)
    saved_eps = db.list_endpoints(exported["scan_id"])
    assert len(saved_eps) >= 4

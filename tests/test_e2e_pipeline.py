"""End-to-end integration tests for the complete SARABX pipeline (V1.7 QA)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from sarabx.analyzer import FindingsRepository
from sarabx.cli import app
from sarabx.config import RequestLimitsConfig, ScopeConfig
from sarabx.core.database import DatabaseManager
from sarabx.core.models import ScanSession, ScanType, VerificationStatus
from sarabx.discovery import DiscoveryConfig, EndpointDiscoveryEngine
from sarabx.reporting import ReportExporter, ReportFormat
from sarabx.scanner import (
    AsyncRateLimiter,
    EmergencyStop,
    SafeHttpClient,
    ScopeGuard,
)
from sarabx.sqli import PassiveSqliAuditor
from sarabx.xss import PassiveXssAuditor

runner = CliRunner()


def _e2e_lab_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.1"
        if request.url.path == "/":
            return httpx.Response(
                200,
                text=(
                    "<html><body>"
                    "<a href='/profile'>Profile</a>"
                    "<a href='/legacy'>Legacy</a>"
                    "<a href='https://outside.example.com/'>External</a>"
                    "</body></html>"
                ),
                headers={"content-type": "text/html"},
                request=request,
            )
        if request.url.path == "/profile":
            return httpx.Response(
                200,
                text=(
                    "<html><body><script>"
                    "const q = location.search;"
                    "document.getElementById('msg').innerHTML = q;"
                    "</script></body></html>"
                ),
                headers={"content-type": "text/html"},
                request=request,
            )
        if request.url.path == "/legacy":
            return httpx.Response(
                500,
                text="Error: sqlite3.OperationalError: near \"SELECT\": syntax error",
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(404, text="Not Found", request=request)

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_full_end_to_end_pipeline(tmp_path: Path) -> None:
    scope = ScopeConfig(authorized=True, allowed_domains=["127.0.0.1"], lab_mode=True)
    limits = RequestLimitsConfig(max_requests=50, requests_per_second=50.0, concurrency=3)
    guard = ScopeGuard(scope)
    stop = EmergencyStop()
    limiter = AsyncRateLimiter(limits, emergency_stop=stop)

    async with SafeHttpClient(
        guard, limiter, limits, emergency_stop=stop, transport=_e2e_lab_transport()
    ) as client:
        discovery = EndpointDiscoveryEngine(
            client,
            guard,
            config=DiscoveryConfig(max_depth=2, max_pages=10, include_robots_txt=False),
            emergency_stop=stop,
        )
        disc_result = await discovery.discover("http://127.0.0.1:8000/", scan_id="e2e_scan_1")
        assert disc_result.pages_crawled == 3
        assert disc_result.out_of_scope_skipped == 1

        xss_result = await PassiveXssAuditor().audit_endpoints(
            client,
            guard,
            disc_result.endpoints,
            scan_id=disc_result.scan_id,
            emergency_stop=stop,
        )
        sqli_result = await PassiveSqliAuditor().audit_endpoints(
            client,
            guard,
            disc_result.endpoints,
            scan_id=disc_result.scan_id,
            emergency_stop=stop,
        )

    db = DatabaseManager(tmp_path / "e2e.db")
    db.initialize()
    db.save_scan(
        ScanSession(
            scan_id=disc_result.scan_id,
            target_url=disc_result.target_url,
            scan_type=ScanType.ALL,
            allowed_domains=list(scope.allowed_domains),
            lab_mode=True,
            completed_at=datetime.now(UTC),
            status="completed",
        )
    )
    db.save_endpoints(disc_result.endpoints)
    all_findings = [*xss_result.findings, *sqli_result.findings]
    db.save_findings(all_findings)

    repo = FindingsRepository(db)
    correlated = repo.get_scan_findings("e2e_scan_1")
    assert any(f.parameter == "dom:innerHTML" for f in correlated)
    assert any(f.parameter == "db:SQLite" for f in correlated)

    # Researcher verifies the SQLite finding in controlled lab testing.
    sqli_finding = next(f for f in correlated if f.parameter == "db:SQLite")
    updated = repo.update_verification_status(
        sqli_finding.finding_id,
        VerificationStatus.VERIFIED_CONTROLLED,
        note="Verified against local lab DB error log.",
    )
    assert updated.verification_status == VerificationStatus.VERIFIED_CONTROLLED

    # Export all 4 report formats.
    bundle = ReportExporter.build_bundle(repo, "e2e_scan_1")
    reports_dir = tmp_path / "reports"
    written = ReportExporter.export(
        bundle,
        output_dir=reports_dir,
        formats=[
            ReportFormat.JSON,
            ReportFormat.MARKDOWN,
            ReportFormat.HTML,
            ReportFormat.PDF,
        ],
    )
    assert len(written) == 4
    json_data = json.loads(written[ReportFormat.JSON].read_text(encoding="utf-8"))
    assert json_data["summary"]["by_verification_status"]["Verified in controlled testing"] == 1
    assert written[ReportFormat.PDF].read_bytes().startswith(b"%PDF-1.4\n")


def test_cli_help_lists_all_production_commands() -> None:
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    for cmd in ("scope", "discover", "audit-xss", "audit-sqli", "findings", "report", "version"):
        assert cmd in res.output

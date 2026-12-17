"""Automated tests for SARABX V1.4 passive SQLi fingerprinting, diffing, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from sarabx.cli import app
from sarabx.config import RequestLimitsConfig, SarabxSettings, ScopeConfig, StorageConfig
from sarabx.core.database import DatabaseManager
from sarabx.core.models import (
    EndpointRecord,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)
from sarabx.scanner import AsyncRateLimiter, SafeHttpClient, ScopeGuard
from sarabx.sqli import (
    DatabaseEngine,
    PassiveSqliAuditor,
    ResponseSnapshot,
    compare_responses,
    detect_sql_errors,
)

runner = CliRunner()


@pytest.mark.parametrize(
    ("sample", "expected_engine"),
    [
        (
            "You have an error in your SQL syntax; check the manual "
            "that corresponds to your MySQL server",
            DatabaseEngine.MYSQL,
        ),
        (
            "PG::SyntaxError: ERROR:  syntax error at or near \"'\"",
            DatabaseEngine.POSTGRESQL,
        ),
        (
            'sqlite3.OperationalError: near "FROM": syntax error',
            DatabaseEngine.SQLITE,
        ),
        (
            "Unclosed quotation mark after the character string 'admin'.",
            DatabaseEngine.MSSQL,
        ),
        (
            "java.sql.SQLException: ORA-00933: SQL command not properly ended",
            DatabaseEngine.ORACLE,
        ),
        (
            "Fatal error: Uncaught PDOException: SQLSTATE[42000]: Syntax error",
            DatabaseEngine.GENERIC,
        ),
    ],
)
def test_detect_sql_errors_identifies_database_engines(
    sample: str, expected_engine: DatabaseEngine
) -> None:
    matches = detect_sql_errors(sample)
    assert matches
    assert any(m.engine == expected_engine for m in matches)


def test_detect_sql_errors_produces_zero_false_positives_on_clean_html() -> None:
    clean_html = "<html><body><h1>Welcome to SARABX Lab</h1><p>No errors here.</p></body></html>"
    assert detect_sql_errors(clean_html) == []


def test_compare_responses_scores_baseline_vs_anomalous_response() -> None:
    baseline = ResponseSnapshot(
        status_code=200,
        body="<html><body><h1>Product #1</h1><p>In stock.</p></body></html>",
        elapsed_ms=45.0,
    )
    same = compare_responses(baseline, baseline)
    assert same.status_changed is False
    assert same.similarity_ratio == 1.0
    assert same.anomaly_score == 0.0
    assert same.reasons == []

    errored = ResponseSnapshot(
        status_code=500,
        body="Internal Error: sqlite3.OperationalError: near \"'\": syntax error",
        elapsed_ms=2600.0,
    )
    diff = compare_responses(baseline, errored)
    assert diff.status_changed is True
    assert diff.new_sql_errors
    assert diff.anomaly_score >= 0.85
    assert len(diff.reasons) >= 3


@pytest.mark.asyncio
async def test_passive_sqli_auditor_endpoints() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/broken":
            return httpx.Response(
                500,
                text="Warning: mysqli_sql_exception: You have an error in your SQL syntax",
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(
            200,
            text="<html><body>Healthy page</body></html>",
            headers={"content-type": "text/html"},
            request=request,
        )

    scope = ScopeConfig(authorized=True, allowed_domains=["127.0.0.1"], lab_mode=True)
    limits = RequestLimitsConfig(max_requests=20, requests_per_second=50.0, concurrency=2)
    guard = ScopeGuard(scope)
    limiter = AsyncRateLimiter(limits)

    endpoints = [
        EndpointRecord(
            scan_id="scan_sqli_1",
            url="http://127.0.0.1:8000/ok",
            path="/ok",
            method="GET",
        ),
        EndpointRecord(
            scan_id="scan_sqli_1",
            url="http://127.0.0.1:8000/broken",
            path="/broken",
            method="GET",
        ),
    ]

    async with SafeHttpClient(
        guard, limiter, limits, transport=httpx.MockTransport(handler)
    ) as client:
        result = await PassiveSqliAuditor().audit_endpoints(
            client, guard, endpoints, scan_id="scan_sqli_1"
        )

    assert result.targets_audited == 2
    assert result.findings
    assert all(f.vulnerability_type == VulnerabilityType.SQLI for f in result.findings)
    assert all(f.verification_status == VerificationStatus.POTENTIAL for f in result.findings)
    assert any(f.severity == Severity.HIGH for f in result.findings)


def test_cli_audit_sqli_local_file(tmp_path: Path) -> None:
    sample_log = tmp_path / "response.html"
    sample_log.write_text(
        "Database error: ORA-00933: SQL command not properly ended",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "cfg.json"
    db_path = tmp_path / "audit.db"
    json_out = tmp_path / "sqli_audit.json"

    SarabxSettings(storage=StorageConfig(database_path=db_path)).save(cfg_path)

    res = runner.invoke(
        app,
        [
            "audit-sqli",
            "--file",
            str(sample_log),
            "-c",
            str(cfg_path),
            "--json-out",
            str(json_out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Oracle" in res.output
    assert json_out.exists()

    exported = json.loads(json_out.read_text(encoding="utf-8"))
    assert len(exported["findings"]) == 1
    assert DatabaseManager(db_path).list_findings(exported["scan_id"])

"""Automated tests for SARABX core models, exceptions, logging, and SQLite database."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from sarabx.core import (
    AuthorizationError,
    ConfigurationError,
    DatabaseManager,
    EmergencyStopError,
    FindingRecord,
    SarabxError,
    ScanSession,
    ScanType,
    ScopeViolationError,
    Severity,
    VerificationStatus,
    VulnerabilityType,
    configure_logging,
    get_logger,
)


def test_exception_hierarchy_and_exit_codes() -> None:
    assert issubclass(ConfigurationError, SarabxError)
    assert issubclass(AuthorizationError, SarabxError)
    assert issubclass(ScopeViolationError, SarabxError)
    assert issubclass(EmergencyStopError, SarabxError)
    assert EmergencyStopError.exit_code == 130


def test_finding_record_defaults_and_bounds() -> None:
    finding = FindingRecord(
        scan_id="abc123",
        vulnerability_type=VulnerabilityType.XSS,
        affected_url="http://127.0.0.1:8000/search?q=test",
        endpoint="/search",
        http_method="GET",
        parameter="q",
        detection_technique="Canary reflection context analysis",
        evidence="Unencoded canary observed in HTML text node.",
        severity=Severity.MEDIUM,
        confidence_score=0.75,
        remediation="Apply context-aware HTML output encoding.",
    )
    assert finding.finding_id.startswith("SARABX-")
    assert finding.verification_status == VerificationStatus.POTENTIAL

    with pytest.raises(ValidationError):
        FindingRecord(
            scan_id="abc123",
            vulnerability_type=VulnerabilityType.SQLI,
            affected_url="http://127.0.0.1:8000/item?id=1",
            endpoint="/item",
            http_method="GET",
            parameter="id",
            detection_technique="Baseline comparison",
            evidence="N/A",
            severity=Severity.LOW,
            confidence_score=1.5,  # Out of [0.0, 1.0] range
            remediation="Use parameterized queries.",
        )


def test_scan_session_model() -> None:
    session = ScanSession(
        target_url="http://127.0.0.1:8000",
        scan_type=ScanType.ALL,
        allowed_domains=["127.0.0.1"],
        lab_mode=True,
    )
    assert session.status == "initialized"
    assert session.completed_at is None


def test_database_initializes_expected_tables(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "state" / "sarabx.db")
    db.initialize()
    assert db.db_path.exists()
    assert db.list_tables() == ["endpoints", "findings", "scans"]


def test_structured_json_file_logging(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "sarabx.jsonl"
    logger = configure_logging("DEBUG", log_file=log_path)
    child = get_logger("tests")
    child.info("Foundation logging initialized", extra={"structured": {"version": "1.0.0"}})

    # Flush and close handlers before reading on Windows.
    for handler in list(logger.handlers):
        handler.flush()
        logger.removeHandler(handler)
        handler.close()

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["level"] == "INFO"
    assert entry["logger"] == "sarabx.tests"
    assert entry["message"] == "Foundation logging initialized"
    assert entry["context"] == {"version": "1.0.0"}

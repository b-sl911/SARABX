"""Automated tests for SARABX V1.5 evidence correlation, findings repository, and CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from sarabx.analyzer import FindingsCorrelator, FindingsRepository
from sarabx.cli import app
from sarabx.config import SarabxSettings, StorageConfig
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import StorageError
from sarabx.core.models import (
    FindingRecord,
    ScanSession,
    ScanType,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)

runner = CliRunner()


def _make_finding(
    *,
    finding_id: str,
    scan_id: str = "scan_v15",
    vuln_type: VulnerabilityType = VulnerabilityType.XSS,
    endpoint: str = "/search",
    parameter: str = "dom:innerHTML",
    severity: Severity = Severity.MEDIUM,
    confidence: float = 0.65,
    status: VerificationStatus = VerificationStatus.POTENTIAL,
    evidence: str = "Observed DOM sink.",
) -> FindingRecord:
    return FindingRecord(
        finding_id=finding_id,
        scan_id=scan_id,
        vulnerability_type=vuln_type,
        affected_url=f"http://127.0.0.1:8000{endpoint}",
        endpoint=endpoint,
        http_method="GET",
        parameter=parameter,
        detection_technique="Static analysis",
        evidence=evidence,
        severity=severity,
        confidence_score=confidence,
        verification_status=status,
        remediation="Apply safe encoding.",
    )


def test_correlator_deduplicates_sorts_filters_and_summarizes() -> None:
    correlator = FindingsCorrelator()
    f1 = _make_finding(
        finding_id="SARABX-001",
        severity=Severity.LOW,
        confidence=0.6,
        evidence="Short note",
    )
    f2_dup = _make_finding(
        finding_id="SARABX-002",
        severity=Severity.MEDIUM,
        confidence=0.8,
        status=VerificationStatus.VERIFIED_CONTROLLED,
        evidence="Much more detailed evidence snippet from controlled verification.",
    )
    f3_sqli = _make_finding(
        finding_id="SARABX-003",
        vuln_type=VulnerabilityType.SQLI,
        endpoint="/item",
        parameter="db:SQLite",
        severity=Severity.HIGH,
        confidence=0.85,
        evidence="sqlite3.OperationalError detected.",
    )

    deduped = correlator.deduplicate([f1, f2_dup, f3_sqli])
    assert len(deduped) == 2
    # Highest severity first (SQLi High before XSS Medium)
    assert deduped[0].finding_id == "SARABX-003"
    assert deduped[1].severity == Severity.MEDIUM
    assert deduped[1].confidence_score == 0.8
    assert deduped[1].verification_status == VerificationStatus.VERIFIED_CONTROLLED
    assert "detailed evidence" in deduped[1].evidence

    only_high = correlator.filter_findings(deduped, min_severity=Severity.HIGH)
    assert len(only_high) == 1
    assert only_high[0].vulnerability_type == VulnerabilityType.SQLI

    summary = correlator.summarize(deduped, scan_id="scan_v15")
    assert summary.total_findings == 2
    assert summary.highest_severity == Severity.HIGH
    assert summary.by_type["SQLi"] == 1
    assert summary.by_type["XSS"] == 1
    assert summary.average_confidence == pytest.approx(0.825)


def test_repository_and_cli_findings_workflow(tmp_path: Path) -> None:
    db_path = tmp_path / "findings.db"
    cfg_path = tmp_path / "cfg.json"
    SarabxSettings(storage=StorageConfig(database_path=db_path)).save(cfg_path)

    db = DatabaseManager(db_path)
    db.initialize()
    db.save_scan(
        ScanSession(
            scan_id="scan_v15",
            target_url="http://127.0.0.1:8000/",
            scan_type=ScanType.ALL,
            allowed_domains=["127.0.0.1"],
            lab_mode=True,
            status="completed",
        )
    )
    db.save_findings(
        [
            _make_finding(finding_id="SARABX-AAA111", severity=Severity.MEDIUM, confidence=0.7),
            _make_finding(
                finding_id="SARABX-BBB222",
                vuln_type=VulnerabilityType.SQLI,
                endpoint="/order",
                parameter="db:MySQL/MariaDB",
                severity=Severity.HIGH,
                confidence=0.85,
            ),
        ]
    )

    repo = FindingsRepository(db)
    assert repo.get_latest_scan() is not None
    assert repo.get_scan_summary("scan_v15").total_findings == 2

    with pytest.raises(StorageError, match="not found"):
        repo.update_verification_status("SARABX-MISSING", VerificationStatus.INCONCLUSIVE)

    # CLI: scans
    res_scans = runner.invoke(app, ["findings", "scans", "-c", str(cfg_path)])
    assert res_scans.exit_code == 0, res_scans.output
    assert "scan_v15" in res_scans.output

    # CLI: list (defaults to latest scan)
    res_list = runner.invoke(app, ["findings", "list", "-c", str(cfg_path)])
    assert res_list.exit_code == 0, res_list.output
    assert "SARABX-BBB222" in res_list.output

    # CLI: verify
    res_verify = runner.invoke(
        app,
        [
            "findings",
            "verify",
            "SARABX-BBB222",
            "--status",
            "verified",
            "--note",
            "Confirmed in local lab",
            "-c",
            str(cfg_path),
        ],
    )
    assert res_verify.exit_code == 0, res_verify.output
    assert "Verified in controlled testing" in res_verify.output

    # CLI: show
    res_show = runner.invoke(app, ["findings", "show", "SARABX-BBB222", "-c", str(cfg_path)])
    assert res_show.exit_code == 0, res_show.output
    updated = repo.get_finding("SARABX-BBB222")
    assert updated is not None
    assert "Confirmed in local lab" in updated.evidence
    assert "SARABX-BBB222" in res_show.output

"""Automated tests for SARABX V1.6 JSON, Markdown, HTML, and PDF reporting."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sarabx.analyzer import FindingsCorrelator
from sarabx.cli import app
from sarabx.config import SarabxSettings, StorageConfig
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import ConfigurationError
from sarabx.core.models import (
    EndpointRecord,
    FindingRecord,
    ScanSession,
    ScanType,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)
from sarabx.reporting import (
    ReportBundle,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_pdf_report,
)

runner = CliRunner()


def _sample_bundle(num_findings: int = 2) -> ReportBundle:
    scan = ScanSession(
        scan_id="rep_scan_01",
        target_url="http://127.0.0.1:8000/",
        scan_type=ScanType.ALL,
        allowed_domains=["127.0.0.1"],
        lab_mode=True,
        status="completed",
    )
    endpoints = [
        EndpointRecord(
            scan_id=scan.scan_id,
            url="http://127.0.0.1:8000/search",
            path="/search",
            method="GET",
            parameters=["q"],
            status_code=200,
        )
    ]
    findings = [
        FindingRecord(
            finding_id=f"SARABX-R{i:05d}",
            scan_id=scan.scan_id,
            vulnerability_type=VulnerabilityType.XSS if i % 2 == 0 else VulnerabilityType.SQLI,
            affected_url=f"http://127.0.0.1:8000/page{i}",
            endpoint=f"/page{i}",
            http_method="GET",
            parameter="dom:innerHTML" if i % 2 == 0 else "db:SQLite",
            detection_technique="Static/passive analysis",
            evidence="Observed snippet: <script>alert('escape-me')</script> in output.",
            severity=Severity.HIGH if i % 2 == 1 else Severity.MEDIUM,
            confidence_score=0.8,
            verification_status=VerificationStatus.POTENTIAL,
            remediation="Apply context-aware encoding and parameterized queries.",
        )
        for i in range(num_findings)
    ]
    summary = FindingsCorrelator().summarize(findings, scan_id=scan.scan_id)
    return ReportBundle(scan=scan, summary=summary, endpoints=endpoints, findings=findings)


def test_json_markdown_html_and_pdf_builders() -> None:
    bundle = _sample_bundle(num_findings=12)  # Forces multi-page PDF

    # JSON
    parsed_json = json.loads(render_json_report(bundle))
    assert parsed_json["scan"]["scan_id"] == "rep_scan_01"
    assert parsed_json["summary"]["total_findings"] == 12

    # Markdown
    md = render_markdown_report(bundle)
    assert "# SARABX Security Assessment Report" in md
    assert "SARABX-R00000" in md
    assert "| `GET` | `/search` | `q` | 200 |" in md

    # HTML (strict escaping against embedded script in evidence!)
    html_doc = render_html_report(bundle)
    assert "<!DOCTYPE html>" in html_doc
    assert "&lt;script&gt;alert(" in html_doc
    assert "<script>alert(" not in html_doc

    # PDF 1.4 multi-page structure
    pdf_bytes = render_pdf_report(bundle)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert b"xref\n" in pdf_bytes
    assert b"trailer\n" in pdf_bytes
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    assert b"/Count 2" in pdf_bytes or b"/Count 3" in pdf_bytes


def test_cli_report_generates_all_formats_from_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "sarabx.db"
    reports_dir = tmp_path / "reports"
    cfg_path = tmp_path / "cfg.json"
    SarabxSettings(
        storage=StorageConfig(database_path=db_path, reports_dir=reports_dir)
    ).save(cfg_path)

    bundle = _sample_bundle(num_findings=2)
    db = DatabaseManager(db_path)
    db.initialize()
    db.save_scan(bundle.scan)
    db.save_endpoints(bundle.endpoints)
    db.save_findings(bundle.findings)

    res = runner.invoke(app, ["report", "-c", str(cfg_path), "--format", "all"])
    assert res.exit_code == 0, res.output

    for ext in (".json", ".md", ".html", ".pdf"):
        out_file = reports_dir / f"sarabx-report-{bundle.scan.scan_id}{ext}"
        assert out_file.exists(), f"Missing report file: {out_file}"
        assert out_file.stat().st_size > 0

    bad = runner.invoke(app, ["report", "-c", str(cfg_path), "--format", "xml"])
    assert bad.exit_code == ConfigurationError.exit_code

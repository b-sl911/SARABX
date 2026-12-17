"""Automated tests for SARABX V1.3 static & passive XSS analysis modules."""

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
    ScanSession,
    ScanType,
    Severity,
    VerificationStatus,
)
from sarabx.scanner import AsyncRateLimiter, SafeHttpClient, ScopeGuard
from sarabx.xss import (
    PassiveXssAuditor,
    ReflectionContext,
    analyze_dom_sinks,
    audit_xss_headers,
    build_encoding_probe,
    classify_reflections,
    evaluate_encoding_response,
)

runner = CliRunner()


def test_classify_reflections_across_html_and_js_contexts() -> None:
    canary = "srx99aabb"
    html = f"""
    <html>
      <!-- comment {canary} -->
      <style>.box {{ content: "{canary}"; }}</style>
      <body>
        <p>Hello {canary}</p>
        <input value="{canary}">
        <a title='{canary}' onclick="run('{canary}')">Link</a>
        <script>
          const a = "{canary}";
          const b = '{canary}';
          const c = {canary};
        </script>
      </body>
    </html>
    """
    occurrences = classify_reflections(html, canary)
    contexts = [occ.context for occ in occurrences]

    assert ReflectionContext.HTML_COMMENT in contexts
    assert ReflectionContext.STYLE_BLOCK in contexts
    assert ReflectionContext.HTML_TEXT in contexts
    assert ReflectionContext.HTML_ATTRIBUTE_DOUBLE in contexts
    assert ReflectionContext.HTML_ATTRIBUTE_SINGLE in contexts
    assert ReflectionContext.EVENT_HANDLER_ATTR in contexts
    assert ReflectionContext.SCRIPT_STRING_DOUBLE in contexts
    assert ReflectionContext.SCRIPT_STRING_SINGLE in contexts
    assert ReflectionContext.SCRIPT_BLOCK in contexts


def test_encoding_evaluation_distinguishes_encoded_vs_raw() -> None:
    probe = build_encoding_probe("abc123")

    safe_html = f"<p>{probe.prefix}&lt;&gt;&quot;&#x27;/{probe.suffix}</p>"
    safe_res = evaluate_encoding_response(safe_html, probe, ReflectionContext.HTML_TEXT)
    assert safe_res.is_context_dangerous is False
    assert "<" in safe_res.encoded_chars
    assert ">" in safe_res.encoded_chars

    raw_html = f"<p>{probe.prefix}<>\"'/{probe.suffix}</p>"
    raw_res = evaluate_encoding_response(raw_html, probe, ReflectionContext.HTML_TEXT)
    assert raw_res.is_context_dangerous is True
    assert "<" in raw_res.unencoded_chars
    assert ">" in raw_res.unencoded_chars

    escaped_js = f'<script>var x = "{probe.prefix}<>\\"\'/{probe.suffix}";</script>'
    js_res = evaluate_encoding_response(escaped_js, probe, ReflectionContext.SCRIPT_STRING_DOUBLE)
    assert '"' in js_res.encoded_chars


def test_static_dom_sink_analysis() -> None:
    html = """
    <html><body>
      <script>
        const params = new URLSearchParams(location.search);
        document.getElementById("out").innerHTML = params.get("name");
      </script>
      <script>
        document.getElementById("static").innerHTML = "<b>Hello</b>";
      </script>
    </body></html>
    """
    high_signal = analyze_dom_sinks(html, include_without_source=False)
    assert len(high_signal) == 1
    assert high_signal[0].sink == "innerHTML"
    assert high_signal[0].has_user_source is True
    assert "location.search" in high_signal[0].sources

    all_sinks = analyze_dom_sinks(html, include_without_source=True)
    assert len(all_sinks) == 2


def test_audit_xss_headers_flags_missing_and_weak_csp() -> None:
    missing = audit_xss_headers({"content-type": "text/html"})
    header_names = {issue.header_name for issue in missing}
    assert "Content-Security-Policy" in header_names
    assert "X-Content-Type-Options" in header_names

    weak = audit_xss_headers(
        {
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff",
        }
    )
    assert len(weak) == 1
    assert "'unsafe-inline'" in weak[0].issue

    strict = audit_xss_headers(
        {
            "Content-Security-Policy": "default-src 'self'; object-src 'none'",
            "X-Content-Type-Options": "nosniff",
        }
    )
    assert strict == []


@pytest.mark.asyncio
async def test_passive_xss_auditor_and_findings_persistence(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = """
        <html><body>
          <script>
            const q = location.hash.slice(1);
            document.write(q);
          </script>
        </body></html>
        """
        return httpx.Response(
            200,
            text=body,
            headers={"content-type": "text/html"},
            request=request,
        )

    scope = ScopeConfig(authorized=True, allowed_domains=["127.0.0.1"], lab_mode=True)
    limits = RequestLimitsConfig(max_requests=20, requests_per_second=50.0, concurrency=2)
    guard = ScopeGuard(scope)
    limiter = AsyncRateLimiter(limits)

    endpoints = [
        EndpointRecord(
            scan_id="scan_xss_1",
            url="http://127.0.0.1:8000/page",
            path="/page",
            method="GET",
        )
    ]

    async with SafeHttpClient(
        guard, limiter, limits, transport=httpx.MockTransport(handler)
    ) as client:
        auditor = PassiveXssAuditor()
        result = await auditor.audit_endpoints(client, guard, endpoints, scan_id="scan_xss_1")

    assert result.targets_audited == 1
    assert any(f.parameter == "dom:document.write" for f in result.findings)
    assert any(f.parameter == "header:Content-Security-Policy" for f in result.findings)
    assert all(f.verification_status == VerificationStatus.POTENTIAL for f in result.findings)
    assert any(f.severity == Severity.MEDIUM for f in result.findings)

    # Verify SQLite findings persistence.
    db = DatabaseManager(tmp_path / "sarabx.db")
    db.initialize()
    db.save_scan(
        ScanSession(
            scan_id="scan_xss_1",
            target_url="http://127.0.0.1:8000/page",
            scan_type=ScanType.XSS,
            allowed_domains=["127.0.0.1"],
            lab_mode=True,
        )
    )
    saved_count = db.save_findings(result.findings)
    assert saved_count == len(result.findings)
    loaded = db.list_findings("scan_xss_1")
    assert len(loaded) == len(result.findings)


def test_cli_audit_xss_local_file(tmp_path: Path) -> None:
    sample_html = tmp_path / "page.html"
    sample_html.write_text(
        "<script>const x = location.hash; el.innerHTML = x;</script>",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "cfg.json"
    db_path = tmp_path / "audit.db"
    json_out = tmp_path / "xss_audit.json"

    SarabxSettings(storage=StorageConfig(database_path=db_path)).save(cfg_path)

    res = runner.invoke(
        app,
        [
            "audit-xss",
            "--file",
            str(sample_html),
            "-c",
            str(cfg_path),
            "--json-out",
            str(json_out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "dom:innerHTML" in res.output
    assert json_out.exists()

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert len(payload["findings"]) == 1
    assert DatabaseManager(db_path).list_findings(payload["scan_id"])

"""Passive and static Cross-Site Scripting (XSS) auditor for SARABX (V1.3).

Performs strictly passive/static analysis of local HTML files or normal
in-scope GET responses:
  1. Static DOM source-to-sink analysis inside inline ``<script>`` blocks.
  2. Defensive HTTP response header auditing (CSP and X-Content-Type-Options).

Zero active payload injection or untrusted JavaScript execution is performed.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from sarabx.core.exceptions import NetworkError, RateLimitError, ScopeViolationError
from sarabx.core.logging import get_logger
from sarabx.core.models import (
    EndpointRecord,
    FindingRecord,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import SafeHttpClient
from sarabx.scanner.scope import ScopeGuard
from sarabx.xss.dom_sinks import analyze_dom_sinks
from sarabx.xss.headers import audit_xss_headers

logger = get_logger("xss.auditor")


class PassiveXssConfig(BaseModel):
    """Configuration flags for passive XSS and header auditing."""

    check_dom_sinks: bool = Field(default=True)
    include_sinks_without_source: bool = Field(default=False)
    check_security_headers: bool = Field(default=True)


class PassiveXssResult(BaseModel):
    """Structured output of a passive XSS audit run."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    targets_audited: int
    findings: list[FindingRecord] = Field(default_factory=list)
    stopped_reason: str | None = None


class PassiveXssAuditor:
    """Strictly passive/static XSS auditor for local HTML files and normal GET responses."""

    def __init__(self, config: PassiveXssConfig | None = None) -> None:
        self._config = config or PassiveXssConfig()

    def audit_html(
        self,
        html: str,
        *,
        url: str,
        scan_id: str,
        headers: dict[str, str] | None = None,
    ) -> list[FindingRecord]:
        """Statically audit an HTML document and optional HTTP response headers."""
        findings: list[FindingRecord] = []
        path = urlsplit(url).path or "/"

        if self._config.check_dom_sinks:
            dom_matches = analyze_dom_sinks(
                html,
                include_without_source=self._config.include_sinks_without_source,
            )
            for match in dom_matches:
                if match.has_user_source:
                    sources_str = ", ".join(match.sources)
                    severity = Severity.MEDIUM
                    confidence = 0.65
                    status = VerificationStatus.POTENTIAL
                    evidence = (
                        f"Line {match.line_number}: inline script references DOM source(s) "
                        f"[{sources_str}] alongside dangerous sink '{match.sink}'. "
                        f"Snippet: {match.snippet}"
                    )
                else:
                    severity = Severity.LOW
                    confidence = 0.35
                    status = VerificationStatus.INCONCLUSIVE
                    evidence = (
                        f"Line {match.line_number}: inline script uses dangerous DOM sink "
                        f"'{match.sink}' (no obvious DOM source in same block). "
                        f"Snippet: {match.snippet}"
                    )

                findings.append(
                    FindingRecord(
                        scan_id=scan_id,
                        vulnerability_type=VulnerabilityType.XSS,
                        affected_url=url,
                        endpoint=path,
                        http_method="GET",
                        parameter=f"dom:{match.sink}",
                        detection_technique="Static DOM source-to-sink analysis",
                        evidence=evidence,
                        severity=severity,
                        confidence_score=confidence,
                        verification_status=status,
                        remediation=(
                            f"Avoid passing untrusted data to '{match.sink}'. Prefer safe DOM "
                            "APIs such as textContent/createTextNode, or sanitize HTML with a "
                            "vetted library (e.g., DOMPurify) and enforce a strict CSP."
                        ),
                    )
                )

        if self._config.check_security_headers and headers is not None:
            for issue in audit_xss_headers(headers):
                findings.append(
                    FindingRecord(
                        scan_id=scan_id,
                        vulnerability_type=VulnerabilityType.XSS,
                        affected_url=url,
                        endpoint=path,
                        http_method="GET",
                        parameter=f"header:{issue.header_name}",
                        detection_technique="Passive XSS defense header audit",
                        evidence=issue.evidence,
                        severity=issue.severity,
                        confidence_score=issue.confidence_score,
                        verification_status=VerificationStatus.POTENTIAL,
                        remediation=issue.remediation,
                    )
                )

        return findings

    def audit_file(self, file_path: Path, *, scan_id: str | None = None) -> PassiveXssResult:
        """Statically audit a local HTML or template file without any network I/O."""
        active_scan_id = scan_id or uuid4().hex[:12]
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings = self.audit_html(
            content,
            url=f"file://{file_path.as_posix()}",
            scan_id=active_scan_id,
            headers=None,
        )
        return PassiveXssResult(
            scan_id=active_scan_id,
            targets_audited=1,
            findings=findings,
        )

    async def audit_endpoints(
        self,
        http_client: SafeHttpClient,
        scope_guard: ScopeGuard,
        endpoints: Sequence[EndpointRecord],
        *,
        scan_id: str | None = None,
        emergency_stop: EmergencyStop | None = None,
    ) -> PassiveXssResult:
        """Passively audit normal GET responses for discovered in-scope endpoints."""
        scope_guard.validate_policy()
        active_scan_id = scan_id or uuid4().hex[:12]
        findings: list[FindingRecord] = []
        audited_urls: set[str] = set()
        stopped_reason: str | None = None

        for ep in endpoints:
            if emergency_stop is not None:
                emergency_stop.check()

            if ep.method.upper() != "GET" or ep.url in audited_urls:
                continue
            if not scope_guard.is_in_scope(ep.url):
                continue

            try:
                response = await http_client.get(ep.url)
            except RateLimitError:
                stopped_reason = "rate_limit_reached"
                logger.warning("Passive XSS audit halted: configured request budget reached.")
                break
            except (NetworkError, ScopeViolationError) as exc:
                logger.warning("Skipping %s during passive XSS audit: %s", ep.url, exc)
                continue

            audited_urls.add(ep.url)
            if "html" in response.content_type.lower() or not response.content_type:
                findings.extend(
                    self.audit_html(
                        response.text,
                        url=response.final_url,
                        scan_id=active_scan_id,
                        headers=response.headers,
                    )
                )

        return PassiveXssResult(
            scan_id=active_scan_id,
            targets_audited=len(audited_urls),
            findings=findings,
            stopped_reason=stopped_reason,
        )

"""Strictly passive SQL Injection error-disclosure auditor for SARABX (V1.4).

Inspects local files (captured responses or logs) or normal in-scope GET
responses for leaked database error fingerprints without sending any SQL
injection payloads, automated exploitation, or destructive queries.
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
from sarabx.sqli.fingerprints import detect_sql_errors

logger = get_logger("sqli.auditor")


class PassiveSqliResult(BaseModel):
    """Structured output of a passive SQLi error-fingerprint audit run."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    targets_audited: int
    findings: list[FindingRecord] = Field(default_factory=list)
    stopped_reason: str | None = None


class PassiveSqliAuditor:
    """Strictly passive SQL error-fingerprint auditor."""

    def audit_text(
        self,
        text: str,
        *,
        url: str,
        scan_id: str,
        status_code: int | None = None,
    ) -> list[FindingRecord]:
        """Passively scan response or log text for leaked database error signatures."""
        matches = detect_sql_errors(text)
        if not matches:
            return []

        path = urlsplit(url).path or "/"
        findings: list[FindingRecord] = []

        for match in matches:
            severity = (
                Severity.HIGH
                if "syntax" in match.pattern_name or "unclosed_quote" in match.pattern_name
                else Severity.MEDIUM
            )
            status_note = f" (HTTP {status_code})" if status_code is not None else ""
            evidence = (
                f"Line {match.line_number}: detected {match.engine.value} error signature "
                f"[{match.pattern_name}]{status_note}: "
                f"{match.matched_text!r}. Snippet: {match.snippet}"
            )
            findings.append(
                FindingRecord(
                    scan_id=scan_id,
                    vulnerability_type=VulnerabilityType.SQLI,
                    affected_url=url,
                    endpoint=path,
                    http_method="GET",
                    parameter=f"db:{match.engine.value}",
                    detection_technique="Passive database error-fingerprint analysis",
                    evidence=evidence,
                    severity=severity,
                    confidence_score=match.confidence_score,
                    verification_status=VerificationStatus.POTENTIAL,
                    remediation=(
                        "Use parameterized queries / prepared statements for all database access, "
                        "validate input types strictly, and disable verbose database error "
                        "disclosure in HTTP responses."
                    ),
                )
            )

        return findings

    def audit_file(self, file_path: Path, *, scan_id: str | None = None) -> PassiveSqliResult:
        """Passively audit a local response snapshot, HTML page, or log file."""
        active_scan_id = scan_id or uuid4().hex[:12]
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings = self.audit_text(
            content,
            url=f"file://{file_path.as_posix()}",
            scan_id=active_scan_id,
        )
        return PassiveSqliResult(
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
    ) -> PassiveSqliResult:
        """Passively inspect normal GET responses for discovered in-scope endpoints."""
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
                logger.warning("Passive SQLi audit halted: configured request budget reached.")
                break
            except (NetworkError, ScopeViolationError) as exc:
                logger.warning("Skipping %s during passive SQLi audit: %s", ep.url, exc)
                continue

            audited_urls.add(ep.url)
            findings.extend(
                self.audit_text(
                    response.text,
                    url=response.final_url,
                    scan_id=active_scan_id,
                    status_code=response.status_code,
                )
            )

        return PassiveSqliResult(
            scan_id=active_scan_id,
            targets_audited=len(audited_urls),
            findings=findings,
            stopped_reason=stopped_reason,
        )

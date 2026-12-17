"""Passive HTTP response header auditor for XSS defense-in-depth controls."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from sarabx.core.models import Severity


class HeaderAuditIssue(BaseModel):
    """Defensive finding for a missing or weak XSS-mitigation HTTP header."""

    model_config = ConfigDict(frozen=True)

    header_name: str
    issue: str
    evidence: str
    severity: Severity
    confidence_score: float
    remediation: str


def audit_xss_headers(headers: dict[str, str]) -> list[HeaderAuditIssue]:
    """Audit normalized HTTP response headers for XSS defense-in-depth weaknesses."""
    normalized = {k.lower(): v for k, v in headers.items()}
    issues: list[HeaderAuditIssue] = []

    csp = normalized.get("content-security-policy", "").strip()
    if not csp:
        issues.append(
            HeaderAuditIssue(
                header_name="Content-Security-Policy",
                issue="Missing Content-Security-Policy header",
                evidence="HTTP response does not include a Content-Security-Policy header.",
                severity=Severity.LOW,
                confidence_score=0.75,
                remediation=(
                    "Define a strict Content-Security-Policy header (for example using "
                    "nonces/hashes for scripts and disallowing unsafe-inline/unsafe-eval)."
                ),
            )
        )
    else:
        csp_lower = csp.lower()
        weak_directives: list[str] = []
        if "'unsafe-inline'" in csp_lower:
            weak_directives.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak_directives.append("'unsafe-eval'")
        if weak_directives:
            joined = ", ".join(weak_directives)
            issues.append(
                HeaderAuditIssue(
                    header_name="Content-Security-Policy",
                    issue=f"Weak Content-Security-Policy directive(s): {joined}",
                    evidence=f"Observed Content-Security-Policy: {csp[:180]}",
                    severity=Severity.LOW,
                    confidence_score=0.8,
                    remediation=(
                        "Remove 'unsafe-inline' and 'unsafe-eval' from Content-Security-Policy "
                        "and adopt script nonces or strict hashes instead."
                    ),
                )
            )

    xcto = normalized.get("x-content-type-options", "").strip().lower()
    if xcto != "nosniff":
        issues.append(
            HeaderAuditIssue(
                header_name="X-Content-Type-Options",
                issue="Missing or invalid X-Content-Type-Options header",
                evidence=(
                    f"Observed X-Content-Type-Options: {xcto!r}"
                    if xcto
                    else "HTTP response does not set X-Content-Type-Options: nosniff."
                ),
                severity=Severity.INFO,
                confidence_score=0.8,
                remediation="Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
            )
        )

    return issues

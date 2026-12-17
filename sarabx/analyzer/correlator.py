"""Evidence normalization, deduplication, filtering, and summary correlation (V1.5)."""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from sarabx.core.models import (
    FindingRecord,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}

_STATUS_PRIORITY: dict[VerificationStatus, int] = {
    VerificationStatus.INCONCLUSIVE: 1,
    VerificationStatus.POTENTIAL: 2,
    VerificationStatus.VERIFIED_CONTROLLED: 3,
}


class FindingsSummary(BaseModel):
    """Aggregated statistics for a collection of security findings."""

    model_config = ConfigDict(frozen=True)

    scan_id: str | None = None
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_type: dict[str, int] = Field(default_factory=dict)
    by_verification_status: dict[str, int] = Field(default_factory=dict)
    highest_severity: Severity | None = None
    average_confidence: float = 0.0


def normalize_evidence_text(evidence: str, max_length: int = 800) -> str:
    """Normalize whitespace and cap evidence text length cleanly."""
    cleaned = " ".join(evidence.replace("\r", " ").replace("\n", " ").split())
    if len(cleaned) <= max_length:
        return cleaned
    return f"{cleaned[: max_length - 3].rstrip()}..."


class FindingsCorrelator:
    """Deduplicates, filters, sorts, and summarizes ``FindingRecord`` collections."""

    @staticmethod
    def deduplication_key(finding: FindingRecord) -> tuple[str, str, str, str, str]:
        """Return the canonical identity key for deduplicating equivalent findings."""
        return (
            finding.vulnerability_type.value,
            finding.endpoint.strip(),
            finding.http_method.upper(),
            finding.parameter.strip().lower(),
            finding.detection_technique.strip().lower(),
        )

    def deduplicate(self, findings: Sequence[FindingRecord]) -> list[FindingRecord]:
        """Merge duplicate findings while preserving highest severity, confidence, and evidence."""
        merged: dict[tuple[str, str, str, str, str], FindingRecord] = {}

        for raw in findings:
            normalized = raw.model_copy(
                update={"evidence": normalize_evidence_text(raw.evidence)}
            )
            key = self.deduplication_key(normalized)
            existing = merged.get(key)
            if existing is None:
                merged[key] = normalized
                continue

            best_severity = (
                normalized.severity
                if SEVERITY_RANK[normalized.severity] > SEVERITY_RANK[existing.severity]
                else existing.severity
            )
            best_confidence = max(existing.confidence_score, normalized.confidence_score)
            best_status = (
                normalized.verification_status
                if _STATUS_PRIORITY[normalized.verification_status]
                > _STATUS_PRIORITY[existing.verification_status]
                else existing.verification_status
            )
            best_evidence = (
                normalized.evidence
                if len(normalized.evidence) > len(existing.evidence)
                else existing.evidence
            )
            merged[key] = existing.model_copy(
                update={
                    "severity": best_severity,
                    "confidence_score": best_confidence,
                    "verification_status": best_status,
                    "evidence": best_evidence,
                }
            )

        return self.sort_findings(list(merged.values()))

    @staticmethod
    def sort_findings(findings: Sequence[FindingRecord]) -> list[FindingRecord]:
        """Sort findings deterministically by severity (desc), confidence (desc), then location."""
        return sorted(
            findings,
            key=lambda f: (
                -SEVERITY_RANK[f.severity],
                -f.confidence_score,
                f.endpoint,
                f.parameter,
                f.finding_id,
            ),
        )

    def filter_findings(
        self,
        findings: Sequence[FindingRecord],
        *,
        min_confidence: float = 0.0,
        min_severity: Severity | None = None,
        vulnerability_type: VulnerabilityType | None = None,
        verification_status: VerificationStatus | None = None,
    ) -> list[FindingRecord]:
        """Filter findings by confidence, minimum severity, type, or verification status."""
        min_rank = SEVERITY_RANK[min_severity] if min_severity is not None else 0
        filtered: list[FindingRecord] = []

        for finding in findings:
            if finding.confidence_score < min_confidence:
                continue
            if SEVERITY_RANK[finding.severity] < min_rank:
                continue
            if (
                vulnerability_type is not None
                and finding.vulnerability_type != vulnerability_type
            ):
                continue
            if (
                verification_status is not None
                and finding.verification_status != verification_status
            ):
                continue
            filtered.append(finding)

        return self.sort_findings(filtered)

    def summarize(
        self,
        findings: Sequence[FindingRecord],
        *,
        scan_id: str | None = None,
    ) -> FindingsSummary:
        """Compute aggregate severity, vulnerability-type, and verification counts."""
        by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}
        by_type: dict[str, int] = {vt.value: 0 for vt in VulnerabilityType}
        by_status: dict[str, int] = {st.value: 0 for st in VerificationStatus}

        if not findings:
            return FindingsSummary(
                scan_id=scan_id,
                total_findings=0,
                by_severity=by_severity,
                by_type=by_type,
                by_verification_status=by_status,
                highest_severity=None,
                average_confidence=0.0,
            )

        highest: Severity | None = None
        total_conf = 0.0

        for f in findings:
            by_severity[f.severity.value] += 1
            by_type[f.vulnerability_type.value] += 1
            by_status[f.verification_status.value] += 1
            total_conf += f.confidence_score
            if highest is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[highest]:
                highest = f.severity

        return FindingsSummary(
            scan_id=scan_id,
            total_findings=len(findings),
            by_severity=by_severity,
            by_type=by_type,
            by_verification_status=by_status,
            highest_severity=highest,
            average_confidence=round(total_conf / len(findings), 4),
        )

"""High-level SQLite repository for scans, correlated findings, and verification state."""

from __future__ import annotations

from sarabx.analyzer.correlator import (
    FindingsCorrelator,
    FindingsSummary,
    normalize_evidence_text,
)
from sarabx.core.database import DatabaseManager
from sarabx.core.exceptions import StorageError
from sarabx.core.models import (
    EndpointRecord,
    FindingRecord,
    ScanSession,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)


class FindingsRepository:
    """Coordinates SQLite persistence with evidence correlation and verification workflows."""

    def __init__(
        self,
        db: DatabaseManager,
        *,
        correlator: FindingsCorrelator | None = None,
    ) -> None:
        self._db = db
        self._correlator = correlator or FindingsCorrelator()

    def ensure_initialized(self) -> None:
        """Ensure the underlying SQLite schema exists."""
        self._db.initialize()

    def list_scans(self, limit: int = 50) -> list[ScanSession]:
        """List recent scan sessions ordered newest-first."""
        self.ensure_initialized()
        return self._db.list_scans(limit=limit)

    def get_latest_scan(self) -> ScanSession | None:
        """Return the most recent scan session, or None if the database is empty."""
        scans = self.list_scans(limit=1)
        return scans[0] if scans else None

    def get_scan(self, scan_id: str) -> ScanSession | None:
        """Return a specific scan session by ID."""
        self.ensure_initialized()
        return self._db.get_scan(scan_id)

    def get_endpoints(self, scan_id: str) -> list[EndpointRecord]:
        """Return all discovered endpoints for ``scan_id``."""
        self.ensure_initialized()
        return self._db.list_endpoints(scan_id)

    def get_finding(self, finding_id: str) -> FindingRecord | None:
        """Return a single finding by ``finding_id``."""
        self.ensure_initialized()
        return self._db.get_finding(finding_id)

    def get_scan_findings(
        self,
        scan_id: str,
        *,
        deduplicate: bool = True,
        min_confidence: float = 0.0,
        min_severity: Severity | None = None,
        vulnerability_type: VulnerabilityType | None = None,
        verification_status: VerificationStatus | None = None,
    ) -> list[FindingRecord]:
        """Retrieve, optionally deduplicate, and filter findings for ``scan_id``."""
        self.ensure_initialized()
        raw = self._db.list_findings(scan_id)
        items = self._correlator.deduplicate(raw) if deduplicate else raw
        return self._correlator.filter_findings(
            items,
            min_confidence=min_confidence,
            min_severity=min_severity,
            vulnerability_type=vulnerability_type,
            verification_status=verification_status,
        )

    def get_scan_summary(self, scan_id: str, *, deduplicate: bool = True) -> FindingsSummary:
        """Return aggregated counts and confidence metrics for ``scan_id``."""
        findings = self.get_scan_findings(scan_id, deduplicate=deduplicate)
        return self._correlator.summarize(findings, scan_id=scan_id)

    def update_verification_status(
        self,
        finding_id: str,
        status: VerificationStatus,
        *,
        note: str | None = None,
    ) -> FindingRecord:
        """Update a finding's verification state and optionally append a researcher note."""
        self.ensure_initialized()
        existing = self._db.get_finding(finding_id)
        if existing is None:
            raise StorageError(f"Finding not found: {finding_id}")

        updated_evidence: str | None = None
        if note is not None and note.strip():
            combined = f"{existing.evidence} | Verification note: {note.strip()}"
            updated_evidence = normalize_evidence_text(combined)

        changed = self._db.update_finding_verification(
            finding_id,
            status,
            evidence=updated_evidence,
        )
        if not changed:
            raise StorageError(f"Failed to update verification status for {finding_id}")

        refreshed = self._db.get_finding(finding_id)
        if refreshed is None:
            raise StorageError(f"Finding disappeared after update: {finding_id}")
        return refreshed

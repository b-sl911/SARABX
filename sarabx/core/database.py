"""SQLite persistence foundation for SARABX.

Manages schema initialization and safe connections for storing scan sessions,
endpoint inventories, and evidence-backed findings.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from sarabx.core.exceptions import StorageError
from sarabx.core.models import (
    EndpointRecord,
    FindingRecord,
    ScanSession,
    ScanType,
    Severity,
    VerificationStatus,
    VulnerabilityType,
)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    allowed_domains TEXT NOT NULL,
    lab_mode INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    url TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    parameters TEXT NOT NULL,
    status_code INTEGER,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    vulnerability_type TEXT NOT NULL,
    affected_url TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    http_method TEXT NOT NULL,
    parameter TEXT NOT NULL,
    detection_technique TEXT NOT NULL,
    evidence TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    verification_status TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    remediation TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_endpoints_scan_id ON endpoints(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_vuln_type ON findings(vulnerability_type);
"""


class DatabaseManager:
    """Manages the local SQLite database used by SARABX."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def initialize(self) -> None:
        """Create parent directories and initialize the SQLite schema."""
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with self.connect() as conn:
                conn.executescript(SCHEMA_SQL)
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to initialize database at {self.db_path}: {exc}") from exc

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured SQLite connection with automatic commit/rollback."""
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            if conn is not None:
                conn.rollback()
            raise StorageError(f"Database operation failed: {exc}") from exc
        finally:
            if conn is not None:
                conn.close()

    def list_tables(self) -> list[str]:
        """Return the sorted list of user tables present in the database."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        return sorted(str(row["name"]) for row in rows)

    def save_scan(self, session: ScanSession) -> None:
        """Insert or update a ``ScanSession`` record."""
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, target_url, scan_type, allowed_domains,
                    lab_mode, started_at, completed_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    completed_at = excluded.completed_at,
                    status = excluded.status
                """,
                (
                    session.scan_id,
                    session.target_url,
                    session.scan_type.value,
                    json.dumps(session.allowed_domains),
                    1 if session.lab_mode else 0,
                    session.started_at.isoformat(),
                    session.completed_at.isoformat() if session.completed_at else None,
                    session.status,
                ),
            )

    def get_scan(self, scan_id: str) -> ScanSession | None:
        """Retrieve a ``ScanSession`` by its identifier, or None if not found."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return ScanSession(
            scan_id=str(row["scan_id"]),
            target_url=str(row["target_url"]),
            scan_type=ScanType(str(row["scan_type"])),
            allowed_domains=list(json.loads(str(row["allowed_domains"]))),
            lab_mode=bool(row["lab_mode"]),
            started_at=datetime.fromisoformat(str(row["started_at"])),
            completed_at=(
                datetime.fromisoformat(str(row["completed_at"]))
                if row["completed_at"] is not None
                else None
            ),
            status=str(row["status"]),
        )

    def save_endpoints(self, endpoints: Sequence[EndpointRecord]) -> int:
        """Persist a sequence of ``EndpointRecord`` entries and return count saved."""
        if not endpoints:
            return 0
        rows = [
            (
                ep.endpoint_id,
                ep.scan_id,
                ep.url,
                ep.path,
                ep.method,
                json.dumps(ep.parameters),
                ep.status_code,
                ep.discovered_at.isoformat(),
            )
            for ep in endpoints
        ]
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO endpoints (
                    endpoint_id, scan_id, url, path, method,
                    parameters, status_code, discovered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    parameters = excluded.parameters,
                    status_code = excluded.status_code
                """,
                rows,
            )
        return len(rows)

    def list_endpoints(self, scan_id: str) -> list[EndpointRecord]:
        """Return all persisted ``EndpointRecord`` entries for a scan session."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM endpoints WHERE scan_id = ? ORDER BY path, method, url",
                (scan_id,),
            ).fetchall()
        return [
            EndpointRecord(
                endpoint_id=str(row["endpoint_id"]),
                scan_id=str(row["scan_id"]),
                url=str(row["url"]),
                path=str(row["path"]),
                method=str(row["method"]),
                parameters=list(json.loads(str(row["parameters"]))),
                status_code=int(row["status_code"]) if row["status_code"] is not None else None,
                discovered_at=datetime.fromisoformat(str(row["discovered_at"])),
            )
            for row in rows
        ]

    def save_findings(self, findings: Sequence[FindingRecord]) -> int:
        """Persist a sequence of ``FindingRecord`` entries and return count saved."""
        if not findings:
            return 0
        rows = [
            (
                f.finding_id,
                f.scan_id,
                f.vulnerability_type.value,
                f.affected_url,
                f.endpoint,
                f.http_method,
                f.parameter,
                f.detection_technique,
                f.evidence,
                f.severity.value,
                f.confidence_score,
                f.verification_status.value,
                f.timestamp.isoformat(),
                f.remediation,
            )
            for f in findings
        ]
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO findings (
                    finding_id, scan_id, vulnerability_type, affected_url,
                    endpoint, http_method, parameter, detection_technique,
                    evidence, severity, confidence_score, verification_status,
                    timestamp, remediation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    evidence = excluded.evidence,
                    severity = excluded.severity,
                    confidence_score = excluded.confidence_score,
                    verification_status = excluded.verification_status
                """,
                rows,
            )
        return len(rows)

    def list_findings(self, scan_id: str) -> list[FindingRecord]:
        """Return all persisted ``FindingRecord`` entries for a scan session."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY timestamp, finding_id",
                (scan_id,),
            ).fetchall()
        return [
            FindingRecord(
                finding_id=str(row["finding_id"]),
                scan_id=str(row["scan_id"]),
                vulnerability_type=VulnerabilityType(str(row["vulnerability_type"])),
                affected_url=str(row["affected_url"]),
                endpoint=str(row["endpoint"]),
                http_method=str(row["http_method"]),
                parameter=str(row["parameter"]),
                detection_technique=str(row["detection_technique"]),
                evidence=str(row["evidence"]),
                severity=Severity(str(row["severity"])),
                confidence_score=float(row["confidence_score"]),
                verification_status=VerificationStatus(str(row["verification_status"])),
                timestamp=datetime.fromisoformat(str(row["timestamp"])),
                remediation=str(row["remediation"]),
            )
            for row in rows
        ]

    def list_scans(self, limit: int = 50) -> list[ScanSession]:
        """Return recent ``ScanSession`` records ordered newest-first."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            ScanSession(
                scan_id=str(row["scan_id"]),
                target_url=str(row["target_url"]),
                scan_type=ScanType(str(row["scan_type"])),
                allowed_domains=list(json.loads(str(row["allowed_domains"]))),
                lab_mode=bool(row["lab_mode"]),
                started_at=datetime.fromisoformat(str(row["started_at"])),
                completed_at=(
                    datetime.fromisoformat(str(row["completed_at"]))
                    if row["completed_at"] is not None
                    else None
                ),
                status=str(row["status"]),
            )
            for row in rows
        ]

    def get_finding(self, finding_id: str) -> FindingRecord | None:
        """Retrieve a single ``FindingRecord`` by ID, or None if not found."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
        if row is None:
            return None
        return FindingRecord(
            finding_id=str(row["finding_id"]),
            scan_id=str(row["scan_id"]),
            vulnerability_type=VulnerabilityType(str(row["vulnerability_type"])),
            affected_url=str(row["affected_url"]),
            endpoint=str(row["endpoint"]),
            http_method=str(row["http_method"]),
            parameter=str(row["parameter"]),
            detection_technique=str(row["detection_technique"]),
            evidence=str(row["evidence"]),
            severity=Severity(str(row["severity"])),
            confidence_score=float(row["confidence_score"]),
            verification_status=VerificationStatus(str(row["verification_status"])),
            timestamp=datetime.fromisoformat(str(row["timestamp"])),
            remediation=str(row["remediation"]),
        )

    def update_finding_verification(
        self,
        finding_id: str,
        status: VerificationStatus,
        *,
        evidence: str | None = None,
    ) -> bool:
        """Update the verification status (and optionally evidence) of a finding."""
        with self.connect() as conn:
            if evidence is not None:
                cur = conn.execute(
                    "UPDATE findings SET verification_status = ?, evidence = ? "
                    "WHERE finding_id = ?",
                    (status.value, evidence, finding_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE findings SET verification_status = ? WHERE finding_id = ?",
                    (status.value, finding_id),
                )
        return cur.rowcount > 0

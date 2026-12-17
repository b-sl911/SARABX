"""Core domain models and enumerations for SARABX.

These Pydantic v2 models define the canonical data contracts shared across
discovery, XSS analysis, SQLi analysis, storage, and reporting modules.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


class VulnerabilityType(StrEnum):
    """Vulnerability categories supported exclusively by SARABX."""

    XSS = "XSS"
    SQLI = "SQLi"


class ScanType(StrEnum):
    """Supported scan execution modes."""

    XSS = "xss"
    SQLI = "sqli"
    ALL = "all"


class Severity(StrEnum):
    """Finding severity classification."""

    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class VerificationStatus(StrEnum):
    """Strict verification states to prevent unverified findings from appearing confirmed."""

    POTENTIAL = "Potential"
    VERIFIED_CONTROLLED = "Verified in controlled testing"
    INCONCLUSIVE = "Inconclusive"


class ScanSession(BaseModel):
    """Metadata for a single authorized research scan session."""

    scan_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    target_url: str
    scan_type: ScanType
    allowed_domains: list[str] = Field(default_factory=list)
    lab_mode: bool = False
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    status: str = "initialized"


class EndpointRecord(BaseModel):
    """Normalized in-scope endpoint discovered during inventory."""

    endpoint_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    scan_id: str
    url: str
    path: str
    method: str = "GET"
    parameters: list[str] = Field(default_factory=list)
    status_code: int | None = None
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FindingRecord(BaseModel):
    """Structured security finding with strict evidence and verification fields."""

    finding_id: str = Field(default_factory=lambda: f"SARABX-{uuid4().hex[:8].upper()}")
    scan_id: str
    vulnerability_type: VulnerabilityType
    affected_url: str
    endpoint: str
    http_method: str
    parameter: str
    detection_technique: str
    evidence: str
    severity: Severity
    confidence_score: float = Field(ge=0.0, le=1.0)
    verification_status: VerificationStatus = VerificationStatus.POTENTIAL
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    remediation: str

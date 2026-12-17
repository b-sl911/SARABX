"""Canonical report bundle model and supported export formats for SARABX (V1.6)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from sarabx import __brand__, __title__, __version__
from sarabx.analyzer.correlator import FindingsSummary
from sarabx.core.models import EndpointRecord, FindingRecord, ScanSession


class ReportFormat(StrEnum):
    """Supported SARABX report export formats."""

    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    PDF = "pdf"


class ReportBundle(BaseModel):
    """Self-contained snapshot of a scan session, endpoints, summary, and findings."""

    model_config = ConfigDict(frozen=True)

    tool_name: str = __title__
    brand_name: str = __brand__
    version: str = __version__
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scan: ScanSession
    summary: FindingsSummary
    endpoints: list[EndpointRecord] = Field(default_factory=list)
    findings: list[FindingRecord] = Field(default_factory=list)

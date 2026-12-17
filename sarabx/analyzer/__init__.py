"""Evidence correlation, deduplication, and findings repository package (V1.5)."""

from __future__ import annotations

from sarabx.analyzer.correlator import (
    SEVERITY_RANK,
    FindingsCorrelator,
    FindingsSummary,
    normalize_evidence_text,
)
from sarabx.analyzer.repository import FindingsRepository

__all__ = [
    "SEVERITY_RANK",
    "FindingsCorrelator",
    "FindingsRepository",
    "FindingsSummary",
    "normalize_evidence_text",
]

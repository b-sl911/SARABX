"""Passive SQL Injection (SQLi) analysis engine package (V1.4).

Provides database error-fingerprint detection, baseline response diffing and
anomaly scoring, and the strictly passive ``PassiveSqliAuditor``.
"""

from __future__ import annotations

from sarabx.sqli.auditor import PassiveSqliAuditor, PassiveSqliResult
from sarabx.sqli.diff import ResponseDiffResult, ResponseSnapshot, compare_responses
from sarabx.sqli.fingerprints import DatabaseEngine, SqlErrorMatch, detect_sql_errors

__all__ = [
    "DatabaseEngine",
    "PassiveSqliAuditor",
    "PassiveSqliResult",
    "ResponseDiffResult",
    "ResponseSnapshot",
    "SqlErrorMatch",
    "compare_responses",
    "detect_sql_errors",
]

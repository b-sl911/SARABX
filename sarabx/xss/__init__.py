"""Cross-Site Scripting (XSS) static & passive analysis package (V1.3).

Provides HTML/JS reflection context classification, output-encoding evaluation,
static DOM source-to-sink analysis, passive HTTP defense header auditing, and
the ``PassiveXssAuditor`` coordinator.
"""

from __future__ import annotations

from sarabx.xss.auditor import PassiveXssAuditor, PassiveXssConfig, PassiveXssResult
from sarabx.xss.context import (
    ReflectionContext,
    ReflectionOccurrence,
    classify_reflections,
)
from sarabx.xss.dom_sinks import DomSinkMatch, analyze_dom_sinks
from sarabx.xss.encoding import (
    EncodingCheckResult,
    EncodingProbe,
    build_encoding_probe,
    evaluate_encoding_response,
)
from sarabx.xss.headers import HeaderAuditIssue, audit_xss_headers

__all__ = [
    "DomSinkMatch",
    "EncodingCheckResult",
    "EncodingProbe",
    "HeaderAuditIssue",
    "PassiveXssAuditor",
    "PassiveXssConfig",
    "PassiveXssResult",
    "ReflectionContext",
    "ReflectionOccurrence",
    "analyze_dom_sinks",
    "audit_xss_headers",
    "build_encoding_probe",
    "classify_reflections",
    "evaluate_encoding_response",
]

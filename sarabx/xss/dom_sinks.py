"""Passive static DOM XSS sink and source analyzer for SARABX.

Inspects inline ``<script>`` blocks using static pattern matching only
(zero JavaScript execution on the host) to flag potential DOM-based XSS
data flows where user-controllable DOM sources appear alongside dangerous sinks.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

_SCRIPT_TAG_RE = re.compile(
    r"<script\b[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)

DOM_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.\s*innerHTML\s*(?:\+?=)", re.IGNORECASE)),
    ("outerHTML", re.compile(r"\.\s*outerHTML\s*(?:\+?=)", re.IGNORECASE)),
    ("document.write", re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(", re.IGNORECASE)),
    ("insertAdjacentHTML", re.compile(r"\.\s*insertAdjacentHTML\s*\(", re.IGNORECASE)),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function", re.compile(r"\bnew\s+Function\s*\(")),
    ("location.href", re.compile(r"\blocation\s*\.\s*href\s*=")),
    ("location.assign", re.compile(r"\blocation\s*\.\s*(?:assign|replace)\s*\(")),
)

DOM_SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("location.search", re.compile(r"\blocation\s*\.\s*search\b")),
    ("location.hash", re.compile(r"\blocation\s*\.\s*hash\b")),
    ("location.href", re.compile(r"\blocation\s*\.\s*href\b(?!\s*=)")),
    ("document.URL", re.compile(r"\bdocument\s*\.\s*(?:URL|documentURI)\b")),
    ("document.referrer", re.compile(r"\bdocument\s*\.\s*referrer\b")),
    ("window.name", re.compile(r"\bwindow\s*\.\s*name\b")),
    ("URLSearchParams", re.compile(r"\bURLSearchParams\b")),
)


class DomSinkMatch(BaseModel):
    """Static DOM sink observation within an inline ``<script>`` block."""

    model_config = ConfigDict(frozen=True)

    sink: str
    sources: list[str] = Field(default_factory=list)
    has_user_source: bool
    snippet: str
    line_number: int = 1


def _clean_snippet(body: str, start: int, end: int, radius: int = 55) -> str:
    left = max(0, start - radius)
    right = min(len(body), end + radius)
    return " ".join(body[left:right].replace("\r", " ").replace("\n", " ").split())


def analyze_dom_sinks(html: str, *, include_without_source: bool = False) -> list[DomSinkMatch]:
    """Statically scan inline ``<script>`` blocks for dangerous DOM sinks.

    By default, only reports sinks in script blocks that also reference a
    user-controllable DOM source (high signal, low noise).
    """
    if not html:
        return []

    matches: list[DomSinkMatch] = []
    seen_keys: set[tuple[str, tuple[str, ...]]] = set()

    for script_match in _SCRIPT_TAG_RE.finditer(html):
        body = script_match.group(1)
        if not body.strip():
            continue

        found_sources: list[str] = [
            src_name
            for src_name, src_re in DOM_SOURCE_PATTERNS
            if src_re.search(body) is not None
        ]
        has_source = bool(found_sources)

        if not has_source and not include_without_source:
            continue

        for sink_name, sink_re in DOM_SINK_PATTERNS:
            sink_match = sink_re.search(body)
            if sink_match is None:
                continue
            key = (sink_name, tuple(found_sources))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            abs_offset = script_match.start(1) + sink_match.start()
            line_num = html.count("\n", 0, abs_offset) + 1
            matches.append(
                DomSinkMatch(
                    sink=sink_name,
                    sources=found_sources,
                    has_user_source=has_source,
                    snippet=_clean_snippet(body, sink_match.start(), sink_match.end()),
                    line_number=line_num,
                )
            )

    return matches

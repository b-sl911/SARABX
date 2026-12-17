"""HTML and JavaScript reflection context classifier for SARABX XSS analysis.

Statically inspects an HTML response to determine the exact syntactic context(s)
where a benign canary token is reflected, without executing any JavaScript.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

_SCRIPT_BLOCK_RE = re.compile(
    r"<script\b[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
_STYLE_BLOCK_RE = re.compile(
    r"<style\b[^>]*>(.*?)</style>",
    re.IGNORECASE | re.DOTALL,
)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_OPEN_TAG_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9:-]*)(\s+(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)?\s*/?>",
    re.DOTALL,
)
_ATTR_RE = re.compile(
    r"([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`]+))",
    re.DOTALL,
)


class ReflectionContext(StrEnum):
    """Syntactic location of a reflected canary token in an HTML document."""

    HTML_TEXT = "html_text"
    HTML_ATTRIBUTE_DOUBLE = "html_attribute_double"
    HTML_ATTRIBUTE_SINGLE = "html_attribute_single"
    HTML_ATTRIBUTE_UNQUOTED = "html_attribute_unquoted"
    EVENT_HANDLER_ATTR = "event_handler_attr"
    HTML_COMMENT = "html_comment"
    SCRIPT_BLOCK = "script_block"
    SCRIPT_STRING_DOUBLE = "script_string_double"
    SCRIPT_STRING_SINGLE = "script_string_single"
    STYLE_BLOCK = "style_block"
    UNKNOWN = "unknown"


class ReflectionOccurrence(BaseModel):
    """A single observed reflection of a canary token with its syntactic context."""

    model_config = ConfigDict(frozen=True)

    context: ReflectionContext
    offset: int
    snippet: str
    tag_name: str | None = None
    attribute_name: str | None = None


def _extract_snippet(text: str, start: int, length: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), start + length + radius)
    raw = text[left:right].replace("\r", " ").replace("\n", " ")
    return " ".join(raw.split())


def _classify_script_offset(script_body: str, rel_offset: int) -> ReflectionContext:
    """Determine whether ``rel_offset`` inside a ``<script>`` body is in a JS string literal."""
    in_quote: str | None = None
    escaped = False

    for idx in range(rel_offset):
        ch = script_body[idx]
        if escaped:
            escaped = False
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
        else:
            if ch in {'"', "'"}:
                in_quote = ch

    if in_quote == '"':
        return ReflectionContext.SCRIPT_STRING_DOUBLE
    if in_quote == "'":
        return ReflectionContext.SCRIPT_STRING_SINGLE
    return ReflectionContext.SCRIPT_BLOCK


def _find_all_offsets(haystack: str, needle: str) -> list[int]:
    offsets: list[int] = []
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos == -1:
            break
        offsets.append(pos)
        start = pos + len(needle)
    return offsets


def classify_reflections(html: str, canary: str) -> list[ReflectionOccurrence]:
    """Locate every occurrence of ``canary`` in ``html`` and classify its syntactic context."""
    if not html or not canary:
        return []

    offsets = _find_all_offsets(html, canary)
    if not offsets:
        return []

    script_spans: list[tuple[int, int, str]] = [
        (m.start(1), m.end(1), m.group(1)) for m in _SCRIPT_BLOCK_RE.finditer(html)
    ]
    style_spans: list[tuple[int, int]] = [
        (m.start(1), m.end(1)) for m in _STYLE_BLOCK_RE.finditer(html)
    ]
    comment_spans: list[tuple[int, int]] = [
        (m.start(), m.end()) for m in _COMMENT_RE.finditer(html)
    ]
    tag_matches: list[tuple[int, int, str, int, str]] = [
        (
            m.start(),
            m.end(),
            m.group(1).lower(),
            m.start(2) if m.group(2) is not None else m.end(),
            m.group(2) or "",
        )
        for m in _OPEN_TAG_RE.finditer(html)
    ]

    results: list[ReflectionOccurrence] = []

    for offset in offsets:
        snippet = _extract_snippet(html, offset, len(canary))

        # 1. Inside <script>...</script> body
        matched_script = next(
            ((s, e, body) for s, e, body in script_spans if s <= offset < e),
            None,
        )
        if matched_script is not None:
            s_start, _s_end, body = matched_script
            ctx = _classify_script_offset(body, offset - s_start)
            results.append(
                ReflectionOccurrence(
                    context=ctx,
                    offset=offset,
                    snippet=snippet,
                    tag_name="script",
                )
            )
            continue

        # 2. Inside <style>...</style> body
        if any(s <= offset < e for s, e in style_spans):
            results.append(
                ReflectionOccurrence(
                    context=ReflectionContext.STYLE_BLOCK,
                    offset=offset,
                    snippet=snippet,
                    tag_name="style",
                )
            )
            continue

        # 3. Inside HTML comment <!-- ... -->
        if any(s <= offset < e for s, e in comment_spans):
            results.append(
                ReflectionOccurrence(
                    context=ReflectionContext.HTML_COMMENT,
                    offset=offset,
                    snippet=snippet,
                )
            )
            continue

        # 4. Inside an opening HTML tag's attributes
        matched_tag = next(
            (
                (s, e, tname, a_start, attrs)
                for s, e, tname, a_start, attrs in tag_matches
                if s <= offset < e
            ),
            None,
        )
        if matched_tag is not None:
            _t_start, _t_end, tag_name, attr_base, attr_text = matched_tag
            attr_ctx = ReflectionContext.UNKNOWN
            attr_name: str | None = None

            for attr_match in _ATTR_RE.finditer(attr_text):
                abs_start = attr_base + attr_match.start()
                abs_end = attr_base + attr_match.end()
                if not (abs_start <= offset < abs_end):
                    continue
                name = attr_match.group(1).lower()
                dq_val, sq_val, uq_val = (
                    attr_match.group(2),
                    attr_match.group(3),
                    attr_match.group(4),
                )
                if dq_val is not None:
                    attr_name = name
                    attr_ctx = (
                        ReflectionContext.EVENT_HANDLER_ATTR
                        if name.startswith("on")
                        else ReflectionContext.HTML_ATTRIBUTE_DOUBLE
                    )
                    break
                if sq_val is not None:
                    attr_name = name
                    attr_ctx = (
                        ReflectionContext.EVENT_HANDLER_ATTR
                        if name.startswith("on")
                        else ReflectionContext.HTML_ATTRIBUTE_SINGLE
                    )
                    break
                if uq_val is not None:
                    attr_name = name
                    attr_ctx = (
                        ReflectionContext.EVENT_HANDLER_ATTR
                        if name.startswith("on")
                        else ReflectionContext.HTML_ATTRIBUTE_UNQUOTED
                    )
                    break

            results.append(
                ReflectionOccurrence(
                    context=attr_ctx,
                    offset=offset,
                    snippet=snippet,
                    tag_name=tag_name,
                    attribute_name=attr_name,
                )
            )
            continue

        # 5. Default: HTML text node
        results.append(
            ReflectionOccurrence(
                context=ReflectionContext.HTML_TEXT,
                offset=offset,
                snippet=snippet,
            )
        )

    return results

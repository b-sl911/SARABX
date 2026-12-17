"""Benign delimiter output-encoding probe and evaluator for SARABX XSS analysis.

Sends an inert delimiter marker (no executable script or event-handler payload)
wrapped in unique alphanumeric boundaries to measure exact server-side encoding
and escaping behavior in the reflected context.
"""

from __future__ import annotations

from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from sarabx.xss.context import ReflectionContext

PROBE_DELIMITERS: tuple[str, ...] = ("<", ">", '"', "'", "/")

_ENCODED_REPRESENTATIONS: dict[str, tuple[str, ...]] = {
    "<": ("&lt;", "&#60;", "&#x3c;", "&#X3C;", "\\u003c", "\\x3c"),
    ">": ("&gt;", "&#62;", "&#x3e;", "&#X3E;", "\\u003e", "\\x3e"),
    '"': ("&quot;", "&#34;", "&#x22;", "&#X22;", '\\"', "\\u0022"),
    "'": ("&#x27;", "&#39;", "&apos;", "&#X27;", "\\'", "\\u0027"),
    "/": ("&#x2f;", "&#47;", "&#X2F;", "\\/"),
}


class EncodingProbe(BaseModel):
    """Benign boundary-delimited probe used to inspect output encoding."""

    model_config = ConfigDict(frozen=True)

    prefix: str
    suffix: str
    value: str


class EncodingCheckResult(BaseModel):
    """Observed output-encoding behavior for a reflected parameter."""

    model_config = ConfigDict(frozen=True)

    probe_sent: str
    observed_slice: str | None = None
    unencoded_chars: list[str] = Field(default_factory=list)
    encoded_chars: list[str] = Field(default_factory=list)
    is_context_dangerous: bool = False
    summary: str


def build_encoding_probe(token: str | None = None) -> EncodingProbe:
    """Create a unique, non-executable delimiter probe wrapped in alphanumeric markers."""
    tag = token or uuid4().hex[:6]
    prefix = f"srxp{tag}"
    suffix = f"srxs{tag}"
    delimiters = "".join(PROBE_DELIMITERS)
    return EncodingProbe(prefix=prefix, suffix=suffix, value=f"{prefix}{delimiters}{suffix}")


def _is_dangerous_for_context(
    context: ReflectionContext,
    unencoded: set[str],
) -> bool:
    """Determine if unencoded delimiters allow breaking out of ``context``."""
    if context == ReflectionContext.HTML_TEXT:
        return "<" in unencoded and ">" in unencoded
    if context == ReflectionContext.HTML_ATTRIBUTE_DOUBLE:
        return '"' in unencoded
    if context == ReflectionContext.HTML_ATTRIBUTE_SINGLE:
        return "'" in unencoded
    if context == ReflectionContext.HTML_ATTRIBUTE_UNQUOTED:
        return bool(unencoded.intersection({">", '"', "'"}))
    if context == ReflectionContext.HTML_COMMENT:
        return ">" in unencoded
    if context == ReflectionContext.SCRIPT_STRING_DOUBLE:
        return bool(unencoded.intersection({'"', "<"}))
    if context == ReflectionContext.SCRIPT_STRING_SINGLE:
        return bool(unencoded.intersection({"'", "<"}))
    if context in {ReflectionContext.SCRIPT_BLOCK, ReflectionContext.EVENT_HANDLER_ATTR}:
        return True
    if context == ReflectionContext.STYLE_BLOCK:
        return "<" in unencoded and ">" in unencoded
    return False


def evaluate_encoding_response(
    response_html: str,
    probe: EncodingProbe,
    context: ReflectionContext,
) -> EncodingCheckResult:
    """Inspect how ``probe`` was reflected in ``response_html`` for ``context``."""
    start = response_html.find(probe.prefix)
    if start == -1:
        return EncodingCheckResult(
            probe_sent=probe.value,
            observed_slice=None,
            is_context_dangerous=False,
            summary="Encoding probe prefix was not reflected in the response.",
        )

    slice_start = start + len(probe.prefix)
    end = response_html.find(probe.suffix, slice_start)
    if end == -1 or (end - slice_start) > 120:
        return EncodingCheckResult(
            probe_sent=probe.value,
            observed_slice=None,
            is_context_dangerous=False,
            summary="Encoding probe boundaries were truncated or altered in the response.",
        )

    observed = response_html[slice_start:end]
    observed_lower = observed.lower()

    unencoded: list[str] = []
    encoded: list[str] = []

    for ch in PROBE_DELIMITERS:
        # For backslash-escaped quotes in JS strings, check escaped form before raw char.
        escaped_forms = _ENCODED_REPRESENTATIONS[ch]
        matched_encoded = any(form.lower() in observed_lower for form in escaped_forms)
        if ch in {'"', "'"} and f"\\{ch}" in observed:
            encoded.append(ch)
            continue
        if ch in observed:
            unencoded.append(ch)
        elif matched_encoded:
            encoded.append(ch)

    dangerous = _is_dangerous_for_context(context, set(unencoded))

    if dangerous:
        summary = (
            f"Unencoded characters {''.join(unencoded)!r} observed in {context.value} context "
            f"(reflected slice: {observed!r})."
        )
    else:
        summary = (
            f"Context-critical delimiters are safely encoded or stripped in {context.value} "
            f"context (reflected slice: {observed!r})."
        )

    return EncodingCheckResult(
        probe_sent=probe.value,
        observed_slice=observed,
        unencoded_chars=unencoded,
        encoded_chars=encoded,
        is_context_dangerous=dangerous,
        summary=summary,
    )

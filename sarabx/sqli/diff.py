"""Baseline HTTP response comparison and anomaly scoring for SARABX SQLi analysis."""

from __future__ import annotations

from difflib import SequenceMatcher

from pydantic import BaseModel, ConfigDict, Field

from sarabx.sqli.fingerprints import SqlErrorMatch, detect_sql_errors


class ResponseSnapshot(BaseModel):
    """Normalized snapshot of an HTTP response for baseline comparison."""

    model_config = ConfigDict(frozen=True)

    status_code: int
    body: str
    elapsed_ms: float = 0.0


class ResponseDiffResult(BaseModel):
    """Structured comparison between a baseline response and a candidate response."""

    model_config = ConfigDict(frozen=True)

    status_changed: bool
    baseline_status: int
    candidate_status: int
    length_delta: int
    similarity_ratio: float = Field(ge=0.0, le=1.0)
    elapsed_delta_ms: float
    new_sql_errors: list[SqlErrorMatch] = Field(default_factory=list)
    anomaly_score: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)


def compare_responses(
    baseline: ResponseSnapshot,
    candidate: ResponseSnapshot,
    *,
    timing_threshold_ms: float = 2000.0,
) -> ResponseDiffResult:
    """Compare two captured responses and compute a transparent anomaly score."""
    status_changed = baseline.status_code != candidate.status_code
    length_delta = len(candidate.body) - len(baseline.body)
    elapsed_delta_ms = round(candidate.elapsed_ms - baseline.elapsed_ms, 2)

    # Cap SequenceMatcher input size for predictable CPU performance.
    b_sample = baseline.body[:20_000]
    c_sample = candidate.body[:20_000]
    similarity = round(SequenceMatcher(None, b_sample, c_sample).ratio(), 4)

    baseline_patterns = {m.pattern_name for m in detect_sql_errors(baseline.body)}
    candidate_errors = detect_sql_errors(candidate.body)
    new_sql_errors = [m for m in candidate_errors if m.pattern_name not in baseline_patterns]

    score = 0.0
    reasons: list[str] = []

    if new_sql_errors:
        score += 0.65
        engines = ", ".join(sorted({m.engine.value for m in new_sql_errors}))
        reasons.append(f"New database error fingerprint(s) appeared ({engines}).")

    if status_changed:
        if candidate.status_code >= 500 and baseline.status_code < 500:
            score += 0.30
            reasons.append(
                "HTTP status transitioned to server error "
                f"({baseline.status_code} -> {candidate.status_code})."
            )
        else:
            score += 0.15
            reasons.append(
                f"HTTP status changed ({baseline.status_code} -> {candidate.status_code})."
            )

    if similarity < 0.85:
        score += 0.20
        reasons.append(f"Response body similarity dropped to {similarity:.2f}.")

    if elapsed_delta_ms >= timing_threshold_ms:
        score += 0.15
        reasons.append(f"Response time increased by {elapsed_delta_ms:.0f} ms.")

    clamped_score = round(min(1.0, score), 4)

    return ResponseDiffResult(
        status_changed=status_changed,
        baseline_status=baseline.status_code,
        candidate_status=candidate.status_code,
        length_delta=length_delta,
        similarity_ratio=similarity,
        elapsed_delta_ms=elapsed_delta_ms,
        new_sql_errors=new_sql_errors,
        anomaly_score=clamped_score,
        reasons=reasons,
    )

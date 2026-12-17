"""Report exporter coordinating FindingsRepository and multi-format report builders."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from sarabx.analyzer.repository import FindingsRepository
from sarabx.core.exceptions import StorageError
from sarabx.reporting.builders import (
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_pdf_report,
)
from sarabx.reporting.models import ReportBundle, ReportFormat

_EXTENSIONS: dict[ReportFormat, str] = {
    ReportFormat.JSON: ".json",
    ReportFormat.MARKDOWN: ".md",
    ReportFormat.HTML: ".html",
    ReportFormat.PDF: ".pdf",
}


class ReportExporter:
    """Builds ``ReportBundle`` snapshots from SQLite and writes formatted report files."""

    @staticmethod
    def build_bundle(
        repo: FindingsRepository,
        scan_id: str,
        *,
        deduplicate: bool = True,
    ) -> ReportBundle:
        """Assemble a complete ``ReportBundle`` for ``scan_id`` from SQLite."""
        scan = repo.get_scan(scan_id)
        if scan is None:
            raise StorageError(f"Scan session not found: {scan_id}")
        endpoints = repo.get_endpoints(scan_id)
        findings = repo.get_scan_findings(scan_id, deduplicate=deduplicate)
        summary = repo.get_scan_summary(scan_id, deduplicate=deduplicate)
        return ReportBundle(
            scan=scan,
            summary=summary,
            endpoints=endpoints,
            findings=findings,
        )

    @staticmethod
    def export(
        bundle: ReportBundle,
        *,
        output_dir: Path,
        formats: Sequence[ReportFormat],
    ) -> dict[ReportFormat, Path]:
        """Write one or more report formats for ``bundle`` into ``output_dir``."""
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StorageError(f"Unable to create reports directory {output_dir}: {exc}") from exc

        written: dict[ReportFormat, Path] = {}
        stem = f"sarabx-report-{bundle.scan.scan_id}"

        for fmt in formats:
            out_path = output_dir / f"{stem}{_EXTENSIONS[fmt]}"
            try:
                if fmt == ReportFormat.JSON:
                    out_path.write_text(render_json_report(bundle), encoding="utf-8")
                elif fmt == ReportFormat.MARKDOWN:
                    out_path.write_text(render_markdown_report(bundle), encoding="utf-8")
                elif fmt == ReportFormat.HTML:
                    out_path.write_text(render_html_report(bundle), encoding="utf-8")
                elif fmt == ReportFormat.PDF:
                    out_path.write_bytes(render_pdf_report(bundle))
            except OSError as exc:
                raise StorageError(f"Failed to write report {out_path}: {exc}") from exc
            written[fmt] = out_path

        return written

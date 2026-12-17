"""JSON, Markdown, HTML, and pure-Python PDF 1.4 report builders for SARABX (V1.6).

All dynamic fields rendered into HTML are strictly escaped with ``html.escape``
so evidence snippets containing markup or script text can never execute.
"""

from __future__ import annotations

import html
import textwrap

from sarabx.reporting.models import ReportBundle


def render_json_report(bundle: ReportBundle) -> str:
    """Serialize a ``ReportBundle`` as formatted UTF-8 JSON."""
    return bundle.model_dump_json(indent=2)


def render_markdown_report(bundle: ReportBundle) -> str:
    """Render a structured GitHub-Flavored Markdown assessment report."""
    s = bundle.scan
    sm = bundle.summary
    domains = ", ".join(s.allowed_domains) if s.allowed_domains else "(none)"

    lines: list[str] = [
        f"# {bundle.tool_name} Security Assessment Report",
        "",
        f"**Brand:** {bundle.brand_name} | **Version:** v{bundle.version}  ",
        f"**Generated (UTC):** {bundle.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "## Scan Metadata",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Scan ID | `{s.scan_id}` |",
        f"| Target | `{s.target_url}` |",
        f"| Scan Type | `{s.scan_type.value}` |",
        f"| Allowed Domains | `{domains}` |",
        f"| Lab Mode | `{'Enabled' if s.lab_mode else 'Disabled'}` |",
        f"| Status | `{s.status}` |",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Findings | {sm.total_findings} |",
        f"| Highest Severity | {sm.highest_severity.value if sm.highest_severity else 'None'} |",
        f"| Average Confidence | {sm.average_confidence:.2f} |",
        f"| Discovered Endpoints | {len(bundle.endpoints)} |",
        "",
        "### Findings by Severity",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {sm.by_severity.get('Critical', 0)} "
            f"| {sm.by_severity.get('High', 0)} "
            f"| {sm.by_severity.get('Medium', 0)} "
            f"| {sm.by_severity.get('Low', 0)} "
            f"| {sm.by_severity.get('Info', 0)} |"
        ),
        "",
    ]

    if bundle.endpoints:
        lines.extend(
            [
                "## Discovered Endpoints",
                "",
                "| Method | Path | Parameters | Status |",
                "| :--- | :--- | :--- | :---: |",
            ]
        )
        for ep in bundle.endpoints:
            params = ", ".join(ep.parameters) if ep.parameters else "-"
            status = str(ep.status_code) if ep.status_code is not None else "-"
            lines.append(f"| `{ep.method}` | `{ep.path}` | `{params}` | {status} |")
        lines.append("")

    lines.append("## Detailed Findings")
    lines.append("")

    if not bundle.findings:
        lines.append("_No security findings were recorded for this scan session._")
        lines.append("")
        return "\n".join(lines)

    for idx, f in enumerate(bundle.findings, start=1):
        md_url = (
            f"[{f.affected_url}]({f.affected_url})"
            if f.affected_url.startswith(("http://", "https://"))
            else f"`{f.affected_url}`"
        )
        lines.extend(
            [
                f"### {idx}. [{f.severity.value}] {f.vulnerability_type.value} — `{f.endpoint}`",
                "",
                f"- **Finding ID:** `{f.finding_id}`",
                f"- **Verification Status:** `{f.verification_status.value}`",
                f"- **Confidence Score:** `{f.confidence_score:.2f}`",
                f"- **Affected URL:** {md_url}",
                f"- **Method & Indicator:** `{f.http_method}` / `{f.parameter}`",
                f"- **Detection Technique:** {f.detection_technique}",
                f"- **Evidence:** `{f.evidence}`",
                f"- **Remediation:** {f.remediation}",
                "",
            ]
        )

    lines.extend(
        [
            "## Developer Remediation Checklist",
            "",
            "- [ ] Apply context-aware output encoding (HTML, attribute, JS) for user inputs.",
            (
                "- [ ] Replace unsafe DOM sinks (`innerHTML`, `document.write`) "
                "with `textContent` or vetted sanitization."
            ),
            (
                "- [ ] Enforce a strict `Content-Security-Policy` header and "
                "`X-Content-Type-Options: nosniff`."
            ),
            (
                "- [ ] Use parameterized queries for all database access and "
                "disable verbose DB error output."
            ),
            "",
        ]
    )

    return "\n".join(lines)


def render_html_report(bundle: ReportBundle) -> str:
    """Render an offline, monochrome SARAB HTML report with strict HTML escaping."""
    esc = html.escape
    s = bundle.scan
    sm = bundle.summary
    domains = ", ".join(s.allowed_domains) if s.allowed_domains else "(none)"

    endpoint_rows: list[str] = []
    for ep in bundle.endpoints:
        params = ", ".join(ep.parameters) if ep.parameters else "-"
        status = str(ep.status_code) if ep.status_code is not None else "-"
        endpoint_rows.append(
            "<tr>"
            f"<td><code>{esc(ep.method)}</code></td>"
            f"<td><code>{esc(ep.path)}</code></td>"
            f"<td><code>{esc(params)}</code></td>"
            f"<td>{esc(status)}</td>"
            "</tr>"
        )

    endpoints_section = ""
    if endpoint_rows:
        endpoints_section = (
            "<section><h2>Discovered Endpoints</h2>"
            "<table><thead><tr><th>Method</th><th>Path</th>"
            "<th>Parameters</th><th>Status</th></tr></thead><tbody>"
            + "".join(endpoint_rows)
            + "</tbody></table></section>"
        )

    finding_cards: list[str] = []
    for idx, f in enumerate(bundle.findings, start=1):
        escaped_url = esc(f.affected_url)
        url_html = (
            f'<a href="{escaped_url}" target="_blank" rel="noopener noreferrer">'
            f"<code>{escaped_url}</code></a>"
            if f.affected_url.startswith(("http://", "https://"))
            else f"<code>{escaped_url}</code>"
        )
        finding_cards.append(
            "<article class='card'>"
            f"<h3>{idx}. [{esc(f.severity.value)}] {esc(f.vulnerability_type.value)} "
            f"&mdash; <code>{esc(f.endpoint)}</code></h3>"
            "<dl>"
            f"<dt>Finding ID</dt><dd><code>{esc(f.finding_id)}</code></dd>"
            f"<dt>Verification</dt><dd>{esc(f.verification_status.value)}</dd>"
            f"<dt>Confidence</dt><dd>{f.confidence_score:.2f}</dd>"
            f"<dt>Affected URL</dt><dd>{url_html}</dd>"
            f"<dt>Method / Indicator</dt><dd><code>{esc(f.http_method)}</code> / "
            f"<code>{esc(f.parameter)}</code></dd>"
            f"<dt>Technique</dt><dd>{esc(f.detection_technique)}</dd>"
            f"<dt>Evidence</dt><dd><pre>{esc(f.evidence)}</pre></dd>"
            f"<dt>Remediation</dt><dd>{esc(f.remediation)}</dd>"
            "</dl></article>"
        )

    findings_html = (
        "".join(finding_cards)
        if finding_cards
        else "<p class='muted'>No security findings were recorded for this scan session.</p>"
    )

    highest = sm.highest_severity.value if sm.highest_severity else "None"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{esc(bundle.tool_name)} Report — {esc(s.scan_id)}</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: #111; color: #e6e6e6; margin: 0; padding: 2rem; line-height: 1.5;
    }}
    header, section {{ max-width: 980px; margin: 0 auto 2rem auto; }}
    header {{ border-bottom: 1px solid #444; padding-bottom: 1rem; }}
    h1, h2, h3 {{ color: #fff; margin-top: 0; }}
    .meta, .muted {{ color: #9a9a9a; font-size: 0.9rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; }}
    th, td {{ border: 1px solid #333; padding: 0.5rem 0.75rem; text-align: left; }}
    th {{ background: #1c1c1c; color: #fff; }}
    .card {{
      border: 1px solid #333; background: #171717; padding: 1rem 1.25rem;
      margin-bottom: 1rem; border-radius: 4px;
    }}
    dl {{ display: grid; grid-template-columns: 160px 1fr; gap: 0.4rem 1rem; margin: 0; }}
    dt {{ color: #a8a8a8; font-weight: bold; }}
    dd {{ margin: 0; word-break: break-word; }}
    pre {{
      background: #0d0d0d; border: 1px solid #2b2b2b; padding: 0.6rem;
      white-space: pre-wrap; margin: 0; color: #d8d8d8;
    }}
    code {{ color: #f0f0f0; }}
  </style>
</head>
<body>
  <header>
    <h1>{esc(bundle.tool_name)} Security Assessment Report</h1>
    <p class="meta">Brand: {esc(bundle.brand_name)} | Version: v{esc(bundle.version)} |
    Generated: {esc(bundle.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC'))}</p>
  </header>
  <section>
    <h2>Scan Metadata &amp; Summary</h2>
    <table>
      <tbody>
        <tr><th>Scan ID</th><td><code>{esc(s.scan_id)}</code></td>
            <th>Total Findings</th><td>{sm.total_findings}</td></tr>
        <tr><th>Target</th><td><code>{esc(s.target_url)}</code></td>
            <th>Highest Severity</th><td>{esc(highest)}</td></tr>
        <tr><th>Allowed Domains</th><td><code>{esc(domains)}</code></td>
            <th>Average Confidence</th><td>{sm.average_confidence:.2f}</td></tr>
        <tr><th>Lab Mode</th><td>{'Enabled' if s.lab_mode else 'Disabled'}</td>
            <th>Status</th><td>{esc(s.status)}</td></tr>
      </tbody>
    </table>
  </section>
  {endpoints_section}
  <section>
    <h2>Detailed Findings</h2>
    {findings_html}
  </section>
  <section>
    <h2>Developer Remediation Checklist</h2>
    <ul>
      <li>Apply context-aware output encoding (HTML, attribute, JS) for user inputs.</li>
      <li>Replace unsafe DOM sinks (<code>innerHTML</code>, <code>document.write</code>)
          with <code>textContent</code> or vetted sanitization.</li>
      <li>Enforce a strict <code>Content-Security-Policy</code> header and
          <code>X-Content-Type-Options: nosniff</code>.</li>
      <li>Use parameterized queries for all database access and disable verbose
          DB error output.</li>
    </ul>
  </section>
</body>
</html>
"""


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings using ASCII-safe Latin-1 replacement."""
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_document(pages_lines: list[list[tuple[str, int, str]]]) -> bytes:
    """Build a standards-compliant multi-page PDF 1.4 byte stream with Type1 Helvetica."""
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    # 1: Catalog, 2: Pages (placeholder), 3: Helvetica, 4: Helvetica-Bold
    catalog_id = add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
    assert catalog_id == 1
    pages_id = add_obj(b"")  # Replaced after page objects are created
    assert pages_id == 2
    font_regular_id = add_obj(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    )
    font_bold_id = add_obj(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
    )

    page_ids: list[int] = []
    for page_lines in pages_lines:
        stream_cmds: list[str] = ["BT"]
        y = 750
        for font_tag, size, line in page_lines:
            escaped = _pdf_escape(line)
            stream_cmds.append(f"/{font_tag} {size} Tf")
            stream_cmds.append(f"1 0 0 1 48 {y} Tm")
            stream_cmds.append(f"({escaped}) Tj")
            y -= size + 5
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 {font_regular_id} 0 R "
                f"/F2 {font_bold_id} 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj_body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj_body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def render_pdf_report(bundle: ReportBundle) -> bytes:
    """Render a clean multi-page PDF 1.4 assessment report using pure Python."""
    s = bundle.scan
    sm = bundle.summary
    highest = sm.highest_severity.value if sm.highest_severity else "None"

    all_lines: list[tuple[str, int, str]] = [
        ("F2", 16, f"{bundle.tool_name} Security Assessment Report"),
        (
            "F1",
            10,
            f"Brand: {bundle.brand_name} | Version: v{bundle.version} | "
            f"Generated: {bundle.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        ),
        ("F1", 10, "-" * 86),
        ("F2", 12, "Scan Metadata & Summary"),
        ("F1", 10, f"Scan ID: {s.scan_id} | Type: {s.scan_type.value} | Status: {s.status}"),
        ("F1", 10, f"Target: {s.target_url}"),
        (
            "F1",
            10,
            f"Total Findings: {sm.total_findings} | Highest Severity: {highest} | "
            f"Avg Confidence: {sm.average_confidence:.2f}",
        ),
        ("F1", 10, ""),
        ("F2", 12, "Detailed Findings"),
    ]

    if not bundle.findings:
        all_lines.append(("F1", 10, "No security findings were recorded for this scan session."))
    else:
        for idx, f in enumerate(bundle.findings, start=1):
            all_lines.append(
                (
                    "F2",
                    11,
                    f"{idx}. [{f.severity.value}] {f.vulnerability_type.value} - {f.endpoint}",
                )
            )
            meta_line = (
                f"ID: {f.finding_id} | Status: {f.verification_status.value} | "
                f"Confidence: {f.confidence_score:.2f} | Indicator: {f.parameter}"
            )
            for wrapped in textwrap.wrap(meta_line, width=88):
                all_lines.append(("F1", 9, wrapped))
            for wrapped in textwrap.wrap(f"Evidence: {f.evidence}", width=88):
                all_lines.append(("F1", 9, wrapped))
            for wrapped in textwrap.wrap(f"Remediation: {f.remediation}", width=88):
                all_lines.append(("F1", 9, wrapped))
            all_lines.append(("F1", 9, ""))

    # Paginate into ~44 lines per page so text never overflows the bottom margin.
    lines_per_page = 44
    pages: list[list[tuple[str, int, str]]] = [
        all_lines[i : i + lines_per_page]
        for i in range(0, len(all_lines), lines_per_page)
    ] or [[("F1", 10, "Empty report")]]

    return _build_pdf_document(pages)

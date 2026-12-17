# Changelog

All notable changes to **SARABX** are documented in this file.

## [1.8.0] — Documentation and GitHub Release Readiness

- Added GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `ruff`, `mypy --strict`, and `pytest` on Python 3.12 and 3.13.
- Added `SECURITY.md` and `CHANGELOG.md`.
- Completed comprehensive `README.md` CLI reference and Kali Linux setup documentation.

## [1.7.0] — Quality Assurance

- Added full end-to-end pipeline integration tests (`tests/test_e2e_pipeline.py`) spanning Scope Guard, Discovery, Passive XSS Audit, Passive SQLi Audit, SQLite Findings Repository, Verification Workflow, and 4-format Report Export.
- Resolved all strict typing issues across `tests/` so `mypy --strict sarabx tests` passes with 0 errors across all 60 files.

## [1.6.0] — Multi-Format Reporting

- Added `ReportBundle`, `ReportFormat`, `ReportExporter`, and pure-Python report builders for **JSON**, **Markdown**, strictly escaped **HTML**, and multi-page **PDF 1.4**.
- Added `sarabx report` CLI command.

## [1.5.0] — Evidence and Findings

- Added `FindingsCorrelator`, `FindingsSummary`, and `FindingsRepository` with deduplication, severity/confidence sorting, filtering, and verification-status updates.
- Added `sarabx findings` CLI subcommands (`scans`, `list`, `show`, `verify`).

## [1.4.0] — Passive SQLi Analysis Engine

- Added multi-engine database error-fingerprint detection (`MySQL/MariaDB`, `PostgreSQL`, `SQLite`, `MSSQL`, `Oracle`, `Generic SQL/ORM`), baseline response diffing & anomaly scoring, and `PassiveSqliAuditor`.
- Added `sarabx audit-sqli` CLI command.

## [1.3.0] — Static & Passive XSS Analysis

- Added HTML/JS reflection context classifier, output-encoding evaluator, static DOM source-to-sink analyzer, passive CSP/header auditor, and `PassiveXssAuditor`.
- Added SQLite `findings` persistence and `sarabx audit-xss` CLI command.

## [1.2.0] — Endpoint Discovery

- Added scope-enforced, redirect-safe `SafeHttpClient`, pure-stdlib HTML link/form/parameter & `robots.txt` parser, `EndpointDiscoveryEngine`, SQLite scan/endpoint persistence, and `sarabx discover`.

## [1.1.0] — CLI and Scope Management

- Added `ScopeGuard`, strict domain/IP validation, `lab_mode` enforcement, `EmergencyStop` (`SIGINT`/`SIGTERM`), `AsyncRateLimiter`, and `sarabx scope` CLI subcommands.

## [1.0.0] — Foundation and Branding

- Initial `sarabx` Python 3.12+ package, reusable monochrome SARAB branding with Arabian Horned Viper (*Um Jnib*) ASCII art, Pydantic settings, Rich + JSON-lines logging, typed exceptions, and SQLite WAL schema.

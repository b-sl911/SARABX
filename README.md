<p align="center">
  <img src="assets/sarabx-banner.jpg" alt="SARABX — Web Security Research (XSS | SQL Injection | Kali Linux)" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.8.3-111111?style=for-the-badge" alt="Version 1.8.3">
  <img src="https://img.shields.io/badge/Python-3.12%2B-222222?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux-2b2b2b?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Kali Linux">
  <img src="https://img.shields.io/badge/License-MIT-333333?style=for-the-badge" alt="MIT License">
  <img src="https://img.shields.io/badge/Typing-mypy%20strict-1a1a1a?style=for-the-badge" alt="mypy strict">
</p>

<p align="center">
  <strong>Specialized Web Security Research &amp; Defensive Auditing CLI</strong><br>
  <strong>Brand:</strong> SARAB &mdash; Symbol: Arabian Horned Viper (<em>Um Jnib</em>)<br>
  <strong>Focus:</strong> Cross-Site Scripting (XSS) &nbsp;|&nbsp; SQL Injection (SQLi)
</p>

---

## Overview

**SARABX** is an accuracy-first, scope-enforced web security research CLI built for **Kali Linux (Python 3.12+)** and controlled laboratory assessments. It focuses exclusively on two vulnerability classes:

1. **Cross-Site Scripting (XSS)** — HTML/JS reflection context classification, output-encoding evaluation, static inline `<script>` DOM source-to-sink analysis, and passive XSS defense header auditing (`Content-Security-Policy`, `X-Content-Type-Options`).
2. **SQL Injection (SQLi)** — strictly passive database error-fingerprint detection across 6 database families (MySQL/MariaDB, PostgreSQL, SQLite, MSSQL, Oracle, Generic SQL/ORM) and baseline HTTP response diffing & anomaly scoring, with zero automated exploitation or destructive queries.

---

## Kali Linux Terminal Showcase

### Banner & Scope Management (`sarabx version` / `sarabx scope show`)

<p align="center">
  <img src="assets/kali-terminal-banner.jpg" alt="SARABX running on Kali Linux QTerminal showing banner and scope policy" width="95%">
</p>

### Endpoint Discovery & Multi-Format Reporting (`sarabx discover` / `sarabx report`)

<p align="center">
  <img src="assets/kali-terminal-discovery.jpg" alt="SARABX endpoint discovery and multi-format report generation on Kali Linux" width="95%">
</p>

---

## Quick Install (Kali Linux — One Command)

### Option 1: Direct One-Line Installer

```bash
curl -fsSL https://raw.githubusercontent.com/b-sl911/SARABX/main/install.sh | bash
```

### Option 2: Clone & Run Local Installer

```bash
git clone https://github.com/b-sl911/SARABX.git
cd SARABX
bash install.sh
```

The installer automatically:
- Verifies **Python 3.12+**
- Creates an isolated `.venv` virtual environment
- Installs `sarabx` and its dependencies (`httpx`, `pydantic`, `rich`, `typer`)
- Links `sarabx` into `~/.local/bin/sarabx` for global CLI access

### Uninstall

```bash
bash install.sh --uninstall
```

### Manual Developer Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## Safety & Authorization Guardrails

SARABX enforces strict operational guardrails by design:

- **Explicit Authorization Required**: `scope.authorized = false` by default; scans refuse to run until explicitly confirmed.
- **Strict Domain Allowlisting**: Every HTTP request **and every redirect hop** is verified against `ScopeGuard` before network I/O.
- **Local Lab Mode (`--lab-mode`)**: Restricts targets strictly to loopback (`127.0.0.1`, `::1`, `localhost`) and private RFC 1918 / `.local` lab hosts.
- **Conservative Pacing & Emergency Stop**: Default `2.0 req/s`, `max_requests = 200`, `concurrency = 3`, and instant `SIGINT`/`SIGTERM` halt handling.
- **Evidence-Backed Findings**: Findings are never marked confirmed automatically (`Potential` by default) until verified by the researcher.

---

## CLI Usage Reference

```bash
# 1. Inspect version & configuration
sarabx
sarabx version
sarabx --no-banner version
sarabx config-show

# 2. Initialize & authorize a local lab scope
sarabx scope init -o lab.json -d 127.0.0.1 -d localhost --lab-mode --max-requests 100 --rate 2.0
sarabx scope add dvwa.local -c lab.json
sarabx scope authorize --confirm -c lab.json
sarabx scope show -c lab.json
sarabx scope validate -c lab.json
sarabx scope check http://127.0.0.1:8000/login -c lab.json

# 3. Unified one-command audit (discovery + passive XSS + passive SQLi + reports)
sarabx audit http://127.0.0.1:8000/ -c lab.json --max-depth 2 -o ./reports

# 4. Or run individual modules (discovery, XSS, SQLi)
sarabx discover http://127.0.0.1:8000/ -c lab.json --max-depth 2 --max-pages 50 --json-out discovery.json

# 4. Run passive/static XSS & SQLi audits (offline file or in-scope URL)
sarabx audit-xss --file ./template.html --json-out xss-audit.json
sarabx audit-xss http://127.0.0.1:8000/ -c lab.json --max-depth 1
sarabx audit-sqli --file ./response.html --json-out sqli-audit.json
sarabx audit-sqli http://127.0.0.1:8000/ -c lab.json --max-depth 1

# 5. Triage stored findings & update verification states in SQLite
sarabx findings scans -c lab.json
sarabx findings list -c lab.json --min-severity Medium
sarabx findings show SARABX-1A2B3C4D -c lab.json
sarabx findings verify SARABX-1A2B3C4D --status verified --note "Confirmed in local lab" -c lab.json

# 6. Export multi-format assessment reports (JSON, Markdown, HTML, PDF 1.4)
sarabx report -c lab.json --format all --output-dir ./reports

# 7. Revoke authorization when finished
sarabx scope revoke -c lab.json
```

---

## Development Roadmap

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **V1.0** | Foundation and Branding | Completed |
| **V1.1** | CLI and Scope Management | Completed |
| **V1.2** | Endpoint Discovery | Completed |
| **V1.3** | XSS Analysis Engine (Static & Passive) | Completed |
| **V1.4** | SQLi Analysis Engine (Passive) | Completed |
| **V1.5** | Evidence and Findings | Completed |
| **V1.6** | Reporting (JSON, HTML, Markdown, PDF) | Completed |
| **V1.7** | Quality Assurance | Completed |
| **V1.8** | Documentation and GitHub Release | Completed |

---

## Quality Checks & Tests

```bash
pytest -v
ruff check .
mypy --strict sarabx tests
```

## Documentation

- [Architecture Specification](docs/architecture.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [V1.7 & V1.8 Final QA & Release Report](docs/v1.7-v1.8-report.md)

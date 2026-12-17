# SARABX Architecture

## Design Principles

1. **Accuracy Over Volume**: Every finding is backed by structured evidence, confidence scoring, and an explicit verification state (`Potential`, `Verified in controlled testing`, `Inconclusive`).
2. **Strict Separation of Concerns**: Discovery, XSS analysis, SQLi analysis, evidence correlation, persistence, reporting, and CLI presentation are isolated packages with clear Pydantic contracts.
3. **Safety by Default**: Explicit authorization (`scope.authorized`), strict domain allowlisting, conservative rate limits (`2.0 req/s`, `max_requests=200`), and emergency-stop handling are foundational rather than bolted on.
4. **Reusable SARAB Brand Identity**: The `sarabx.branding` package encapsulates the monochrome gray-and-white Rich theme and pure-ASCII Arabian Horned Viper (*Um Jnib*) artwork so future SARAB tools can reuse it directly.

## Directory Structure

```text
SARABX/
├── sarabx/
│   ├── __init__.py          # Package metadata & version
│   ├── main.py              # CLI executable entry point (`sarabx`)
│   ├── branding/            # Reusable SARAB visual identity & ASCII viper
│   │   ├── theme.py         # Monochrome gray & white Rich palette
│   │   ├── viper.py         # Symmetrical Arabian Horned Viper ASCII art
│   │   └── banner.py        # Composable terminal banner renderer
│   ├── cli/                 # Typer + Rich command-line interface
│   │   ├── app.py           # Root CLI, global options, version & config-show
│   │   ├── scope_cmd.py     # Scope, authorization, lab-mode, and URL check commands
│   │   ├── discover_cmd.py  # In-scope endpoint discovery CLI (`sarabx discover`)
│   │   ├── xss_cmd.py       # Passive/static XSS audit CLI (`sarabx audit-xss`)
│   │   ├── sqli_cmd.py      # Passive SQLi error-fingerprint CLI (`sarabx audit-sqli`)
│   │   ├── findings_cmd.py  # Findings triage & verification CLI (`sarabx findings`)
│   │   └── report_cmd.py    # Multi-format report exporter CLI (`sarabx report`)
│   ├── config/              # Pydantic settings, env & JSON config loader
│   │   └── settings.py
│   ├── core/                # Shared domain foundation
│   │   ├── exceptions.py    # Typed exception hierarchy & exit codes
│   │   ├── logging.py       # Rich terminal + JSON-lines audit logger
│   │   ├── models.py        # Pydantic models (ScanSession, EndpointRecord, FindingRecord)
│   │   └── database.py      # SQLite WAL schema & connection manager
│   ├── scanner/             # Safety & execution primitives (V1.1+)
│   │   ├── scope.py         # ScopeGuard, domain validation, lab-mode enforcement
│   │   ├── rate_limiter.py  # AsyncRateLimiter (RPS pacing, max_requests, concurrency)
│   │   ├── emergency_stop.py# Thread/asyncio EmergencyStop & SIGINT/SIGTERM guard
│   │   └── http_client.py   # Scope-enforced, redirect-safe async HTTP client
│   ├── discovery/           # In-scope endpoint discovery (V1.2)
│   │   ├── parser.py        # Pure-stdlib HTML link/form/parameter & robots.txt parser
│   │   └── crawler.py       # Conservative BFS EndpointDiscoveryEngine
│   ├── xss/                 # Static & passive XSS auditing (V1.3)
│   │   ├── context.py       # HTML/JS reflection context classifier
│   │   ├── encoding.py      # Output-encoding inspection & evaluation helpers
│   │   ├── dom_sinks.py     # Static inline <script> DOM source-to-sink analyzer
│   │   ├── headers.py       # Passive CSP & X-Content-Type-Options header auditor
│   │   └── auditor.py       # PassiveXssAuditor (local files & normal GET responses)
│   ├── sqli/                # Passive SQLi error-fingerprint analysis (V1.4)
│   │   ├── fingerprints.py  # Multi-engine DB error signature matcher
│   │   ├── diff.py          # Baseline response comparison & anomaly scoring
│   │   └── auditor.py       # PassiveSqliAuditor (local files & normal GET responses)
│   ├── analyzer/            # Evidence correlation & findings store (V1.5)
│   │   ├── correlator.py    # Deduplication, filtering, sorting & FindingsSummary
│   │   └── repository.py    # FindingsRepository (SQLite queries & verification updates)
│   ├── reporting/           # Multi-format report engine (V1.6)
│   │   ├── models.py        # ReportBundle & ReportFormat contracts
│   │   ├── builders.py      # JSON, Markdown, escaped HTML, and pure-Python PDF 1.4
│   │   └── exporter.py      # ReportExporter (SQLite -> reports/)
│   └── utils/               # Shared helpers
├── tests/                   # pytest test suite
├── docs/                    # Architecture specs and milestone reports
├── reports/                 # Generated assessment reports (gitignored)
├── pyproject.toml           # PEP 621 packaging & tool configuration
├── requirements.txt         # Runtime and dev dependencies
├── LICENSE                  # MIT License
└── README.md
```

## Data Flow (Target Architecture)

```text
CLI (sarabx)
  └─> Config & Scope Guard (authorized allowlist + rate limits + emergency stop)
        └─> Discovery Engine (in-scope URLs, forms, GET/POST parameters)
              ├─> XSS Analysis Engine (canary reflection, HTML/JS context, encoding, DOM sinks)
              └─> SQLi Analysis Engine (passive error fingerprints, baseline diff, anomaly score)
                    └─> Analyzer & Findings Store (SQLite: scans, endpoints, findings)
                          └─> Reporting Engine (JSON / HTML / Markdown / PDF)
```

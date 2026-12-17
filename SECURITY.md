# Security Policy

## Authorized Use Only

**SARABX** is designed exclusively for authorized web security research, defensive auditing, and isolated local laboratory testing.

- Explicit authorization is required by default (`scope.authorized = false`).
- Targets are restricted by strict domain allowlists (`scope.allowed_domains`).
- Local laboratory testing is enforced via `scope.lab_mode = true` (loopback and private RFC 1918 / `.local` hosts only).
- Conservative rate limits (`2.0 req/s`, `max_requests = 200`, `concurrency = 3`) and immediate `SIGINT`/`SIGTERM` emergency-stop handling are enabled by default.
- SARABX performs passive/static analysis without automated exploitation, database extraction, or untrusted JavaScript execution.

## Reporting a Vulnerability in SARABX

If you discover a security bug in SARABX itself (for example, a scope-guard bypass, redirect-validation flaw, or HTML report escaping issue):

1. Do **not** open a public issue with unpatched exploit details.
2. Prepare a minimal reproduction case (input, expected behavior, observed behavior).
3. Contact the repository maintainers privately via GitHub Security Advisories.

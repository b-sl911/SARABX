"""Authorization enforcement, strict domain validation, and lab-mode scope guard.

Every outbound request in SARABX must pass through ``ScopeGuard`` before any
network I/O is attempted. By default, authorization is denied, the domain
allowlist is empty, and subdomains are excluded.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from sarabx.config.settings import ScopeConfig
from sarabx.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    ScopeViolationError,
)

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
LAB_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".test",
    ".lab",
    ".internal",
)

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return an IP address object if ``host`` is a valid IPv4/IPv6 literal, else None."""
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def normalize_and_validate_domain(raw_domain: str) -> str:
    """Normalize and strictly validate a domain name or IP address.

    Rejects schemes, paths, ports, credentials, wildcards, and malformed labels.

    Args:
        raw_domain: Raw domain or IP string supplied by configuration or CLI.

    Returns:
        Normalized lowercase hostname or canonical IP string.

    Raises:
        ConfigurationError: If the value is not a valid domain or IP address.
    """
    cleaned = raw_domain.strip().lower().rstrip(".")
    if not cleaned:
        raise ConfigurationError("Domain entry cannot be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ConfigurationError(f"Domain contains whitespace: {raw_domain!r}")

    if "://" in cleaned or "/" in cleaned or "?" in cleaned or "#" in cleaned:
        raise ConfigurationError(
            f"Domain must be a bare hostname or IP without scheme or path: {raw_domain!r}"
        )

    if "@" in cleaned or "*" in cleaned:
        raise ConfigurationError(
            f"Wildcards and credentials are not permitted in domain allowlists: {raw_domain!r}"
        )

    ip_obj = _parse_ip(cleaned)
    if ip_obj is not None:
        return str(ip_obj)

    if ":" in cleaned:
        raise ConfigurationError(
            f"Ports are not permitted in domain allowlist entries: {raw_domain!r}"
        )

    if len(cleaned) > 253:
        raise ConfigurationError(f"Domain exceeds maximum DNS length (253): {raw_domain!r}")

    labels = cleaned.split(".")
    if any(not _HOST_LABEL_RE.match(label) for label in labels):
        raise ConfigurationError(f"Invalid hostname syntax: {raw_domain!r}")

    if len(labels) > 1 and labels[-1].isdigit():
        raise ConfigurationError(f"Invalid numeric top-level domain: {raw_domain!r}")

    return cleaned


def is_lab_host(host: str) -> bool:
    """Return True if ``host`` is a local loopback or private isolated lab host."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return False

    if cleaned == "localhost" or cleaned.endswith(LAB_HOST_SUFFIXES):
        return True

    ip_obj = _parse_ip(cleaned)
    if ip_obj is not None:
        return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)

    return False


class ScopeDecision(BaseModel):
    """Structured result of evaluating a URL against the active scope policy."""

    model_config = ConfigDict(frozen=True)

    url: str
    scheme: str | None = None
    normalized_host: str | None = None
    in_scope: bool
    authorized: bool
    lab_mode: bool
    lab_host: bool = False
    matched_domain: str | None = None
    reason: str


class ScopeGuard:
    """Enforces explicit authorization, strict allowlisting, and lab-mode boundaries."""

    def __init__(self, config: ScopeConfig) -> None:
        self._config = config
        self._allowed_domains: tuple[str, ...] = tuple(
            normalize_and_validate_domain(domain) for domain in config.allowed_domains
        )

    @property
    def config(self) -> ScopeConfig:
        """Return the underlying ``ScopeConfig``."""
        return self._config

    @property
    def allowed_domains(self) -> tuple[str, ...]:
        """Return the validated, normalized allowlisted domains."""
        return self._allowed_domains

    def validate_policy(self) -> None:
        """Verify that the active scope configuration is valid and ready for scanning.

        Raises:
            AuthorizationError: If ``scope.authorized`` is False.
            ScopeViolationError: If ``allowed_domains`` is empty or violates ``lab_mode``.
        """
        if not self._config.authorized:
            raise AuthorizationError(
                "Explicit scan authorization is required (set scope.authorized=true)."
            )

        if not self._allowed_domains:
            raise ScopeViolationError(
                "No allowed domains configured. Add at least one domain to scope.allowed_domains."
            )

        if self._config.lab_mode:
            non_lab = [domain for domain in self._allowed_domains if not is_lab_host(domain)]
            if non_lab:
                joined = ", ".join(non_lab)
                raise ScopeViolationError(
                    f"Lab mode is enabled, but non-lab domains are configured: {joined}"
                )

    def _match_allowed_domain(self, host: str) -> str | None:
        host_is_ip = _parse_ip(host) is not None
        for allowed in self._allowed_domains:
            if host == allowed:
                return allowed
            if (
                self._config.allow_subdomains
                and not host_is_ip
                and _parse_ip(allowed) is None
                and host.endswith(f".{allowed}")
            ):
                return allowed
        return None

    def evaluate_url(self, url: str) -> ScopeDecision:
        """Evaluate whether ``url`` is authorized and strictly within scope.

        This method does not raise on scope/authorization denials; it returns a
        detailed ``ScopeDecision`` suitable for logging, filtering, and CLI output.
        """
        raw_url = url.strip()
        if not raw_url:
            return ScopeDecision(
                url=url,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason="Target URL cannot be empty.",
            )

        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme or None,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason=(
                    f"Unsupported URL scheme {scheme!r}; only 'http' and 'https' are permitted."
                ),
            )

        if parsed.username is not None or parsed.password is not None:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason="Embedded credentials in URLs are not permitted.",
            )

        try:
            _ = parsed.port
        except ValueError:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason="Target URL contains an invalid port number.",
            )

        raw_host = parsed.hostname
        if not raw_host:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason="Target URL is missing a valid hostname.",
            )

        try:
            host = normalize_and_validate_domain(raw_host)
        except ConfigurationError as exc:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                in_scope=False,
                authorized=self._config.authorized,
                lab_mode=self._config.lab_mode,
                reason=str(exc),
            )

        lab_host = is_lab_host(host)

        if not self._config.authorized:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                normalized_host=host,
                in_scope=False,
                authorized=False,
                lab_mode=self._config.lab_mode,
                lab_host=lab_host,
                reason="Explicit scan authorization is not enabled (scope.authorized=false).",
            )

        if not self._allowed_domains:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                normalized_host=host,
                in_scope=False,
                authorized=True,
                lab_mode=self._config.lab_mode,
                lab_host=lab_host,
                reason="No allowed domains are configured in scope.allowed_domains.",
            )

        if self._config.lab_mode and not lab_host:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                normalized_host=host,
                in_scope=False,
                authorized=True,
                lab_mode=True,
                lab_host=False,
                reason=(
                    f"Lab mode is enabled; host {host!r} is not a local loopback "
                    "or private lab host."
                ),
            )

        matched = self._match_allowed_domain(host)
        if matched is None:
            return ScopeDecision(
                url=raw_url,
                scheme=scheme,
                normalized_host=host,
                in_scope=False,
                authorized=True,
                lab_mode=self._config.lab_mode,
                lab_host=lab_host,
                reason=f"Host {host!r} is not in the configured allowed_domains list.",
            )

        return ScopeDecision(
            url=raw_url,
            scheme=scheme,
            normalized_host=host,
            in_scope=True,
            authorized=True,
            lab_mode=self._config.lab_mode,
            lab_host=lab_host,
            matched_domain=matched,
            reason=f"Host {host!r} is authorized and matches allowed domain {matched!r}.",
        )

    def assert_in_scope(self, url: str) -> ScopeDecision:
        """Assert that ``url`` is authorized and within scope, raising on violation."""
        decision = self.evaluate_url(url)
        if not decision.authorized:
            raise AuthorizationError(decision.reason)
        if not decision.in_scope:
            raise ScopeViolationError(decision.reason)
        return decision

    def is_in_scope(self, url: str) -> bool:
        """Return True if ``url`` is both authorized and within the configured scope."""
        return self.evaluate_url(url).in_scope

"""Automated tests for SARABX scope guard, domain validation, and lab mode."""

from __future__ import annotations

import pytest

from sarabx.config.settings import ScopeConfig
from sarabx.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    ScopeViolationError,
)
from sarabx.scanner.scope import (
    ScopeGuard,
    is_lab_host,
    normalize_and_validate_domain,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("  api.example.com  ", "api.example.com"),
        ("localhost", "localhost"),
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("192.168.10.25", "192.168.10.25"),
    ],
)
def test_normalize_and_validate_domain_accepts_valid_hosts(raw: str, expected: str) -> None:
    assert normalize_and_validate_domain(raw) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "   ",
        "http://example.com",
        "example.com/path",
        "example.com:8080",
        "*.example.com",
        "user@example.com",
        "bad host.com",
        "-bad.example.com",
        "example.123",
    ],
)
def test_normalize_and_validate_domain_rejects_invalid_hosts(invalid: str) -> None:
    with pytest.raises(ConfigurationError):
        normalize_and_validate_domain(invalid)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost", True),
        ("app.localhost", True),
        ("dvwa.local", True),
        ("juice.lab", True),
        ("target.test", True),
        ("127.0.0.1", True),
        ("127.0.1.5", True),
        ("::1", True),
        ("10.0.0.5", True),
        ("172.16.0.10", True),
        ("192.168.1.50", True),
        ("example.com", False),
        ("8.8.8.8", False),
        ("1.1.1.1", False),
    ],
)
def test_is_lab_host_classification(host: str, expected: bool) -> None:
    assert is_lab_host(host) is expected


def test_validate_policy_requires_authorization_and_domains() -> None:
    guard_unauth = ScopeGuard(ScopeConfig(authorized=False, allowed_domains=["example.com"]))
    with pytest.raises(AuthorizationError):
        guard_unauth.validate_policy()

    guard_empty = ScopeGuard(ScopeConfig(authorized=True, allowed_domains=[]))
    with pytest.raises(ScopeViolationError):
        guard_empty.validate_policy()

    guard_lab_conflict = ScopeGuard(
        ScopeConfig(authorized=True, allowed_domains=["example.com"], lab_mode=True)
    )
    with pytest.raises(ScopeViolationError, match="Lab mode"):
        guard_lab_conflict.validate_policy()

    guard_ok = ScopeGuard(
        ScopeConfig(authorized=True, allowed_domains=["127.0.0.1", "dvwa.local"], lab_mode=True)
    )
    guard_ok.validate_policy()


def test_scope_guard_exact_and_subdomain_matching() -> None:
    strict_guard = ScopeGuard(
        ScopeConfig(
            authorized=True,
            allowed_domains=["example.com"],
            allow_subdomains=False,
        )
    )
    assert strict_guard.is_in_scope("https://example.com/search?q=1") is True
    assert strict_guard.is_in_scope("https://sub.example.com/") is False
    assert strict_guard.is_in_scope("https://evil-example.com/") is False

    sub_guard = ScopeGuard(
        ScopeConfig(
            authorized=True,
            allowed_domains=["example.com"],
            allow_subdomains=True,
        )
    )
    decision = sub_guard.assert_in_scope("https://api.sub.example.com:8443/v1")
    assert decision.in_scope is True
    assert decision.matched_domain == "example.com"
    assert sub_guard.is_in_scope("https://notexample.com/") is False


def test_scope_guard_rejects_unsafe_urls() -> None:
    guard = ScopeGuard(ScopeConfig(authorized=True, allowed_domains=["127.0.0.1", "example.com"]))

    for bad_url in (
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://user:pass@example.com/admin",
        "http://example.com:notaport/test",
    ):
        decision = guard.evaluate_url(bad_url)
        assert decision.in_scope is False
        with pytest.raises(ScopeViolationError):
            guard.assert_in_scope(bad_url)


def test_scope_guard_lab_mode_enforces_local_targets() -> None:
    guard = ScopeGuard(
        ScopeConfig(
            authorized=True,
            allowed_domains=["127.0.0.1", "localhost"],
            lab_mode=True,
        )
    )
    decision = guard.assert_in_scope("http://127.0.0.1:8000/login")
    assert decision.in_scope is True
    assert decision.lab_host is True

    public_decision = guard.evaluate_url("https://example.com/")
    assert public_decision.in_scope is False
    assert public_decision.lab_host is False
    assert "Lab mode" in public_decision.reason

"""Unit tests for defensive target scope validation."""

import pytest

from app.core.exceptions import ScopeViolationError
from app.core.scope_guard import validate_target_spec

ALLOWED = ["192.168.56.0/24", "10.0.2.0/24", "127.0.0.1/32"]


def test_accepts_any_valid_ip_or_subnet_when_unrestricted() -> None:
    scope = validate_target_spec("10.71.193.245, 192.168.1.0/24, 93.184.216.34")
    assert scope.total_hosts == 258
    assert "10.71.193.245" in scope.target_tokens
    assert "192.168.1.0/24" in scope.target_tokens
    assert "93.184.216.34" in scope.target_tokens


def test_accepts_single_lab_ip_and_cidr_when_restricted() -> None:
    scope = validate_target_spec("192.168.56.101, 10.0.2.0/29", ALLOWED, allow_private_only=True)
    assert scope.total_hosts == 9
    assert "192.168.56.101" in scope.target_tokens
    assert "10.0.2.0/29" in scope.target_tokens


def test_accepts_loopback_when_allowlisted() -> None:
    scope = validate_target_spec("127.0.0.1", ALLOWED, allow_private_only=True)
    assert scope.total_hosts == 1
    assert scope.target_tokens == ["127.0.0.1"]


def test_blocks_public_ip_when_private_only_enabled() -> None:
    with pytest.raises(ScopeViolationError, match="outside private/loopback"):
        validate_target_spec("8.8.8.8", ALLOWED, allow_private_only=True)


def test_blocks_private_ip_outside_allowlist_when_configured() -> None:
    with pytest.raises(ScopeViolationError, match="outside authorized CIDRs"):
        validate_target_spec("192.168.99.5", ALLOWED, allow_private_only=True)


def test_blocks_option_injection_and_hostnames() -> None:
    with pytest.raises(ScopeViolationError, match="flag-like prefixes"):
        validate_target_spec("-iL /etc/passwd")

    with pytest.raises(ScopeViolationError, match="valid IPv4/IPv6"):
        validate_target_spec("scanme.nmap.org")


def test_blocks_excessive_host_count() -> None:
    with pytest.raises(ScopeViolationError, match="exceeding max_scan_hosts"):
        validate_target_spec("192.168.56.0/24", max_scan_hosts=16)


def test_blocks_empty_target() -> None:
    with pytest.raises(ScopeViolationError, match="cannot be empty"):
        validate_target_spec("   ")

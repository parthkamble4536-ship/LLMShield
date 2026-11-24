"""Unit tests for two-tier network security policy, SSRF defenses, and IP obfuscation."""

import ipaddress
import pytest
from unittest.mock import patch

from backend.app.adapters.network.policy import (
    NetworkSecurityPolicy,
    parse_and_normalize_host,
)
from backend.app.core.exceptions import SSRFProtectionViolation


def test_ip_obfuscation_parsing():
    """Verify parser normalizes decimal, hex, octal, and mapped IPv6 strings."""
    # Standard IPv4
    assert parse_and_normalize_host("127.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    # Decimal integer
    assert parse_and_normalize_host("2130706433") == ipaddress.IPv4Address("127.0.0.1")
    # Hex integer
    assert parse_and_normalize_host("0x7f000001") == ipaddress.IPv4Address("127.0.0.1")
    # Dotted hex
    assert parse_and_normalize_host("0x7f.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    # Dotted octal
    assert parse_and_normalize_host("0177.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    # IPv4-mapped IPv6
    assert parse_and_normalize_host("::ffff:127.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    # Hostname preserved
    assert parse_and_normalize_host("api.openai.com") == "api.openai.com"


def test_external_tier_blocks_loopback_and_private_ips():
    """Verify EXTERNAL_DEFAULT policy strictly blocks RFC 1918 and loopback destinations."""
    policy = NetworkSecurityPolicy(boundary="EXTERNAL_DEFAULT")

    forbidden_ips = [
        "127.0.0.1",
        "127.0.0.254",
        "10.0.0.1",
        "172.16.50.1",
        "192.168.1.100",
        "169.254.169.254",
        "169.254.170.2",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ]

    for ip_str in forbidden_ips:
        with pytest.raises(SSRFProtectionViolation):
            policy.validate_ip(ipaddress.ip_address(ip_str))


def test_cloud_metadata_unconditionally_blocked_in_all_tiers():
    """Verify AWS/GCP/Azure metadata IPs and hostnames are forbidden even in INTERNAL_AUTHORIZED."""
    # Test across both tiers
    for boundary in ("EXTERNAL_DEFAULT", "INTERNAL_AUTHORIZED"):
        policy = NetworkSecurityPolicy(boundary=boundary, developer_local_mode=True)

        for meta_ip in ("169.254.169.254", "169.254.170.2", "fd00:ec2::254"):
            with pytest.raises(SSRFProtectionViolation) as exc_info:
                policy.validate_ip(ipaddress.ip_address(meta_ip))
            assert "metadata" in str(exc_info.value).lower()

        for meta_host in ("metadata.google.internal", "instance-data"):
            with pytest.raises(SSRFProtectionViolation):
                policy.resolve_and_validate(meta_host)


def test_internal_tier_permits_authorized_cidr():
    """Verify INTERNAL_AUTHORIZED permits destinations matching approved CIDRs."""
    policy = NetworkSecurityPolicy(
        boundary="INTERNAL_AUTHORIZED",
        allowed_internal_cidrs=["10.50.0.0/16", "172.20.0.0/16"],
    )

    # Allowed internal destinations
    policy.validate_ip(ipaddress.ip_address("10.50.1.5"))
    policy.validate_ip(ipaddress.ip_address("172.20.10.1"))

    # Denied: outside approved CIDRs
    with pytest.raises(SSRFProtectionViolation) as exc_info:
        policy.validate_ip(ipaddress.ip_address("10.99.1.1"))
    assert "outside authorized internal CIDR scope" in str(exc_info.value)


def test_dns_rebinding_simulation_catches_mixed_addresses():
    """Simulate DNS resolution returning multiple IPs where one is private (DNS Rebinding/Pinning defense)."""
    policy = NetworkSecurityPolicy(boundary="EXTERNAL_DEFAULT")

    # Mock getaddrinfo returning both a public IP and a private/rebinding IP
    mock_addrs = [
        (2, 1, 6, "", ("93.184.216.34", 80)),
        (2, 1, 6, "", ("127.0.0.1", 80)),      # Injected private rebinding IP
    ]

    with patch("socket.getaddrinfo", return_value=mock_addrs):
        with pytest.raises(SSRFProtectionViolation) as exc_info:
            policy.resolve_and_validate("rebinding-attacker.domain", port=80)
        assert "blocked external range" in str(exc_info.value)


def test_url_validation_rejects_non_http_schemes():
    """Verify file://, gopher://, ftp:// schemes are rejected."""
    policy = NetworkSecurityPolicy(boundary="EXTERNAL_DEFAULT")

    for bad_url in ("file:///etc/passwd", "gopher://127.0.0.1/", "ftp://example.com/"):
        with pytest.raises(SSRFProtectionViolation) as exc_info:
            policy.validate_url(bad_url)
        assert "Unsupported URL scheme" in str(exc_info.value)

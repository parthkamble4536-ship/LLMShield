"""Network security policy and address validation for SSRF defense.

Enforces:
- Two-tier security policy: EXTERNAL_DEFAULT and INTERNAL_AUTHORIZED.
- Strict rejection of loopback, private, link-local, multicast, and cloud metadata.
- Rejection of IP obfuscation (decimal integer, octal, hex, IPv4-mapped IPv6).
- DNS-to-connection validation (all resolved IPs verified).
- Complete blocking of cloud metadata (169.254.169.254, fd00:ec2::254, etc.) in all tiers.
"""

import ipaddress
import socket
from typing import Literal
from urllib.parse import urlsplit

from backend.app.core.config import settings
from backend.app.core.exceptions import SSRFProtectionViolation
from backend.app.core.logging import logger

# Cloud metadata addresses that are unconditionally blocked in ALL modes
BLOCKED_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),  # AWS, GCP, Azure, OpenStack IMDS
    ipaddress.ip_address("169.254.170.2"),    # AWS ECS task metadata
    ipaddress.ip_address("fd00:ec2::254"),     # AWS EC2 IMDSv6
}

BLOCKED_METADATA_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "imds.amazonaws.com",
}

# Standard blocked IPv4 network ranges for EXTERNAL_DEFAULT tier
BLOCKED_IPV4_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # Current network / broadcast
    ipaddress.ip_network("10.0.0.0/8"),         # Private RFC 1918
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-Grade NAT RFC 6598
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local & Metadata
    ipaddress.ip_network("172.16.0.0/12"),      # Private RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # Private RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),      # Network Benchmark Tests RFC 2544
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
]

# Standard blocked IPv6 network ranges for EXTERNAL_DEFAULT tier
BLOCKED_IPV6_NETWORKS = [
    ipaddress.ip_network("::/128"),             # Unspecified
    ipaddress.ip_network("::1/128"),            # Loopback
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    ipaddress.ip_network("64:ff9b::/96"),       # IPv4/IPv6 translation
    ipaddress.ip_network("100::/64"),           # Discard-only
    ipaddress.ip_network("2001::/32"),          # TEREDO
    ipaddress.ip_network("2001:2::/48"),        # Benchmarking
    ipaddress.ip_network("2001:db8::/32"),      # Documentation
    ipaddress.ip_network("2002::/16"),          # 6to4
    ipaddress.ip_network("fc00::/7"),           # Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),          # Link-local unicast
    ipaddress.ip_network("ff00::/8"),           # Multicast
]


def parse_and_normalize_host(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | str:
    """Detect and normalize IP obfuscation (decimal, hex, octal, IPv4-mapped IPv6).

    Returns:
        An IPv4Address, IPv6Address, or clean hostname string.
    """
    clean = raw_host.strip("[]").strip()

    # 1. Standard IP string parsing
    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # 2. Integer decimal or hex representation (e.g. 2130706433 or 0x7f000001)
    try:
        val = int(clean, 0)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    except (ValueError, OverflowError):
        pass

    # 3. Dotted octal or hex components (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = clean.split(".")
    if len(parts) == 4:
        try:
            byte_vals = []
            for p in parts:
                if p.startswith("0") and len(p) > 1 and p[1].isdigit() and not p.startswith(("0x", "0X", "0o", "0O")):
                    byte_vals.append(int(p, 8))
                else:
                    byte_vals.append(int(p, 0))
            if all(0 <= b <= 255 for b in byte_vals):
                int_val = (byte_vals[0] << 24) | (byte_vals[1] << 16) | (byte_vals[2] << 8) | byte_vals[3]
                return ipaddress.IPv4Address(int_val)
        except (ValueError, OverflowError):
            pass

    return clean.lower()


class NetworkSecurityPolicy:
    """Two-tier network security policy enforcement."""

    def __init__(
        self,
        boundary: Literal["EXTERNAL_DEFAULT", "INTERNAL_AUTHORIZED"] = "EXTERNAL_DEFAULT",
        allowed_internal_cidrs: list[str] | None = None,
        developer_local_mode: bool = False,
    ) -> None:
        self.boundary = boundary
        self.developer_local_mode = developer_local_mode or settings.DEVELOPER_LOCAL_MODE
        self.allowed_internal_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

        if allowed_internal_cidrs:
            for cidr in allowed_internal_cidrs:
                try:
                    self.allowed_internal_networks.append(ipaddress.ip_network(cidr, strict=False))
                except ValueError as e:
                    raise SSRFProtectionViolation(f"Invalid internal CIDR rule '{cidr}': {e}") from e

    def validate_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        """Validate an individual IP address against the policy."""
        # Unpack IPv4-mapped IPv6
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

        # 1. Unconditionally block cloud metadata in ALL tiers
        if ip in BLOCKED_METADATA_IPS:
            raise SSRFProtectionViolation(
                f"Access denied: Cloud metadata IP '{ip}' is strictly forbidden across all network tiers."
            )

        # 2. Developer local mode override for loopback only (metadata still blocked)
        if self.developer_local_mode and ip.is_loopback:
            return

        # 3. Tier-based validation
        if self.boundary == "EXTERNAL_DEFAULT":
            # Must be a public, non-private, non-loopback IP
            if ip.version == 4:
                for net in BLOCKED_IPV4_NETWORKS:
                    if ip in net:
                        raise SSRFProtectionViolation(
                            f"SSRF violation: IP '{ip}' belongs to blocked external range '{net}'."
                        )
            else:
                for net in BLOCKED_IPV6_NETWORKS:
                    if ip in net:
                        raise SSRFProtectionViolation(
                            f"SSRF violation: IPv6 '{ip}' belongs to blocked external range '{net}'."
                        )

            if not ip.is_global:
                raise SSRFProtectionViolation(f"SSRF violation: Destination IP '{ip}' is not globally routable.")

        elif self.boundary == "INTERNAL_AUTHORIZED":
            # Loopback blocked unless developer local mode explicitly enabled
            if ip.is_loopback and not self.developer_local_mode:
                raise SSRFProtectionViolation(f"Access denied: Loopback IP '{ip}' requires developer mode.")

            # If specific internal CIDRs were configured, verify IP is covered
            if self.allowed_internal_networks:
                in_allowed = any(ip in net for net in self.allowed_internal_networks)
                if not in_allowed:
                    raise SSRFProtectionViolation(
                        f"Access denied: IP '{ip}' is outside authorized internal CIDR scope."
                    )
            else:
                # INTERNAL_AUTHORIZED without specific CIDRs permits private networks, but still blocks link-local/metadata
                if ip.is_link_local:
                    raise SSRFProtectionViolation(
                        f"Access denied: Link-local IP '{ip}' is forbidden in internal targets."
                    )

    def resolve_and_validate(self, host: str, port: int = 80) -> list[str]:
        """Resolve host and validate EVERY returned IP address.

        Returns:
            List of validated IP address strings.
        """
        if host.lower() in BLOCKED_METADATA_HOSTNAMES:
            raise SSRFProtectionViolation(
                f"Access denied: Cloud metadata hostname '{host}' is forbidden."
            )

        parsed = parse_and_normalize_host(host)
        if isinstance(parsed, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            self.validate_ip(parsed)
            return [str(parsed)]

        # Hostname resolution
        try:
            addr_info = socket.getaddrinfo(
                host,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as e:
            raise SSRFProtectionViolation(f"DNS resolution failed for target host '{host}': {e}") from e

        if not addr_info:
            raise SSRFProtectionViolation(f"No IP addresses resolved for target host '{host}'.")

        validated_ips: list[str] = []
        for info in addr_info:
            sockaddr = info[4]
            ip_str = sockaddr[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as e:
                raise SSRFProtectionViolation(f"Invalid resolved IP '{ip_str}': {e}") from e

            # Validate EVERY resolved IP. If any IP violates policy, the target is rejected.
            self.validate_ip(ip_obj)
            if ip_str not in validated_ips:
                validated_ips.append(ip_str)

        return validated_ips

    def validate_url(self, url: str) -> str:
        """Validate URL scheme and host against security policy."""
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            raise SSRFProtectionViolation(
                f"Unsupported URL scheme '{parts.scheme}'. Only 'http' and 'https' are permitted."
            )

        if not parts.hostname:
            raise SSRFProtectionViolation(f"URL '{url}' lacks a valid hostname.")

        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        self.resolve_and_validate(parts.hostname, port)
        return url

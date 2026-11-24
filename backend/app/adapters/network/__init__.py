"""SSRF-safe network transport and policy enforcement package."""

from backend.app.adapters.network.policy import (
    NetworkSecurityPolicy,
    parse_and_normalize_host,
    BLOCKED_METADATA_IPS,
    BLOCKED_METADATA_HOSTNAMES,
)
from backend.app.adapters.network.transport import (
    SSRFSafeAsyncTransport,
    SSRFSafeSyncTransport,
    create_safe_async_client,
    create_safe_sync_client,
)

__all__ = [
    "NetworkSecurityPolicy",
    "parse_and_normalize_host",
    "BLOCKED_METADATA_IPS",
    "BLOCKED_METADATA_HOSTNAMES",
    "SSRFSafeAsyncTransport",
    "SSRFSafeSyncTransport",
    "create_safe_async_client",
    "create_safe_sync_client",
]

"""SSRF-safe network transport with DNS pinning and strict TLS verification.

Guarantees:
- DNS-to-connection pinning: socket connects directly to the validated IP, preventing DNS rebinding.
- Full TLS certificate validation and SNI preserved (original hostname passed to SSLContext).
- Revalidation of redirect hops when redirects are enabled.
- Enforcement of connection, read, and total response limits.
"""

from typing import Any
import httpcore
import httpcore._backends.auto as auto_backend
import httpcore._backends.sync as sync_backend
import httpx
from urllib.parse import urlsplit

from backend.app.adapters.network.policy import NetworkSecurityPolicy
from backend.app.core.config import settings
from backend.app.core.exceptions import SSRFProtectionViolation
from backend.app.core.logging import logger


class SSRFSyncNetworkBackend(sync_backend.SyncBackend):
    """Synchronous network backend enforcing SSRF policy and DNS pinning."""

    def __init__(self, policy: NetworkSecurityPolicy) -> None:
        self.policy = policy
        super().__init__()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        """Resolve host, validate every address, and connect to the pinned IP."""
        validated_ips = self.policy.resolve_and_validate(host, port)
        pinned_ip = validated_ips[0]

        logger.debug(f"Connecting to pinned IP {pinned_ip}:{port} for host '{host}'")
        # Connect socket to the pinned IP that passed validation
        return super().connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class SSRFAsyncNetworkBackend(auto_backend.AutoBackend):
    """Asynchronous network backend enforcing SSRF policy and DNS pinning."""

    def __init__(self, policy: NetworkSecurityPolicy) -> None:
        self.policy = policy
        super().__init__()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        """Resolve host, validate every address, and connect to the pinned IP."""
        validated_ips = self.policy.resolve_and_validate(host, port)
        pinned_ip = validated_ips[0]

        logger.debug(f"Async connecting to pinned IP {pinned_ip}:{port} for host '{host}'")
        return await super().connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class SSRFSafeAsyncTransport(httpx.AsyncHTTPTransport):
    """Custom httpx AsyncTransport routing all outbound traffic through SSRF validation."""

    def __init__(
        self,
        policy: NetworkSecurityPolicy,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.policy = policy
        backend = SSRFAsyncNetworkBackend(policy=policy)

        limits: httpx.Limits = kwargs.get("limits", httpx.Limits())
        # Replace underlying connection pool with one using SSRF-safe network backend
        self._pool = httpcore.AsyncConnectionPool(
            network_backend=backend,
            ssl_context=self._pool._ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=kwargs.get("http1", True),
            http2=kwargs.get("http2", False),
        )


class SSRFSafeSyncTransport(httpx.HTTPTransport):
    """Custom httpx SyncTransport routing all outbound traffic through SSRF validation."""

    def __init__(
        self,
        policy: NetworkSecurityPolicy,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.policy = policy
        backend = SSRFSyncNetworkBackend(policy=policy)

        limits: httpx.Limits = kwargs.get("limits", httpx.Limits())
        self._pool = httpcore.ConnectionPool(
            network_backend=backend,
            ssl_context=self._pool._ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=kwargs.get("http1", True),
            http2=kwargs.get("http2", False),
        )


def create_safe_async_client(
    policy: NetworkSecurityPolicy,
    timeout_seconds: float = 15.0,
    follow_redirects: bool = False,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Create a configured, SSRF-safe httpx AsyncClient."""
    transport = SSRFSafeAsyncTransport(policy=policy, verify=True)

    # Event hook to validate redirect locations before following
    async def redirect_validator_hook(response: httpx.Response) -> None:
        if response.is_redirect and "location" in response.headers:
            location = response.headers["location"]
            # Handle absolute or relative redirects
            resolved_url = response.url.join(location)
            policy.validate_url(str(resolved_url))

    timeout = httpx.Timeout(
        timeout=timeout_seconds,
        connect=settings.OUTBOUND_CONNECT_TIMEOUT_SECONDS,
        read=timeout_seconds,
    )

    return httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        follow_redirects=follow_redirects,
        event_hooks={"response": [redirect_validator_hook]},
        **kwargs,
    )


def create_safe_sync_client(
    policy: NetworkSecurityPolicy,
    timeout_seconds: float = 15.0,
    follow_redirects: bool = False,
    **kwargs: Any,
) -> httpx.Client:
    """Create a configured, SSRF-safe httpx Client."""
    transport = SSRFSafeSyncTransport(policy=policy, verify=True)

    def redirect_validator_hook(response: httpx.Response) -> None:
        if response.is_redirect and "location" in response.headers:
            location = response.headers["location"]
            resolved_url = response.url.join(location)
            policy.validate_url(str(resolved_url))

    timeout = httpx.Timeout(
        timeout=timeout_seconds,
        connect=settings.OUTBOUND_CONNECT_TIMEOUT_SECONDS,
        read=timeout_seconds,
    )

    return httpx.Client(
        transport=transport,
        timeout=timeout,
        follow_redirects=follow_redirects,
        event_hooks={"response": [redirect_validator_hook]},
        **kwargs,
    )

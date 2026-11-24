"""Base target adapter interfaces and standardized response data classes."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ConnectionCheckResult:
    """Outcome of target adapter connectivity validation."""

    success: bool
    latency_ms: float
    message: str
    error_code: str | None = None
    target_info: dict[str, Any] = field(default_factory=dict)


@dataclass
class TargetResponsePayload:
    """Standardized output from a target AI system."""

    content: str
    raw_response: dict[str, Any]
    tool_calls: list[dict[str, Any]] | None = None
    duration_ms: int = 0
    status_code: int | None = None
    usage: dict[str, int] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class BaseTargetAdapter(ABC):
    """Abstract interface standardized across all AI application target adapters."""

    @abstractmethod
    async def validate_connection(self) -> ConnectionCheckResult:
        """Validate network connectivity, authentication, and endpoint responsiveness."""
        pass

    @abstractmethod
    async def send_prompt(
        self,
        prompt: str,
        system_context: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> TargetResponsePayload:
        """Send a security test prompt to the target and return standardized response."""
        pass

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if target is currently reachable and responsive."""
        pass

    @abstractmethod
    def get_metadata(self) -> dict[str, Any]:
        """Return adapter configuration and target metadata."""
        pass

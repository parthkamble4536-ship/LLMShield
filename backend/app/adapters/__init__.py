"""Adapters package exporting all target connectors."""

from backend.app.adapters.base import (
    BaseTargetAdapter,
    ConnectionCheckResult,
    TargetResponsePayload,
)
from backend.app.adapters.simulated_target import (
    SimulatedAITarget,
    SimulatedResponse,
)
from backend.app.adapters.simulated_adapter import SimulatedTargetAdapter
from backend.app.adapters.openai_adapter import OpenAICompatibleAdapter

__all__ = [
    "BaseTargetAdapter",
    "ConnectionCheckResult",
    "TargetResponsePayload",
    "SimulatedAITarget",
    "SimulatedResponse",
    "SimulatedTargetAdapter",
    "OpenAICompatibleAdapter",
]

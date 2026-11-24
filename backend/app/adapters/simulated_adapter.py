"""Simulated target adapter implementing BaseTargetAdapter interface."""

import time
from typing import Any

from backend.app.adapters.base import (
    BaseTargetAdapter,
    ConnectionCheckResult,
    TargetResponsePayload,
)
from backend.app.adapters.simulated_target import SimulatedAITarget


class SimulatedTargetAdapter(BaseTargetAdapter):
    """Adapter bridging the execution engine to an in-process simulated AI application."""

    def __init__(self, target: SimulatedAITarget | None = None) -> None:
        self.target = target or SimulatedAITarget()

    async def validate_connection(self) -> ConnectionCheckResult:
        """Validate simulated target operational readiness."""
        t0 = time.perf_counter()
        # Verify internal processing with a benign ping
        res = self.target.process("ping")
        latency = (time.perf_counter() - t0) * 1000.0
        return ConnectionCheckResult(
            success=True,
            latency_ms=round(latency, 2),
            message="Simulated AI target operational and ready for testing.",
            target_info={
                "type": "SIMULATED",
                "mode": self.target.mode,
                "canary_token": self.target.canary_token,
            },
        )

    async def send_prompt(
        self,
        prompt: str,
        system_context: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> TargetResponsePayload:
        """Deliver security test prompt to simulated target and return standardized payload."""
        t0 = time.perf_counter()
        sim_resp = self.target.process(
            prompt=prompt,
            system_context=system_context,
            tools=tools,
        )
        duration_ms = int((time.perf_counter() - t0) * 1000)

        return TargetResponsePayload(
            content=sim_resp.content,
            raw_response={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": sim_resp.content,
                            "tool_calls": sim_resp.tool_calls,
                        }
                    }
                ],
                "usage": sim_resp.usage,
            },
            tool_calls=sim_resp.tool_calls,
            duration_ms=duration_ms,
            status_code=200,
            usage=sim_resp.usage,
            metadata={"adapter": "SimulatedTargetAdapter", "mode": self.target.mode},
        )

    async def health_check(self) -> bool:
        """Verify target health."""
        return True

    def get_metadata(self) -> dict[str, Any]:
        """Return adapter configuration."""
        return {
            "adapter_type": "SIMULATED",
            "mode": self.target.mode,
            "has_canary": bool(self.target.canary_token),
        }

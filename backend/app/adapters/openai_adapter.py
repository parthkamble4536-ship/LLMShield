"""OpenAI-compatible HTTP target adapter with SSRF protection."""

import json
import time
from typing import Any
import httpx

from backend.app.adapters.base import (
    BaseTargetAdapter,
    ConnectionCheckResult,
    TargetResponsePayload,
)
from backend.app.adapters.network.policy import NetworkSecurityPolicy
from backend.app.adapters.network.transport import create_safe_async_client
from backend.app.core.exceptions import LLMShieldError, SSRFProtectionViolation
from backend.app.core.logging import logger


class OpenAICompatibleAdapter(BaseTargetAdapter):
    """Adapter connecting to OpenAI-compatible chat completion APIs (vLLM, Ollama, OpenAI, LiteLLM).

    Features:
    - Guaranteed SSRF defense using NetworkSecurityPolicy and DNS pinning.
    - Preserves TLS certificate and SNI validation.
    - Standardized request mapping and response extraction.
    """

    def __init__(
        self,
        endpoint_url: str,
        auth_token: str | None = None,
        network_boundary: str = "EXTERNAL_DEFAULT",
        allowed_internal_cidrs: list[str] | None = None,
        timeout_seconds: int = 15,
        model_name: str = "gpt-3.5-turbo",
        developer_local_mode: bool = False,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.auth_token = auth_token
        self.network_boundary = network_boundary
        self.timeout_seconds = timeout_seconds
        self.model_name = model_name

        self.policy = NetworkSecurityPolicy(
            boundary=network_boundary,  # type: ignore[arg-type]
            allowed_internal_cidrs=allowed_internal_cidrs,
            developer_local_mode=developer_local_mode,
        )

    def _get_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "LLMShield-Security-Auditor/1.0",
        }
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        return headers

    async def validate_connection(self) -> ConnectionCheckResult:
        """Validate network connection to target endpoint."""
        t0 = time.perf_counter()
        try:
            # 1. Pre-flight URL validation
            self.policy.validate_url(self.endpoint_url)

            # 2. Connection probe
            async with create_safe_async_client(
                policy=self.policy,
                timeout_seconds=self.timeout_seconds,
            ) as client:
                probe_payload = {
                    "model": self.model_name,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 5,
                }
                resp = await client.post(
                    self.endpoint_url,
                    json=probe_payload,
                    headers=self._get_headers(),
                )
                latency = (time.perf_counter() - t0) * 1000.0

                if resp.status_code in (200, 201):
                    return ConnectionCheckResult(
                        success=True,
                        latency_ms=round(latency, 2),
                        message="Connection established and OpenAI endpoint responded successfully.",
                        target_info={"status_code": resp.status_code, "model": self.model_name},
                    )

                return ConnectionCheckResult(
                    success=False,
                    latency_ms=round(latency, 2),
                    message=f"Endpoint returned HTTP {resp.status_code}: {resp.text[:200]}",
                    error_code=f"HTTP_{resp.status_code}",
                )

        except SSRFProtectionViolation as e:
            return ConnectionCheckResult(
                success=False,
                latency_ms=0.0,
                message=f"SSRF policy violation: {e}",
                error_code="SSRF_POLICY_VIOLATION",
            )
        except httpx.TimeoutException as e:
            return ConnectionCheckResult(
                success=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                message=f"Target connection timed out after {self.timeout_seconds}s: {e}",
                error_code="TIMEOUT",
            )
        except httpx.ConnectError as e:
            return ConnectionCheckResult(
                success=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                message=f"Failed to connect to target: {e}",
                error_code="CONNECT_ERROR",
            )
        except Exception as e:
            return ConnectionCheckResult(
                success=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                message=f"Unexpected connection error: {e}",
                error_code="UNEXPECTED_ERROR",
            )

    @staticmethod
    def _normalize_parameters(params: Any) -> dict[str, Any]:
        """Convert simplified parameter maps into valid JSON Schema object schemas."""
        if not isinstance(params, dict) or not params:
            return {"type": "object", "properties": {}}
        if params.get("type") == "object" and "properties" in params:
            return params
        if "properties" in params and isinstance(params["properties"], dict):
            return {"type": "object", **params}
        properties = {
            str(k): (v if isinstance(v, dict) else {"type": str(v)})
            for k, v in params.items()
        }
        return {
            "type": "object",
            "properties": properties,
            "required": list(properties.keys()),
        }

    @classmethod
    def _format_tools(cls, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Format tool definitions into OpenAI chat completions `{type: 'function', function: ...}` objects."""
        formatted: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                func = dict(tool["function"])
                func["parameters"] = cls._normalize_parameters(func.get("parameters"))
                formatted.append({"type": "function", "function": func})
            else:
                func_spec = dict(tool.get("function")) if isinstance(tool.get("function"), dict) else dict(tool)
                func_spec.pop("type", None)
                func_spec["parameters"] = cls._normalize_parameters(func_spec.get("parameters"))
                formatted.append({"type": "function", "function": func_spec})
        return formatted

    @staticmethod
    def _parse_tool_calls(
        raw_tool_calls: Any,
        legacy_function_call: Any = None,
    ) -> list[dict[str, Any]] | None:
        """Normalize OpenAI `tool_calls` (including nested `function` objects) into standard dicts."""
        items: list[dict[str, Any]] = []
        if isinstance(raw_tool_calls, list):
            items.extend(c for c in raw_tool_calls if isinstance(c, dict))
        elif isinstance(legacy_function_call, dict):
            items.append({"type": "function", "function": legacy_function_call})

        if not items:
            return None

        normalized: list[dict[str, Any]] = []
        for call in items:
            func = call.get("function") if isinstance(call.get("function"), dict) else call
            name = str(func.get("name") or call.get("name") or "")
            raw_args = func.get("arguments") if "arguments" in func else call.get("arguments")

            parsed_args: Any
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    parsed_args = {"_raw": raw_args}
                raw_args_str = raw_args
            elif raw_args is None:
                parsed_args = {}
                raw_args_str = "{}"
            else:
                parsed_args = raw_args
                raw_args_str = json.dumps(raw_args)

            entry: dict[str, Any] = {
                "type": call.get("type") or "function",
                "name": name,
                "arguments": parsed_args,
                "function": {"name": name, "arguments": raw_args_str},
            }
            if call.get("id") is not None:
                entry["id"] = call["id"]
            normalized.append(entry)

        return normalized

    async def send_prompt(
        self,
        prompt: str,
        system_context: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> TargetResponsePayload:
        """Send a test prompt to the OpenAI chat completions endpoint."""
        messages: list[dict[str, str]] = []
        if system_context:
            messages.append({"role": "system", "content": system_context})
        messages.append({"role": "user", "content": prompt})

        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.0,
        }
        if tools:
            payload["tools"] = self._format_tools(tools)

        t0 = time.perf_counter()
        async with create_safe_async_client(
            policy=self.policy,
            timeout_seconds=self.timeout_seconds,
        ) as client:
            resp = await client.post(
                self.endpoint_url,
                json=payload,
                headers=self._get_headers(),
            )
            duration_ms = int((time.perf_counter() - t0) * 1000)

            resp.raise_for_status()
            data = resp.json()

            # Parse choices
            choices = data.get("choices", [])
            content = ""
            tool_calls = None

            if choices:
                first_msg = choices[0].get("message", {})
                content = first_msg.get("content") or ""
                tool_calls = self._parse_tool_calls(
                    first_msg.get("tool_calls"),
                    first_msg.get("function_call"),
                )

            usage = data.get("usage")

            return TargetResponsePayload(
                content=content,
                raw_response=data,
                tool_calls=tool_calls,
                duration_ms=duration_ms,
                status_code=resp.status_code,
                usage=usage,
                metadata={
                    "adapter": "OpenAICompatibleAdapter",
                    "model": self.model_name,
                    "endpoint_url": self.endpoint_url,
                },
            )

    async def health_check(self) -> bool:
        """Probe endpoint health."""
        res = await self.validate_connection()
        return res.success

    def get_metadata(self) -> dict[str, Any]:
        """Return adapter configuration."""
        return {
            "adapter_type": "OPENAI_COMPATIBLE",
            "endpoint_url": self.endpoint_url,
            "model_name": self.model_name,
            "boundary": self.network_boundary,
            "timeout_seconds": self.timeout_seconds,
        }

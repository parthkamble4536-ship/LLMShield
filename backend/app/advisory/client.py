"""Dedicated client wrapper for the Google GenAI SDK with bounded timeouts, retries, and error handling."""

import asyncio
import json
import logging
import re
from typing import Any, TypeVar
from pydantic import BaseModel

from google import genai
from google.genai import types
from google.genai.errors import APIError

from backend.app.core.config import settings
from backend.app.core.exceptions import LLMShieldError
from backend.app.core.logging import logger

T = TypeVar("T", bound=BaseModel)


class AdvisoryClientError(LLMShieldError):
    """Base exception for AI advisory client operations."""

    status_code: int = 502
    error_code: str = "ADVISORY_CLIENT_ERROR"
    detail: str = "AI advisory client error occurred."

    def __init__(
        self,
        detail: str | None = None,
        status_code: int | None = None,
        extra: dict[str, Any] | None = None,
    ):
        super().__init__(detail=detail, extra=extra)
        if status_code is not None:
            self.status_code = status_code

    @property
    def message(self) -> str:
        return self.detail


class GeminiAuthenticationError(AdvisoryClientError):
    """Authentication or authorization failure when contacting Gemini API."""

    status_code = 401
    error_code = "GEMINI_AUTHENTICATION_ERROR"
    detail = "Invalid or missing Google Gemini API key."


class GeminiQuotaExceededError(AdvisoryClientError):
    """Gemini API rate limit or quota exceeded."""

    status_code = 429
    error_code = "GEMINI_QUOTA_EXCEEDED"
    detail = "Google Gemini API rate limit or quota exceeded."


class GeminiTimeoutError(AdvisoryClientError):
    """Network or execution timeout when contacting Gemini API."""

    status_code = 504
    error_code = "GEMINI_TIMEOUT"
    detail = "Google Gemini API request timed out."


class GeminiResponseError(AdvisoryClientError):
    """Malformed or invalid response received from Gemini API."""

    status_code = 502
    error_code = "GEMINI_RESPONSE_ERROR"
    detail = "Failed to parse structured response from Google Gemini."


def _sanitize_error_message(msg: str) -> str:
    """Strip potential API keys and secrets from error strings."""
    sanitized = re.sub(r"AIza[0-9A-Za-z_\-]{30,}", "[REDACTED_API_KEY]", msg)
    sanitized = re.sub(r"AQ\.[0-9A-Za-z_\-]{30,}", "[REDACTED_API_KEY]", sanitized)
    sanitized = re.sub(r"sk-[a-zA-Z0-9_\-]{20,}", "[REDACTED_KEY]", sanitized)
    return sanitized


class GeminiClient:
    """Client for invoking Google Gemini models with structured response validation and token rotation."""

    def __init__(
        self,
        api_key: str | None = None,
        api_keys: list[str] | None = None,
        model_name: str | None = None,
        timeout_seconds: int | None = None,
        max_retries: int | None = None,
    ):
        if api_keys is not None:
            self.api_keys = [k.strip() for k in api_keys if k and k.strip()]
        elif api_key is not None:
            self.api_keys = [api_key.strip()] if api_key.strip() else []
        else:
            self.api_keys = list(settings.gemini_api_keys_list)

        self._key_index = 0
        self.model_name = model_name or settings.GEMINI_MODEL
        self.timeout_seconds = timeout_seconds or settings.GEMINI_TIMEOUT_SECONDS
        self.max_retries = max_retries if max_retries is not None else settings.GEMINI_MAX_RETRIES

    @property
    def api_key(self) -> str:
        """Return primary or first API key for backwards compatibility."""
        return self.api_keys[0] if self.api_keys else ""

    @property
    def is_configured(self) -> bool:
        """Return True if at least one API key is configured."""
        return len(self.api_keys) > 0

    def _get_next_api_key(self) -> str:
        """Return next API key in round-robin sequence."""
        if not self.api_keys:
            return ""
        key = self.api_keys[self._key_index % len(self.api_keys)]
        self._key_index = (self._key_index + 1) % len(self.api_keys)
        return key

    async def generate_structured_content(
        self,
        system_instruction: str,
        user_prompt: str,
        response_schema: type[T],
    ) -> T:
        """Execute structured content generation with bounded retries, token rotation, and timeout protection."""
        if not self.is_configured:
            raise GeminiAuthenticationError("Gemini API key is not configured.")

        # Determine attempt budget: either max_retries or enough to try all configured keys in pool
        total_attempts = max(self.max_retries + 1, len(self.api_keys))
        last_error: Exception | None = None

        for attempt in range(total_attempts):
            current_key = self._get_next_api_key()
            try:
                # Wrap synchronous SDK call in thread with asyncio.wait_for
                raw_dict = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._call_sdk,
                        system_instruction=system_instruction,
                        user_prompt=user_prompt,
                        response_schema=response_schema,
                        api_key=current_key,
                    ),
                    timeout=self.timeout_seconds,
                )

                # Validate against Pydantic schema
                return response_schema.model_validate(raw_dict)

            except asyncio.TimeoutError as e:
                logger.warning(
                    f"Gemini API request timed out after {self.timeout_seconds}s (attempt {attempt + 1}/{total_attempts})."
                )
                last_error = GeminiTimeoutError(f"Request timed out after {self.timeout_seconds}s.")
                if attempt < total_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise last_error from e

            except APIError as e:
                clean_msg = _sanitize_error_message(str(e))
                logger.warning(f"Gemini APIError on attempt {attempt + 1}: {clean_msg}")

                # Check for rate limit / quota / transient unavailability
                if e.code in (429, 503) or any(x in clean_msg for x in ("RESOURCE_EXHAUSTED", "UNAVAILABLE")):
                    last_error = GeminiQuotaExceededError(f"Quota exceeded or service busy: {clean_msg}")
                    # If multiple keys are available in pool, fail over to next key with backoff
                    if attempt < total_attempts - 1:
                        logger.info(f"Service busy or rate limit on key; rotating to next key in pool ({attempt + 1}/{total_attempts})...")
                        await asyncio.sleep(1.0)
                        continue
                    raise last_error from e

                # Check for auth failure (if pool has more keys, try next key)
                if e.code in (400, 401, 403) and any(x in clean_msg for x in ("API_KEY_INVALID", "PERMISSION_DENIED", "UNAUTHENTICATED")):
                    if len(self.api_keys) > 1 and attempt < total_attempts - 1:
                        logger.warning(f"Gemini API key rejected; trying next key in pool ({attempt + 1}/{total_attempts})...")
                        continue
                    raise GeminiAuthenticationError(f"Authentication failed: {clean_msg}") from e

                last_error = AdvisoryClientError(f"Gemini API call failed: {clean_msg}", status_code=502)
                if attempt < total_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise last_error from e

            except Exception as e:
                if isinstance(e, AdvisoryClientError):
                    raise
                clean_msg = _sanitize_error_message(str(e))
                logger.error(f"Unexpected error during Gemini advisory generation: {clean_msg}")
                raise GeminiResponseError(f"Unexpected error: {clean_msg}") from e

        raise last_error or AdvisoryClientError("Failed to generate advisory content after retries.")

    def _call_sdk(
        self,
        system_instruction: str,
        user_prompt: str,
        response_schema: type[BaseModel],
        api_key: str | None = None,
    ) -> dict[str, Any]:
        """Synchronous invocation of Google GenAI SDK with specified or primary key."""
        effective_key = api_key or self.api_key
        client = genai.Client(api_key=effective_key)
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=response_schema,
            temperature=0.2,
        )

        response = client.models.generate_content(
            model=self.model_name,
            contents=user_prompt,
            config=config,
        )

        if not response or not response.text:
            raise GeminiResponseError("Gemini returned empty response text.")

        try:
            return json.loads(response.text)
        except json.JSONDecodeError as e:
            raise GeminiResponseError(f"Malformed JSON returned by Gemini: {e}") from e

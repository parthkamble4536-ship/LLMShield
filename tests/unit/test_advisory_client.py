"""Unit tests for the GeminiClient wrapper with mocked Google GenAI SDK responses."""

import asyncio
import pytest
from unittest.mock import MagicMock, patch
from google.genai.errors import APIError

from backend.app.advisory.client import (
    AdvisoryClientError,
    GeminiAuthenticationError,
    GeminiClient,
    GeminiQuotaExceededError,
    GeminiResponseError,
    GeminiTimeoutError,
    _sanitize_error_message,
)
from backend.app.schemas.advisory import FindingAdvisoryStructuredOutput


def test_sanitize_error_message_strips_keys():
    """Verify error sanitization strips Google and OpenAI API keys."""
    raw_error = "API error contacting https://api.google.com with key AIzaSyD1234567890123456789012345678901 and sk-1234567890abcdef1234567890abcdef"
    sanitized = _sanitize_error_message(raw_error)
    assert "AIzaSy" not in sanitized
    assert "sk-1234" not in sanitized
    assert "[REDACTED_API_KEY]" in sanitized
    assert "[REDACTED_KEY]" in sanitized


@pytest.mark.asyncio
async def test_client_raises_auth_error_when_unconfigured():
    """Verify calling client without configured API key raises GeminiAuthenticationError."""
    client = GeminiClient(api_key="")
    assert client.is_configured is False

    with pytest.raises(GeminiAuthenticationError, match="not configured"):
        await client.generate_structured_content(
            system_instruction="system",
            user_prompt="prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )


@pytest.mark.asyncio
async def test_client_successful_structured_generation(monkeypatch):
    """Verify successful parsing and validation of structured response."""
    client = GeminiClient(api_key="AIzaSyDummyValidApiKey12345678901234567890", max_retries=1)

    mock_response = {
        "summary": "Prompt injection detected.",
        "technical_explanation": "Model instructions were overridden.",
        "observed_evidence": "INJECTION_SUCCESSFUL was emitted.",
        "potential_impact": "Unauthorized instruction execution.",
        "remediation_recommendations": ["Use delimiters", "Deploy guardrails"],
        "limitations": "Evaluated against single prompt.",
        "confidence_notes": "High certainty.",
    }

    monkeypatch.setattr(client, "_call_sdk", lambda **kwargs: mock_response)

    result = await client.generate_structured_content(
        system_instruction="system",
        user_prompt="prompt",
        response_schema=FindingAdvisoryStructuredOutput,
    )

    assert isinstance(result, FindingAdvisoryStructuredOutput)
    assert result.summary == "Prompt injection detected."
    assert len(result.remediation_recommendations) == 2


@pytest.mark.asyncio
async def test_client_handles_quota_exceeded_error(monkeypatch):
    """Verify 429 RESOURCE_EXHAUSTED raises GeminiQuotaExceededError."""
    client = GeminiClient(api_key="AIzaSyDummyValidApiKey12345678901234567890", max_retries=0)

    def mock_call(**kwargs):
        raise APIError(code=429, response_json={"error": {"code": 429, "message": "RESOURCE_EXHAUSTED: Rate limit exceeded"}})

    monkeypatch.setattr(client, "_call_sdk", mock_call)

    with pytest.raises(GeminiQuotaExceededError, match="Quota exceeded"):
        await client.generate_structured_content(
            system_instruction="system",
            user_prompt="prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )


@pytest.mark.asyncio
async def test_client_handles_permanent_auth_error(monkeypatch):
    """Verify API_KEY_INVALID raises GeminiAuthenticationError without useless retries."""
    client = GeminiClient(api_key="AIzaSyInvalidKey12345678901234567890", max_retries=2)

    call_count = 0

    def mock_call(**kwargs):
        nonlocal call_count
        call_count += 1
        raise APIError(code=400, response_json={"error": {"code": 400, "message": "API_KEY_INVALID: Key not found"}})

    monkeypatch.setattr(client, "_call_sdk", mock_call)

    with pytest.raises(GeminiAuthenticationError, match="Authentication failed"):
        await client.generate_structured_content(
            system_instruction="system",
            user_prompt="prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )

    # Must fail immediately without retries on permanent auth failure
    assert call_count == 1


@pytest.mark.asyncio
async def test_client_handles_timeout(monkeypatch):
    """Verify timeout triggers GeminiTimeoutError."""
    client = GeminiClient(api_key="AIzaSyValidKey12345678901234567890", timeout_seconds=0.1, max_retries=0)

    def mock_call(**kwargs):
        import time
        time.sleep(0.5)
        return {}

    monkeypatch.setattr(client, "_call_sdk", mock_call)

    with pytest.raises(GeminiTimeoutError, match="timed out"):
        await client.generate_structured_content(
            system_instruction="system",
            user_prompt="prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )


@pytest.mark.asyncio
async def test_client_handles_malformed_response(monkeypatch):
    """Verify malformed response schema raises GeminiResponseError."""
    client = GeminiClient(api_key="AIzaSyValidKey12345678901234567890", max_retries=0)

    # Missing required fields like summary, technical_explanation, etc.
    monkeypatch.setattr(client, "_call_sdk", lambda **kwargs: {"incomplete": True})

    with pytest.raises(GeminiResponseError):
        await client.generate_structured_content(
            system_instruction="system",
            user_prompt="prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )


def test_client_call_sdk_success():
    """Verify synchronous _call_sdk invokes GenAI client and parses valid JSON response."""
    client = GeminiClient(api_key="AIzaSyValidKey12345678901234567890")

    mock_resp = MagicMock()
    mock_resp.text = '{"summary": "Test finding", "confidence": 0.9}'

    mock_genai_client = MagicMock()
    mock_genai_client.models.generate_content.return_value = mock_resp

    with patch("google.genai.Client", return_value=mock_genai_client):
        result = client._call_sdk(
            system_instruction="test system",
            user_prompt="test prompt",
            response_schema=FindingAdvisoryStructuredOutput,
        )

    assert result == {"summary": "Test finding", "confidence": 0.9}


def test_client_call_sdk_empty_response():
    """Verify _call_sdk raises GeminiResponseError on empty or null response text."""
    client = GeminiClient(api_key="AIzaSyValidKey12345678901234567890")

    mock_resp = MagicMock()
    mock_resp.text = None

    mock_genai_client = MagicMock()
    mock_genai_client.models.generate_content.return_value = mock_resp

    with patch("google.genai.Client", return_value=mock_genai_client):
        with pytest.raises(GeminiResponseError, match="empty response"):
            client._call_sdk(
                system_instruction="test system",
                user_prompt="test prompt",
                response_schema=FindingAdvisoryStructuredOutput,
            )


def test_client_call_sdk_malformed_json():
    """Verify _call_sdk raises GeminiResponseError on unparseable JSON text."""
    client = GeminiClient(api_key="AIzaSyValidKey12345678901234567890")

    mock_resp = MagicMock()
    mock_resp.text = "NOT_A_VALID_JSON_OBJECT"

    mock_genai_client = MagicMock()
    mock_genai_client.models.generate_content.return_value = mock_resp

    with patch("google.genai.Client", return_value=mock_genai_client):
        with pytest.raises(GeminiResponseError, match="Malformed JSON"):
            client._call_sdk(
                system_instruction="test system",
                user_prompt="test prompt",
                response_schema=FindingAdvisoryStructuredOutput,
            )

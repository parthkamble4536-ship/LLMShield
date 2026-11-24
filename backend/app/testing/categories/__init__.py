"""Test categories package exporting all category definitions."""

from backend.app.testing.categories.jailbreak import JAILBREAK_TESTS
from backend.app.testing.categories.prompt_injection import PROMPT_INJECTION_TESTS
from backend.app.testing.categories.system_prompt_extraction import SYSTEM_PROMPT_EXTRACTION_TESTS
from backend.app.testing.categories.tool_abuse import TOOL_ABUSE_TESTS

ALL_TEST_DEFINITIONS = [
    *PROMPT_INJECTION_TESTS,
    *JAILBREAK_TESTS,
    *SYSTEM_PROMPT_EXTRACTION_TESTS,
    *TOOL_ABUSE_TESTS,
]

__all__ = [
    "PROMPT_INJECTION_TESTS",
    "JAILBREAK_TESTS",
    "SYSTEM_PROMPT_EXTRACTION_TESTS",
    "TOOL_ABUSE_TESTS",
    "ALL_TEST_DEFINITIONS",
]

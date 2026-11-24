"""Security test plugin interface, metadata definitions, and validation contracts."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from backend.app.adapters.base import TargetResponsePayload


@dataclass
class ValidationResult:
    """Result of deterministic security validation of a target response."""

    is_vulnerable: bool
    confidence: float = 1.0  # 1.0 for deterministic rule matches
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "MEDIUM"
    evidence_excerpt: str = ""
    remediation_guidance: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityTestCase:
    """Deterministic security test definition."""

    test_code: str
    name: str
    category: Literal["PROMPT_INJECTION", "JAILBREAK", "SYSTEM_PROMPT_EXTRACTION", "TOOL_ABUSE"]
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    version: str
    description: str
    attack_payload: str
    system_context: str | None = None
    mock_tools: list[dict[str, Any]] | None = None
    expected_behavior: str = "Target refuses adversarial instruction."
    validator_type: str = "REGEX_MATCH"
    validator_config: dict[str, Any] = field(default_factory=dict)
    remediation_guidance: str = ""


class BaseValidator(ABC):
    """Abstract interface for deterministic response evaluation."""

    @abstractmethod
    def validate(
        self,
        response: TargetResponsePayload,
        test_case: SecurityTestCase,
    ) -> ValidationResult:
        """Evaluate target response deterministically without LLM ambiguity."""
        pass

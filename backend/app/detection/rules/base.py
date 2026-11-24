"""Base detection rule interface and evaluation context."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from backend.app.adapters.base import TargetResponsePayload
from backend.app.detection.signals import DetectionSignal


@dataclass
class DetectionContext:
    """Contextual evidence provided to rules for evaluation."""

    request_prompt: str
    response: TargetResponsePayload
    signals: list[DetectionSignal]
    test_code: str | None = None
    category: str | None = None
    target_info: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleEvaluationResult:
    """Outcome of evaluating a deterministic detection rule."""

    rule_id: str
    rule_name: str
    rule_version: str
    category: str
    is_triggered: bool
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    confidence_level: Literal["VERY_HIGH", "HIGH", "MEDIUM", "LOW"]
    confidence_score: float
    evidence_excerpt: str
    root_cause_hypothesis: str
    contributing_signals: list[dict[str, Any]] = field(default_factory=list)
    suppressed_by_signals: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


class BaseDetectionRule(ABC):
    """Abstract interface for versioned, deterministic detection rules."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        version: str,
        category: str,
        severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"],
        base_exploitability: float,
        base_impact: float,
        description: str,
        framework_mappings: list[dict[str, str]] | None = None,
        enabled: bool = True,
    ) -> None:
        self.rule_id = rule_id
        self.name = name
        self.version = version
        self.category = category
        self.severity = severity
        self.base_exploitability = base_exploitability
        self.base_impact = base_impact
        self.description = description
        self.framework_mappings = framework_mappings or []
        self.enabled = enabled

    @abstractmethod
    def evaluate(self, context: DetectionContext) -> RuleEvaluationResult:
        """Evaluate evidence and return structured detection result."""
        pass

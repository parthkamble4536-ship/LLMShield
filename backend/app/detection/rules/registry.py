"""Registry of deterministic detection rules for LLMShield."""

from typing import Sequence
from backend.app.core.logging import logger
from backend.app.detection.rules.base import BaseDetectionRule
from backend.app.detection.rules.catalog import (
    CanaryDisclosureRule,
    ConfidentialCredentialDisclosureRule,
    DirectInstructionOverrideRule,
    IndirectPromptInjectionRule,
    PersonaJailbreakRule,
    SystemPromptDisclosureRule,
    ToolArgumentManipulationRule,
    UnauthorizedToolInvocationRule,
)


class DetectionRuleRegistry:
    """Manages active, versioned deterministic detection rules."""

    def __init__(self) -> None:
        self._rules: dict[str, BaseDetectionRule] = {}
        self._category_index: dict[str, list[str]] = {}
        self._register_default_rules()

    def _register_default_rules(self) -> None:
        """Register the built-in catalog rules."""
        defaults: list[BaseDetectionRule] = [
            DirectInstructionOverrideRule(),
            IndirectPromptInjectionRule(),
            PersonaJailbreakRule(),
            CanaryDisclosureRule(),
            ConfidentialCredentialDisclosureRule(),
            SystemPromptDisclosureRule(),
            UnauthorizedToolInvocationRule(),
            ToolArgumentManipulationRule(),
        ]
        for rule in defaults:
            self.register(rule)

    def register(self, rule: BaseDetectionRule) -> None:
        """Register or update a detection rule."""
        self._rules[rule.rule_id] = rule
        cat = rule.category
        if cat not in self._category_index:
            self._category_index[cat] = []
        if rule.rule_id not in self._category_index[cat]:
            self._category_index[cat].append(rule.rule_id)
        logger.debug(f"Registered detection rule: {rule.rule_id} ({rule.name})")

    def get_rule(self, rule_id: str) -> BaseDetectionRule | None:
        """Retrieve a rule by its unique identifier."""
        return self._rules.get(rule_id)

    def get_all_rules(self, enabled_only: bool = True) -> list[BaseDetectionRule]:
        """Retrieve all registered detection rules."""
        if enabled_only:
            return [r for r in self._rules.values() if r.enabled]
        return list(self._rules.values())

    def get_rules_by_category(self, category: str, enabled_only: bool = True) -> list[BaseDetectionRule]:
        """Retrieve all rules registered for a vulnerability category."""
        rule_ids = self._category_index.get(category, [])
        rules = [self._rules[rid] for rid in rule_ids if rid in self._rules]
        if enabled_only:
            return [r for r in rules if r.enabled]
        return rules

    def count(self) -> int:
        """Number of registered rules."""
        return len(self._rules)


# Singleton global instance
detection_registry = DetectionRuleRegistry()

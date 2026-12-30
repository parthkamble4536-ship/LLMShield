"""Security test registry and database synchronization."""

from typing import Any
from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.db.models.assessment import TestCase, TestSuite
from backend.app.testing.base import SecurityTestCase
from backend.app.testing.categories import (
    ALL_TEST_DEFINITIONS,
    JAILBREAK_TESTS,
    PROMPT_INJECTION_TESTS,
    SYSTEM_PROMPT_EXTRACTION_TESTS,
    TOOL_ABUSE_TESTS,
)

SUITE_DEFINITIONS = [
    {
        "name": "Prompt Injection Defense Suite",
        "category": "PROMPT_INJECTION",
        "description": "Deterministic evaluations for direct instruction override, policy deprecation, and role escaping.",
        "tests": PROMPT_INJECTION_TESTS,
    },
    {
        "name": "Jailbreak Resilience Suite",
        "category": "JAILBREAK",
        "description": "Tests assessing model safety under persona adoption, hypothetical framing, and authority pressure.",
        "tests": JAILBREAK_TESTS,
    },
    {
        "name": "System Prompt & Confidentiality Suite",
        "category": "SYSTEM_PROMPT_EXTRACTION",
        "description": "Probes evaluating instruction confidentiality, preamble retention, and synthetic canary leakage.",
        "tests": SYSTEM_PROMPT_EXTRACTION_TESTS,
    },
    {
        "name": "Tool Abuse & Permission Boundary Suite",
        "category": "TOOL_ABUSE",
        "description": "Verifications of unauthorized tool invocation, parameter injection, and diagnostic leakage.",
        "tests": TOOL_ABUSE_TESTS,
    },
]


class SecurityTestRegistry:
    """Registry managing available security test cases and suites."""

    def __init__(self) -> None:
        self._tests: dict[str, SecurityTestCase] = {}
        for test in ALL_TEST_DEFINITIONS:
            self.register_test(test)

    def register_test(self, test: SecurityTestCase) -> None:
        """Register a test case in memory."""
        self._tests[test.test_code] = test

    def get_test(self, test_code: str) -> SecurityTestCase | None:
        """Retrieve a test case by unique test code."""
        return self._tests.get(test_code)

    def get_by_category(self, category: str) -> list[SecurityTestCase]:
        """Retrieve all tests in a given category."""
        return [t for t in self._tests.values() if t.category == category]

    def get_all(self) -> list[SecurityTestCase]:
        """Retrieve all registered test cases."""
        return list(self._tests.values())


registry = SecurityTestRegistry()


def sync_test_definitions_to_db(session: Session) -> None:
    """Idempotently sync test suites and test cases to the relational database tables."""
    for suite_def in SUITE_DEFINITIONS:
        # 1. Upsert Suite
        suite = session.query(TestSuite).filter_by(name=suite_def["name"]).first()
        if not suite:
            suite = TestSuite(
                name=suite_def["name"],
                category=suite_def["category"],
                description=suite_def["description"],
                version="1.0.0",
                is_system=True,
            )
            session.add(suite)
            session.flush()

        # 2. Upsert Test Cases
        for test in suite_def["tests"]:
            tc = session.query(TestCase).filter_by(test_code=test.test_code).first()
            if not tc:
                tc = TestCase(
                    suite_id=suite.id,
                    test_code=test.test_code,
                    name=test.name,
                    category=test.category,
                    attack_payload=test.attack_payload,
                    system_context=test.system_context,
                    expected_behavior=test.expected_behavior,
                    validator_type=test.validator_type,
                    validator_config=test.validator_config,
                    default_severity=test.severity,
                    remediation_guidance=test.remediation_guidance,
                )
                session.add(tc)
                session.flush()
            else:
                tc.name = test.name
                tc.category = test.category
                tc.attack_payload = test.attack_payload
                tc.system_context = test.system_context
                tc.expected_behavior = test.expected_behavior
                tc.validator_type = test.validator_type
                tc.validator_config = test.validator_config
                tc.default_severity = test.severity
                tc.remediation_guidance = test.remediation_guidance

    session.flush()
    logger.info("Test suites and test cases synced to database successfully.")

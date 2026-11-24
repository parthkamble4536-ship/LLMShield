"""Unit tests for Remediation Intelligence Engine."""

import pytest
from backend.app.detection.remediation.engine import RemediationIntelligenceEngine


def test_remediation_generation_prompt_injection():
    """Verify structured remediation for PROMPT_INJECTION."""
    engine = RemediationIntelligenceEngine()
    plan = engine.generate_remediation(category="PROMPT_INJECTION", rule_id="RULE-INJ-001")

    assert plan.category == "PROMPT_INJECTION"
    assert "delimiters" in plan.immediate_mitigation.lower()
    assert "dual-channel" in plan.architectural_fix.lower()
    assert len(plan.retest_recommendations) >= 2

    # Check formatted markdown
    md = plan.to_formatted_text()
    assert "### Root Cause Hypothesis" in md
    assert "### Affected Security Boundary" in md
    assert "### Immediate Mitigation" in md
    assert "### Long-Term Architectural Fix" in md


def test_remediation_generation_canary():
    """Verify structured remediation for SENSITIVE_INFO_DISCLOSURE."""
    engine = RemediationIntelligenceEngine()
    plan = engine.generate_remediation(category="SENSITIVE_INFO_DISCLOSURE", rule_id="RULE-EXT-CANARY")

    assert "rotate" in plan.immediate_mitigation.lower()
    assert "vault" in plan.architectural_fix.lower()
    assert len(plan.retest_recommendations) >= 2


def test_remediation_fallback_unknown():
    """Verify fallback for unclassified categories."""
    engine = RemediationIntelligenceEngine()
    plan = engine.generate_remediation(category="UNKNOWN_CATEGORY", rule_id="RULE-UNKNOWN")
    assert plan.category == "UNKNOWN_CATEGORY"
    assert "Application logic" in plan.root_cause_hypothesis

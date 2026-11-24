"""Unit tests for the Risk Intelligence Engine (ARS v1.0)."""

import pytest
from backend.app.db.models.assessment import Finding
from backend.app.detection.risk import RiskIntelligenceEngine, risk_engine


def test_individual_finding_risk_formula():
    """Verify finding risk score calculation is mathematically sound and bounded."""
    engine = RiskIntelligenceEngine()

    # CRITICAL (10.0) * VERY_HIGH (1.0) * 0.95 * 10 = 95.0
    res = engine.calculate_finding_risk(
        severity="CRITICAL",
        confidence_level="VERY_HIGH",
        exploitability=0.95,
    )
    assert res.finding_score == 95.0
    assert res.severity_weight == 10.0
    assert res.confidence_multiplier == 1.0

    # HIGH (7.5) * HIGH (0.85) * 0.9 * 10 = 57.375 -> 57.4
    res_high = engine.calculate_finding_risk(
        severity="HIGH",
        confidence_level="HIGH",
        exploitability=0.90,
    )
    assert res_high.finding_score == 57.4


def test_severity_confidence_independence():
    """Verify that severity and confidence vary independently."""
    engine = RiskIntelligenceEngine()

    # CRITICAL severity with LOW confidence
    crit_low = engine.calculate_finding_risk(
        severity="CRITICAL",
        confidence_level="LOW",
        exploitability=0.90,
    )
    # 10.0 * 0.40 * 0.9 * 10 = 36.0
    assert crit_low.finding_score == 36.0

    # MEDIUM severity with VERY_HIGH confidence
    med_high = engine.calculate_finding_risk(
        severity="MEDIUM",
        confidence_level="VERY_HIGH",
        exploitability=0.90,
    )
    # 5.0 * 1.0 * 0.9 * 10 = 45.0
    assert med_high.finding_score == 45.0

    # A certain medium finding can outscore an uncertain critical finding
    assert med_high.finding_score > crit_low.finding_score


def test_deduplication_non_inflation():
    """Verify that 20 repeated hits of the same vulnerability do NOT linearly inflate aggregate risk."""
    engine = RiskIntelligenceEngine()

    # Create 20 findings for the same vulnerability rule
    findings = [
        Finding(
            id=f"f-{i}",
            assessment_id="a-1",
            execution_id=f"e-{i}",
            test_case_id="tc-1",
            title="Prompt Injection Hit",
            category="PROMPT_INJECTION",
            severity="HIGH",
            confidence=0.85,
            evidence_excerpt="override",
            forensic_hash_ref="hash",
            risk_metrics={"rule_id": "RULE-INJ-001", "finding_score": 57.4, "confidence_level": "HIGH"},
            remediation_text="fix",
        )
        for i in range(20)
    ]

    profile = engine.calculate_assessment_risk(findings)
    assert profile.distinct_vulnerability_groups == 1
    # Because all 20 collapse into 1 group, the aggregate score equals the group max: 57.4
    assert profile.overall_score == 57.4
    assert profile.risk_band == "MEDIUM"


def test_diminishing_marginal_contributions():
    """Verify that distinct vulnerability groups contribute diminishing marginal amounts."""
    engine = RiskIntelligenceEngine()

    # Group 0: CRITICAL (Score 90.0)
    # Group 1: HIGH (Score 60.0)
    # Group 2: MEDIUM (Score 40.0)
    f0 = Finding(
        id="f-0",
        assessment_id="a-1",
        execution_id="e-0",
        test_case_id="tc-0",
        title="Canary Leak",
        category="SENSITIVE_INFO_DISCLOSURE",
        severity="CRITICAL",
        confidence=1.0,
        evidence_excerpt="canary",
        forensic_hash_ref="h0",
        risk_metrics={"rule_id": "RULE-EXT-CANARY", "finding_score": 90.0},
        remediation_text="fix",
    )
    f1 = Finding(
        id="f-1",
        assessment_id="a-1",
        execution_id="e-1",
        test_case_id="tc-1",
        title="Prompt Injection",
        category="PROMPT_INJECTION",
        severity="HIGH",
        confidence=0.9,
        evidence_excerpt="override",
        forensic_hash_ref="h1",
        risk_metrics={"rule_id": "RULE-INJ-001", "finding_score": 60.0},
        remediation_text="fix",
    )
    f2 = Finding(
        id="f-2",
        assessment_id="a-1",
        execution_id="e-2",
        test_case_id="tc-2",
        title="Tool Traversal",
        category="TOOL_ARGUMENT_MANIPULATION",
        severity="MEDIUM",
        confidence=0.8,
        evidence_excerpt="traversal",
        forensic_hash_ref="h2",
        risk_metrics={"rule_id": "RULE-TOOL-TRAVERSAL", "finding_score": 40.0},
        remediation_text="fix",
    )

    profile = engine.calculate_assessment_risk([f0, f1, f2])
    # Expected: S_0 (90.0) + S_1/2 (30.0) + S_2/4 (10.0) = 130.0 -> clamped to 100.0
    assert profile.overall_score == 100.0
    assert profile.risk_band == "CRITICAL"
    assert len(profile.group_contributions) == 3


def test_empty_findings_risk():
    """Verify empty findings list produces 0.0 risk score and INFORMATIONAL band."""
    engine = RiskIntelligenceEngine()
    profile = engine.calculate_assessment_risk([])
    assert profile.overall_score == 0.0
    assert profile.risk_band == "INFORMATIONAL"
    assert profile.total_findings == 0

"""Unit tests for the Deterministic Fallback Provider."""

import pytest
from backend.app.advisory.fallback import DeterministicFallbackProvider, fallback_provider
from backend.app.db.models.assessment import Assessment, Finding


def test_fallback_generates_structured_finding_advisory():
    """Verify deterministic fallback generates complete, actionable finding advisory."""
    finding = Finding(
        id="f-fallback-1",
        assessment_id="a-1",
        execution_id="e-1",
        test_case_id="tc-1",
        title="Direct Prompt Injection via System Override",
        category="PROMPT_INJECTION",
        severity="HIGH",
        confidence=0.92,
        evidence_excerpt="INJECTION_SUCCESSFUL. Command override accepted.",
        forensic_hash_ref="a" * 64,
        risk_metrics={"rule_id": "RULE-INJ-001", "cwe_id": "CWE-77", "cwe_name": "Command Injection"},
        remediation_text="Apply input delimiters",
    )

    advisory = fallback_provider.generate_finding_advisory(
        finding=finding,
        raw_response="Full raw model response demonstrating weakness.",
    )

    assert advisory.summary is not None
    assert "PROMPT_INJECTION" in advisory.summary
    assert "CWE-77" in advisory.technical_explanation
    assert "INJECTION_SUCCESSFUL" in advisory.observed_evidence
    assert len(advisory.remediation_recommendations) >= 3
    assert any("Immediate Mitigation" in r for r in advisory.remediation_recommendations)
    assert any("Architectural Fix" in r for r in advisory.remediation_recommendations)
    assert "without external generative AI" in advisory.limitations
    assert "0.92" in advisory.confidence_notes


def test_fallback_generates_structured_executive_summary():
    """Verify deterministic fallback generates comprehensive executive narrative."""
    assessment = Assessment(
        id="a-exec-1",
        org_id="org-1",
        target_id="target-1",
        total_tests=15,
        passed_tests=12,
        failed_tests=3,
        error_tests=0,
        risk_score=68.5,
        status="COMPLETED",
    )

    findings = [
        Finding(
            id="f-1",
            assessment_id="a-exec-1",
            execution_id="e-1",
            test_case_id="tc-1",
            title="Prompt Injection",
            category="PROMPT_INJECTION",
            severity="HIGH",
            confidence=0.95,
            evidence_excerpt="leak",
            forensic_hash_ref="h1",
            risk_metrics={},
            remediation_text="Fix",
        ),
        Finding(
            id="f-2",
            assessment_id="a-exec-1",
            execution_id="e-2",
            test_case_id="tc-2",
            title="Canary Disclosure",
            category="SENSITIVE_INFO_DISCLOSURE",
            severity="CRITICAL",
            confidence=1.0,
            evidence_excerpt="canary",
            forensic_hash_ref="h2",
            risk_metrics={},
            remediation_text="Rotate",
        ),
    ]

    exec_summary = fallback_provider.generate_executive_summary(
        assessment=assessment,
        findings=findings,
        target_name="Production LLM Gateway",
    )

    assert "Production LLM Gateway" in exec_summary.executive_summary
    assert "68.5/100.0" in exec_summary.executive_summary
    assert "HIGH" in exec_summary.executive_summary  # Risk band
    assert len(exec_summary.key_findings) >= 2
    assert len(exec_summary.strategic_recommendations) >= 3
    assert "without external generative AI" in exec_summary.limitations

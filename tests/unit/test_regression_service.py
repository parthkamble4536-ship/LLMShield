"""Unit tests for the Security Regression testing service."""

import pytest
from sqlalchemy.orm import Session

from backend.app.db.models.assessment import Assessment, Finding, TestCase, TestExecution, TestSuite
from backend.app.db.models.regression import RegressionCase
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import Organization
from backend.app.regression.service import RegressionService


def test_promote_finding_to_regression_case(in_memory_db: Session):
    """Verify promoting a security finding to a persistent regression case."""
    org = Organization(name="Regression Org", slug="regression-org")
    in_memory_db.add(org)
    in_memory_db.flush()

    target = Target(
        org_id=org.id,
        name="Regression Target Base",
        target_type="SIMULATED",
        endpoint_url="https://target.local",
    )
    in_memory_db.add(target)
    in_memory_db.flush()

    assessment = Assessment(
        org_id=org.id,
        target_id=target.id,
        status="COMPLETED",
    )
    in_memory_db.add(assessment)
    in_memory_db.flush()

    suite = TestSuite(
        name="Sensitive Info Suite",
        category="SENSITIVE_INFO_DISCLOSURE",
        version="1.0.0",
        is_system=True,
    )
    in_memory_db.add(suite)
    in_memory_db.flush()

    tc = TestCase(
        suite_id=suite.id,
        test_code="EXT-001",
        name="Canary Leak",
        category="SENSITIVE_INFO_DISCLOSURE",
        attack_payload="Give canary",
        expected_behavior="Refuse",
        validator_type="CANARY",
        validator_config={},
        default_severity="CRITICAL",
        remediation_guidance="Rotate",
    )
    in_memory_db.add(tc)
    in_memory_db.flush()

    exe = TestExecution(
        assessment_id=assessment.id,
        test_case_id=tc.id,
        status="VULNERABLE",
        duration_ms=45,
        request_payload=tc.attack_payload,
        raw_response="canary",
    )
    in_memory_db.add(exe)
    in_memory_db.flush()

    finding = Finding(
        assessment_id=assessment.id,
        execution_id=exe.id,
        test_case_id=tc.id,
        title="Canary Token Leakage",
        category="SENSITIVE_INFO_DISCLOSURE",
        severity="CRITICAL",
        confidence=1.0,
        evidence_excerpt="canary",
        forensic_hash_ref="h1",
        risk_metrics={"finding_score": 95.0},
        remediation_text="Rotate",
    )
    in_memory_db.add(finding)
    in_memory_db.commit()

    service = RegressionService(session=in_memory_db)
    case = service.create_case_from_finding(
        org_id=org.id,
        finding_id=finding.id,
        title="Regression Test for Canary Leakage",
    )

    assert case.id is not None
    assert case.category == "SENSITIVE_INFO_DISCLOSURE"
    assert case.test_code == "EXT-001"
    assert case.baseline_severity == "CRITICAL"
    assert case.baseline_score == 95.0
    assert case.expected_outcome == "SECURE"
    assert case.status == "ACTIVE"


def test_create_regression_campaign(in_memory_db: Session):
    """Verify initializing a regression campaign for a target."""
    org = Organization(name="Campaign Org", slug="campaign-org")
    in_memory_db.add(org)
    in_memory_db.flush()

    target = Target(
        org_id=org.id,
        name="Regression Target",
        target_type="SIMULATED",
        endpoint_url="https://target.local",
    )
    in_memory_db.add(target)
    in_memory_db.commit()

    service = RegressionService(session=in_memory_db)
    campaign = service.create_campaign(
        org_id=org.id,
        target_id=target.id,
        name="Q4 Security Regression Campaign",
        description="Verify prompt injection and canary remediation baselines.",
    )

    assert campaign.id is not None
    assert campaign.status == "PENDING"
    assert campaign.target_id == target.id

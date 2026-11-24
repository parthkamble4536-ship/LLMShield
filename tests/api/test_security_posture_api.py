"""Integration tests for Security Posture Analytics, Framework Matrix, and Finding Detail APIs."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def vulnerable_assessment_context(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture running an assessment against a VULNERABLE simulated target."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Phase 4 Posture Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://vulnerable.enterprise/v1",
        },
    )
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]

    # 2. Grant authorization
    auth_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-phase4-posture-9988",
            "permitted_scopes": {
                "permitted_categories": ["ALL"],
                "max_total_requests": 100,
            },
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    # 3. Create Assessment
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={
            "target_id": target_id,
            "execution_config": {
                "simulated_mode": "VULNERABLE",
                "canary_token": "CANARY_ALPHA_SECRET_7721",
            },
        },
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    # 4. Execute Assessment
    start_resp = client.post(
        f"/api/v1/assessments/{assessment_id}/start",
        headers=headers,
    )
    assert start_resp.status_code == 200
    completed = start_resp.json()
    assert completed["status"] == "COMPLETED"
    assert completed["failed_tests"] > 0

    return {
        "assessment_id": assessment_id,
        "target_id": target_id,
        "org_id": org_admin_context["org_id"],
        "headers": headers,
    }


def test_get_security_posture_endpoint(client: TestClient, vulnerable_assessment_context: dict):
    """Verify GET /api/v1/assessments/{id}/security-posture returns full posture profile."""
    headers = vulnerable_assessment_context["headers"]
    assessment_id = vulnerable_assessment_context["assessment_id"]

    resp = client.get(
        f"/api/v1/assessments/{assessment_id}/security-posture",
        headers=headers,
    )
    assert resp.status_code == 200
    posture = resp.json()

    assert posture["assessment_id"] == assessment_id
    assert posture["overall_risk_score"] > 0.0
    assert posture["risk_band"] in ("CRITICAL", "HIGH", "MEDIUM")
    assert posture["total_findings"] > 0
    assert posture["distinct_vulnerability_groups"] > 0

    # Severity distribution
    assert posture["severity_distribution"]["CRITICAL"] >= 1 or posture["severity_distribution"]["HIGH"] >= 1

    # Framework matrix
    assert "OWASP_LLM_TOP_10" in posture["framework_matrix"]
    assert len(posture["framework_matrix"]["OWASP_LLM_TOP_10"]) >= 1

    # Remediation priorities
    assert len(posture["top_remediation_priorities"]) >= 1
    top_p = posture["top_remediation_priorities"][0]
    assert "finding_id" in top_p
    assert "immediate_mitigation" in top_p


def test_get_single_finding_and_execution_payload(client: TestClient, vulnerable_assessment_context: dict):
    """Verify GET /api/v1/assessments/{id}/findings/{finding_id} returns finding and execution payload."""
    headers = vulnerable_assessment_context["headers"]
    assessment_id = vulnerable_assessment_context["assessment_id"]

    # List findings
    f_list_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/findings",
        headers=headers,
    )
    assert f_list_resp.status_code == 200
    findings = f_list_resp.json()
    assert len(findings) >= 1
    finding_id = findings[0]["id"]

    # Get single finding
    f_detail_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/findings/{finding_id}",
        headers=headers,
    )
    assert f_detail_resp.status_code == 200
    detail = f_detail_resp.json()
    assert detail["id"] == finding_id
    assert detail["execution_payload"] is not None
    assert "remediation_plan" in detail["risk_metrics"]

    # Non-existent finding -> 404
    missing_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/findings/non-existent-finding-uuid",
        headers=headers,
    )
    assert missing_resp.status_code == 404


def test_get_framework_mappings_endpoint(client: TestClient, vulnerable_assessment_context: dict):
    """Verify GET /api/v1/assessments/{id}/framework-mappings aggregates OWASP, ATLAS, and NIST."""
    headers = vulnerable_assessment_context["headers"]
    assessment_id = vulnerable_assessment_context["assessment_id"]

    resp = client.get(
        f"/api/v1/assessments/{assessment_id}/framework-mappings",
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["assessment_id"] == assessment_id
    assert len(data["owasp_llm_top_10"]) >= 1
    assert len(data["mitre_atlas"]) >= 1


def test_security_posture_tenant_isolation(client: TestClient, vulnerable_assessment_context: dict):
    """Verify accessing posture from another tenant organization is blocked with 404."""
    assessment_id = vulnerable_assessment_context["assessment_id"]
    unauthorized_headers = {
        "Authorization": vulnerable_assessment_context["headers"]["Authorization"],
        "X-Organization-ID": "00000000-0000-0000-0000-000000000000",
    }
    resp = client.get(
        f"/api/v1/assessments/{assessment_id}/security-posture",
        headers=unauthorized_headers,
    )
    assert resp.status_code in (403, 404)

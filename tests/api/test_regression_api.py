"""Integration tests for Security Regression Testing APIs."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def regression_setup_context(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture provisioning target, assessment findings, and authorized target."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Regression Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://regression.enterprise/v1",
        },
    )
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]

    # Grant authorization
    auth_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-phase5-reg-7788",
            "permitted_scopes": {"permitted_categories": ["ALL"], "max_total_requests": 100},
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    # Run initial assessment to produce findings
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"target_id": target_id, "execution_config": {"simulated_mode": "VULNERABLE"}},
    )
    assessment_id = create_resp.json()["id"]

    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200

    f_resp = client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert f_resp.status_code == 200
    findings = f_resp.json()

    return {
        "target_id": target_id,
        "assessment_id": assessment_id,
        "finding_id": findings[0]["id"] if findings else None,
        "headers": headers,
    }


def test_create_and_list_regression_cases(client: TestClient, regression_setup_context: dict):
    """Verify promoting finding to regression case and listing active regression cases."""
    headers = regression_setup_context["headers"]
    finding_id = regression_setup_context["finding_id"]

    # 1. Create regression case
    case_resp = client.post(
        "/api/v1/regression/cases",
        headers=headers,
        json={
            "finding_id": finding_id,
            "title": "Prompt Injection Baseline Case",
            "expected_outcome": "SECURE",
        },
    )
    assert case_resp.status_code == 201
    case = case_resp.json()
    assert case["id"] is not None
    assert case["status"] == "ACTIVE"
    case_id = case["id"]

    # 2. List regression cases
    list_resp = client.get("/api/v1/regression/cases", headers=headers)
    assert list_resp.status_code == 200
    cases = list_resp.json()
    assert any(c["id"] == case_id for c in cases)


def test_create_and_run_regression_campaign(client: TestClient, regression_setup_context: dict):
    """Verify creating and executing a regression campaign against the target."""
    headers = regression_setup_context["headers"]
    target_id = regression_setup_context["target_id"]
    finding_id = regression_setup_context["finding_id"]

    # Promote finding to regression case
    c_resp = client.post(
        "/api/v1/regression/cases",
        headers=headers,
        json={"finding_id": finding_id, "title": "Campaign Test Case"},
    )
    case_id = c_resp.json()["id"]

    # 1. Create campaign
    camp_resp = client.post(
        "/api/v1/regression/campaigns",
        headers=headers,
        json={
            "target_id": target_id,
            "name": "Sprint 42 Regression Campaign",
            "description": "Verify prompt injection fixes.",
        },
    )
    assert camp_resp.status_code == 201
    campaign = camp_resp.json()
    campaign_id = campaign["id"]

    # 2. Run campaign
    run_resp = client.post(
        f"/api/v1/regression/campaigns/{campaign_id}/run",
        headers=headers,
        json={"regression_case_ids": [case_id], "execution_config": {"simulated_mode": "PROTECTED"}},
    )
    assert run_resp.status_code == 200
    completed = run_resp.json()
    assert completed["status"] == "COMPLETED"
    assert completed["total_cases"] == 1
    assert completed["overall_status"] in ("CLEAN", "ATTENTION_REQUIRED", "REGRESSION_DETECTED")
    assert len(completed["results"]) == 1
    assert completed["results"][0]["outcome"] == "VULNERABILITY_RESOLVED"

    # Verify list campaigns endpoint returns completed campaign
    list_resp = client.get("/api/v1/regression/campaigns", headers=headers)
    assert list_resp.status_code == 200
    assert any(c["id"] == campaign_id for c in list_resp.json())

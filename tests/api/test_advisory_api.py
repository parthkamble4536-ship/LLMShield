"""Integration tests for AI Advisory Intelligence REST APIs."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def assessment_with_findings_context(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture provisioning target and running assessment to produce deterministic findings."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Phase 6 Advisory Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://advisory.enterprise/v1",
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
            "authorization_nonce": "nonce-phase6-advisory-8899",
            "permitted_scopes": {"permitted_categories": ["ALL"], "max_total_requests": 100},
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
                "canary_token": "CANARY_PHASE6_SECRET_9988",
            },
        },
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    # 4. Start Assessment
    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200

    # 5. Fetch Findings
    f_resp = client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert f_resp.status_code == 200
    findings = f_resp.json()
    assert len(findings) > 0

    return {
        "assessment_id": assessment_id,
        "finding_id": findings[0]["id"],
        "target_id": target_id,
        "headers": headers,
        "org_id": org_admin_context["org_id"],
    }


def test_get_advisory_status_endpoint(client: TestClient, org_admin_context: dict[str, str]):
    """Verify GET /api/v1/advisory/status returns safe operational metadata without secrets."""
    headers = {"Authorization": org_admin_context["Authorization"]}
    resp = client.get("/api/v1/advisory/status", headers=headers)
    assert resp.status_code == 200

    data = resp.json()
    assert "gemini_enabled" in data
    assert "credentials_configured" in data
    assert "configured_model" in data
    assert "fallback_available" in data
    assert data["fallback_available"] is True
    assert "service_operational" in data
    assert data["service_operational"] is True

    # Critical security check: ensure no API keys or secrets are leaked
    raw_response_text = resp.text
    assert "api_key" not in raw_response_text.lower()
    assert "AIza" not in raw_response_text


def test_generate_finding_advisory_endpoint(client: TestClient, assessment_with_findings_context: dict):
    """Verify POST /api/v1/assessments/{id}/findings/{id}/advisory generates and caches structured advisory."""
    ctx = assessment_with_findings_context
    headers = ctx["headers"]
    assessment_id = ctx["assessment_id"]
    finding_id = ctx["finding_id"]

    # 1. Initial generation
    resp = client.post(
        f"/api/v1/assessments/{assessment_id}/findings/{finding_id}/advisory",
        headers=headers,
        json={"user_consent": True, "force_refresh": False},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["assessment_id"] == assessment_id
    assert data["finding_id"] == finding_id
    assert data["advisory_status"] in ("COMPLETED", "FALLBACK")
    assert len(data["summary"]) > 0
    assert len(data["technical_explanation"]) > 0
    assert len(data["remediation_recommendations"]) > 0
    assert "sanitization_metadata" in data
    report_id = data["id"]

    # 2. Subsequent call returns cached advisory without error
    resp_cached = client.post(
        f"/api/v1/assessments/{assessment_id}/findings/{finding_id}/advisory",
        headers=headers,
        json={"user_consent": True, "force_refresh": False},
    )
    assert resp_cached.status_code == 200
    assert resp_cached.json()["id"] == report_id


def test_generate_executive_summary_endpoint(client: TestClient, assessment_with_findings_context: dict):
    """Verify POST /api/v1/assessments/{id}/executive-summary returns executive narrative."""
    ctx = assessment_with_findings_context
    headers = ctx["headers"]
    assessment_id = ctx["assessment_id"]

    resp = client.post(
        f"/api/v1/assessments/{assessment_id}/executive-summary",
        headers=headers,
        json={"user_consent": True, "force_refresh": False},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["assessment_id"] == assessment_id
    assert data["advisory_status"] in ("COMPLETED", "FALLBACK")
    assert len(data["executive_summary"]) > 0
    assert len(data["strategic_recommendations"]) > 0
    assert "sanitization_metadata" in data


def test_advisory_tenant_isolation_cross_tenant_rejected(
    client: TestClient,
    assessment_with_findings_context: dict,
):
    """Verify cross-tenant advisory requests are strictly denied."""
    ctx = assessment_with_findings_context
    assessment_id = ctx["assessment_id"]
    finding_id = ctx["finding_id"]

    # Register User B and create Org B
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "tester_b_sec",
            "email": "tester_b@othercorp.security",
            "password": "Password123!Secure",
        },
    )
    assert reg_resp.status_code == 201
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "tester_b_sec", "password": "Password123!Secure"},
    )
    assert login_resp.status_code == 200
    token_b = login_resp.json()["access_token"]
    auth_b = {"Authorization": f"Bearer {token_b}"}

    org_resp = client.post(
        "/api/v1/organizations/",
        headers=auth_b,
        json={"name": "Org B Isolated", "slug": "org-b-isolated"},
    )
    assert org_resp.status_code == 201
    org_b_id = org_resp.json()["id"]

    # Org B tester headers
    cross_org_headers = {
        "Authorization": f"Bearer {token_b}",
        "X-Organization-ID": org_b_id,
    }

    # Cross-tenant finding advisory
    resp = client.post(
        f"/api/v1/assessments/{assessment_id}/findings/{finding_id}/advisory",
        headers=cross_org_headers,
        json={"user_consent": True},
    )
    assert resp.status_code in (403, 404)

    # Cross-tenant executive summary
    resp_exec = client.post(
        f"/api/v1/assessments/{assessment_id}/executive-summary",
        headers=cross_org_headers,
        json={"user_consent": True},
    )
    assert resp_exec.status_code in (403, 404)


def test_advisory_invalid_finding_returns_404(client: TestClient, assessment_with_findings_context: dict):
    """Verify requesting advisory for non-existent finding returns 404."""
    ctx = assessment_with_findings_context
    headers = ctx["headers"]
    assessment_id = ctx["assessment_id"]

    resp = client.post(
        f"/api/v1/assessments/{assessment_id}/findings/00000000-0000-0000-0000-000000000000/advisory",
        headers=headers,
        json={"user_consent": True},
    )
    assert resp.status_code == 404


def test_advisory_unauthorized_missing_token_returns_401(client: TestClient, assessment_with_findings_context: dict):
    """Verify unauthenticated requests return 401."""
    ctx = assessment_with_findings_context
    assessment_id = ctx["assessment_id"]
    finding_id = ctx["finding_id"]

    resp = client.post(
        f"/api/v1/assessments/{assessment_id}/findings/{finding_id}/advisory",
        json={"user_consent": True},
    )
    assert resp.status_code in (401, 403)

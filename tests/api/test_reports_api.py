"""Integration tests for multi-format assessment report endpoints."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def completed_assessment(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture provisioning an executed assessment ready for report generation."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }

    # 1. Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Report Test Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://simulated.target/api",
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
            "authorization_nonce": "nonce-report-test-112233",
            "permitted_scopes": {"permitted_categories": ["ALL"]},
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    # 3. Create & execute assessment
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={
            "target_id": target_id,
            "execution_config": {"simulated_mode": "MIXED"},
        },
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200

    return {
        "assessment_id": assessment_id,
        "target_id": target_id,
        "headers": headers,
    }


def test_get_report_data_endpoint(client: TestClient, completed_assessment: dict):
    """Verify GET /api/v1/assessments/{id}/report/data returns canonical report model."""
    headers = completed_assessment["headers"]
    assessment_id = completed_assessment["assessment_id"]

    resp = client.get(f"/api/v1/assessments/{assessment_id}/report/data", headers=headers)
    assert resp.status_code == 200
    data = resp.json()

    assert data["schema_version"] == "1.0.0"
    assert data["assessment"]["id"] == assessment_id
    assert "target" in data
    assert "executive_summary" in data
    assert "forensic_audit" in data
    assert "advisory_audit" in data


def test_get_report_html_endpoint(client: TestClient, completed_assessment: dict):
    """Verify GET /api/v1/assessments/{id}/report/html returns HTML content."""
    headers = completed_assessment["headers"]
    assessment_id = completed_assessment["assessment_id"]

    # Inline HTML view
    resp = client.get(f"/api/v1/assessments/{assessment_id}/report/html", headers=headers)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "<!DOCTYPE html>" in resp.text
    assert "LLMShield" in resp.text

    # Download HTML attachment
    resp_dl = client.get(f"/api/v1/assessments/{assessment_id}/report/html?download=true", headers=headers)
    assert resp_dl.status_code == 200
    assert "attachment" in resp_dl.headers.get("content-disposition", "")


def test_get_report_pdf_endpoint(client: TestClient, completed_assessment: dict):
    """Verify GET /api/v1/assessments/{id}/report/pdf returns valid PDF binary."""
    headers = completed_assessment["headers"]
    assessment_id = completed_assessment["assessment_id"]

    resp = client.get(f"/api/v1/assessments/{assessment_id}/report/pdf", headers=headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert "attachment" in resp.headers.get("content-disposition", "")
    assert resp.content.startswith(b"%PDF-")


def test_get_report_json_endpoint(client: TestClient, completed_assessment: dict):
    """Verify GET /api/v1/assessments/{id}/report/json returns JSON export."""
    headers = completed_assessment["headers"]
    assessment_id = completed_assessment["assessment_id"]

    resp = client.get(f"/api/v1/assessments/{assessment_id}/report/json", headers=headers)
    assert resp.status_code == 200
    assert "application/json" in resp.headers["content-type"]
    data = resp.json()
    assert data["schema_version"] == "1.0.0"


def test_get_report_csv_endpoint(client: TestClient, completed_assessment: dict):
    """Verify GET /api/v1/assessments/{id}/report/csv returns CSV export."""
    headers = completed_assessment["headers"]
    assessment_id = completed_assessment["assessment_id"]

    resp = client.get(f"/api/v1/assessments/{assessment_id}/report/csv", headers=headers)
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "Finding ID,Rule ID,Title" in resp.text


def test_get_report_nonexistent_assessment(client: TestClient, completed_assessment: dict):
    """Verify report endpoint returns 404 for non-existent assessment ID."""
    headers = completed_assessment["headers"]
    resp = client.get("/api/v1/assessments/non-existent-id/report/data", headers=headers)
    assert resp.status_code == 404

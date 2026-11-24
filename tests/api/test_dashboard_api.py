"""Integration tests for Dashboard Intelligence API and static UI serving."""

from fastapi.testclient import TestClient


def test_dashboard_summary_endpoint(client: TestClient, org_admin_context: dict[str, str]):
    """Verify GET /api/v1/dashboard/summary returns executive metrics and posture."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }

    resp = client.get("/api/v1/dashboard/summary", headers=headers)
    assert resp.status_code == 200
    data = resp.json()

    assert "target_count" in data
    assert "assessment_count" in data
    assert "total_findings" in data
    assert "finding_counts" in data
    assert "average_ars" in data
    assert "overall_posture" in data
    assert "posture_distribution" in data
    assert "recent_assessments" in data
    assert "recent_findings" in data
    assert "system_status" in data
    assert "LLMShield" in data["system_status"]["app_name"]


def test_serve_dashboard_ui(client: TestClient):
    """Verify GET /dashboard serves the frontend SPA index.html."""
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "LLMShield" in resp.text
    assert "Executive Posture" in resp.text


def test_root_redirect_or_json(client: TestClient):
    """Verify GET / returns JSON metadata when Accept is application/json."""
    resp = client.get("/", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    data = resp.json()
    assert "LLMShield" in data["app"]
    assert "/dashboard" in data["dashboard"]

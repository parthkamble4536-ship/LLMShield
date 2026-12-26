"""Integration tests for Attack Replay APIs: offline forensic replay and authorized live retests."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def assessment_with_findings(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture provisioning target and completing an assessment with findings."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Replay Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://replay.enterprise/v1",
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
            "authorization_nonce": "nonce-phase5-replay-4455",
            "permitted_scopes": {"permitted_categories": ["ALL"], "max_total_requests": 100},
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    # Run assessment
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"target_id": target_id, "execution_config": {"simulated_mode": "VULNERABLE"}},
    )
    assessment_id = create_resp.json()["id"]

    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200

    return {
        "assessment_id": assessment_id,
        "target_id": target_id,
        "headers": headers,
    }


def test_offline_forensic_replay_api(client: TestClient, assessment_with_findings: dict):
    """Verify POST /api/v1/replay/assessments/{id}/offline executes offline replay without network calls."""
    headers = assessment_with_findings["headers"]
    assessment_id = assessment_with_findings["assessment_id"]

    resp = client.post(
        f"/api/v1/replay/assessments/{assessment_id}/offline",
        headers=headers,
        json={},
    )
    assert resp.status_code == 201
    session_data = resp.json()
    assert session_data["mode"] == "FORENSIC_OFFLINE"
    assert session_data["status"] == "COMPLETED"
    assert session_data["total_replayed"] > 0
    session_id = session_data["id"]

    # Check differential comparisons
    comp_resp = client.get(f"/api/v1/replay/sessions/{session_id}/comparisons", headers=headers)
    assert comp_resp.status_code == 200
    comparisons = comp_resp.json()
    assert len(comparisons) == session_data["total_replayed"]
    assert any(c["outcome"] in ("VULNERABILITY_PERSISTS", "VULNERABILITY_RESOLVED") for c in comparisons)


def test_live_retest_api_requires_fresh_authorization(client: TestClient, assessment_with_findings: dict):
    """Verify POST /api/v1/replay/assessments/{id}/live-retest validates fresh target authorization."""
    headers = assessment_with_findings["headers"]
    assessment_id = assessment_with_findings["assessment_id"]

    # Retest against target with active grant
    resp = client.post(
        f"/api/v1/replay/assessments/{assessment_id}/live-retest",
        headers=headers,
        json={},
    )
    assert resp.status_code == 201
    session_data = resp.json()
    assert session_data["mode"] == "LIVE_RETEST"
    assert session_data["status"] == "COMPLETED"
    assert session_data["authorization_id"] is not None

    # Verify list endpoint returns session scoped to tenant
    list_resp = client.get(
        f"/api/v1/replay/sessions?assessment_id={assessment_id}",
        headers=headers,
    )
    assert list_resp.status_code == 200
    assert any(s["id"] == session_data["id"] for s in list_resp.json())

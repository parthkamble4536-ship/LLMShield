"""Integration tests for target adapter connection validation and SSRF interception."""

import pytest
from fastapi.testclient import TestClient


def test_validate_simulated_target_connection(client: TestClient, org_admin_context: dict[str, str]):
    """Verify validating connection to a SIMULATED target succeeds."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register simulated target
    target_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Simulated Connection Test",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://simulated.local/v1",
        },
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # 2. Validate connection
    val_resp = client.post(f"/api/v1/targets/{target_id}/validate-connection", headers=headers)
    assert val_resp.status_code == 200
    data = val_resp.json()
    assert data["success"] is True
    assert data["target_info"]["type"] == "SIMULATED"


def test_validate_target_connection_catches_ssrf_attempt(client: TestClient, org_admin_context: dict[str, str]):
    """Verify validating connection against a forbidden metadata IP fails with SSRF policy violation."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register target pointing to AWS metadata IP
    target_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Malicious Metadata Target",
            "target_type": "OPENAI_COMPATIBLE",
            "network_boundary": "EXTERNAL_DEFAULT",
            "endpoint_url": "http://169.254.169.254/v1/chat/completions",
        },
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # 2. Validate connection -> MUST fail SSRF validation
    val_resp = client.post(f"/api/v1/targets/{target_id}/validate-connection", headers=headers)
    assert val_resp.status_code == 200
    data = val_resp.json()
    assert data["success"] is False
    assert data["error_code"] == "SSRF_POLICY_VIOLATION"
    assert "SSRF policy violation" in data["message"]

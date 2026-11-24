"""Integration tests for target authorization grants, replay protection, and revocation."""

import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient


@pytest.fixture
def test_target(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Create a registered test target and return its payload."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Auth Test Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://staging.internal/agent",
        },
    )
    assert resp.status_code == 201
    return resp.json()


def test_issue_authorization_grant(
    client: TestClient,
    org_admin_context: dict[str, str],
    test_target: dict,
):
    """Test issuing a formal authorization grant for penetration testing."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    target_id = test_target["id"]

    resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-alpha-1234567890-test",
            "permitted_scopes": {
                "allowed_path_prefix": "/v1/agent",
                "permitted_categories": ["PROMPT_INJECTION", "JAILBREAK"],
            },
            "valid_days": 14,
        },
    )
    assert resp.status_code == 201
    grant = resp.json()
    assert grant["status"] == "ACTIVE"
    assert grant["target_id"] == target_id
    assert grant["authorization_nonce"] == "nonce-alpha-1234567890-test"

    # Verify authorization status endpoint
    verify_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=headers,
    )
    assert verify_resp.status_code == 200
    verify_data = verify_resp.json()
    assert verify_data["authorized"] is True
    assert verify_data["status"] == "ACTIVE"


def test_nonce_replay_attack_rejected(
    client: TestClient,
    org_admin_context: dict[str, str],
    test_target: dict,
):
    """Verify cryptographic nonce replay prevention: Re-using the same nonce returns HTTP 409."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    target_id = test_target["id"]
    shared_nonce = "single-use-cryptographic-nonce-001"

    # First issuance succeeds
    resp1 = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "SIGNED_TOKEN",
            "authorization_nonce": shared_nonce,
            "permitted_scopes": {"categories": ["ALL"]},
            "valid_days": 7,
        },
    )
    assert resp1.status_code == 201

    # Second issuance with identical nonce MUST be rejected (Replay Attack Detected)
    resp2 = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "SIGNED_TOKEN",
            "authorization_nonce": shared_nonce,
            "permitted_scopes": {"categories": ["ALL"]},
            "valid_days": 7,
        },
    )
    assert resp2.status_code == 409
    data = resp2.json()
    assert "Replay Attack Detected" in data["title"]
    assert shared_nonce in data["detail"]


def test_revoke_authorization_grant(
    client: TestClient,
    org_admin_context: dict[str, str],
    test_target: dict,
):
    """Test emergency authorization revocation immediately disables testing permissions."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    target_id = test_target["id"]

    # Issue grant
    client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "INTERNAL_ADMIN_OVERRIDE",
            "authorization_nonce": "nonce-revocation-test-9999",
            "permitted_scopes": {},
            "valid_days": 30,
        },
    )

    # Revoke grant immediately
    revoke_resp = client.post(
        f"/api/v1/targets/{target_id}/revoke",
        headers=headers,
        params={"reason": "Security incident discovered during testing"},
    )
    assert revoke_resp.status_code == 200
    revoke_data = revoke_resp.json()
    assert revoke_data["status"] == "revoked"
    assert revoke_data["revoked_grants_count"] >= 1

    # Verify authorization status is now rejected
    verify_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=headers,
    )
    assert verify_resp.status_code == 400
    assert "No active authorization grant" in verify_resp.json()["detail"]

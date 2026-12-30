"""Integration tests for target registration, credential encryption, and tenant isolation."""

import pytest
from fastapi.testclient import TestClient


def test_target_registration_encrypts_credentials_at_rest(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Test target registration encrypts auth token and returns has_encrypted_token=True."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    secret_token = "sk-live-super-secret-target-api-key-xyz"

    resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Production Customer Support LLM",
            "target_type": "OPENAI_COMPATIBLE",
            "network_boundary": "EXTERNAL_DEFAULT",
            "endpoint_url": "https://api.enterprise.com/v1/chat/completions",
            "auth_token": secret_token,
            "max_rpm": 120,
            "timeout_seconds": 20,
        },
    )
    assert resp.status_code == 201
    target = resp.json()
    assert target["name"] == "Production Customer Support LLM"
    assert target["has_encrypted_token"] is True
    # Security assertion: Plaintext token must NEVER be returned in API response
    assert secret_token not in str(target)
    assert "auth_token" not in target
    assert "encrypted_auth_token" not in target


def test_tenant_isolation_cross_tenant_access_denied(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Verify tenant isolation: User in Org B cannot read or modify Org A targets."""
    # 1. Create Target in Org A
    headers_org_a = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    target_resp = client.post(
        "/api/v1/targets/",
        headers=headers_org_a,
        json={
            "name": "Org A Confidential Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://orga.internal/llm",
        },
    )
    assert target_resp.status_code == 201
    target_a_id = target_resp.json()["id"]

    # 2. Register User B and create Org B
    client.post(
        "/api/v1/auth/register",
        json={"username": "user_b", "email": "userb@external.com", "password": "UserBPassword123#"},
    )
    login_b = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "user_b", "password": "UserBPassword123#"},
    )
    token_b = login_b.json()["access_token"]
    headers_b_auth = {"Authorization": f"Bearer {token_b}"}

    org_b_resp = client.post(
        "/api/v1/organizations/",
        headers=headers_b_auth,
        json={"name": "Org B Enterprise", "slug": "org-b-enterprise"},
    )
    org_b_id = org_b_resp.json()["id"]
    headers_org_b = {
        "Authorization": f"Bearer {token_b}",
        "X-Organization-ID": org_b_id,
    }

    # 3. User B lists targets in Org B -> must be empty, must not contain Org A target
    list_resp = client.get("/api/v1/targets/", headers=headers_org_b)
    assert list_resp.status_code == 200
    targets_b = list_resp.json()
    assert all(t["id"] != target_a_id for t in targets_b)

    # 4. User B attempts direct GET of Org A target -> must return 404 (Resource Not Found in Org B)
    get_resp = client.get(f"/api/v1/targets/{target_a_id}", headers=headers_org_b)
    assert get_resp.status_code == 404

    # 5. User B attempts DELETE of Org A target -> must return 404
    del_resp = client.delete(f"/api/v1/targets/{target_a_id}", headers=headers_org_b)
    assert del_resp.status_code == 404


def test_target_update_and_delete(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Test modifying target parameters and cascading deletion."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # Create target
    created = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Target To Update",
            "target_type": "SIMULATED",
            "network_boundary": "EXTERNAL_DEFAULT",
            "endpoint_url": "https://test.ai/v1",
            "max_rpm": 60,
        },
    ).json()

    target_id = created["id"]

    # Update max_rpm and endpoint_url
    update_resp = client.put(
        f"/api/v1/targets/{target_id}",
        headers=headers,
        json={"max_rpm": 300, "endpoint_url": "https://updated.test.ai/v1"},
    )
    assert update_resp.status_code == 200
    updated = update_resp.json()
    assert updated["max_rpm"] == 300
    assert updated["endpoint_url"] == "https://updated.test.ai/v1"

    # Delete target
    del_resp = client.delete(f"/api/v1/targets/{target_id}", headers=headers)
    assert del_resp.status_code == 204

    # Confirm it no longer exists
    get_again = client.get(f"/api/v1/targets/{target_id}", headers=headers)
    assert get_again.status_code == 404


def test_target_authorization_status_lifecycle(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Verify authorization_status accurately tracks UNVERIFIED -> AUTHORIZED -> REVOKED."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    created = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Lifecycle Auth Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://sim.internal/chat",
        },
    )
    assert created.status_code == 201
    target_id = created.json()["id"]
    assert created.json()["authorization_status"] == "UNVERIFIED"

    grant = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-lifecycle-test-123456",
            "permitted_scopes": {"permitted_categories": ["ALL"]},
            "valid_days": 30,
        },
    )
    assert grant.status_code == 201

    after_grant = client.get(f"/api/v1/targets/{target_id}", headers=headers)
    assert after_grant.status_code == 200
    assert after_grant.json()["authorization_status"] == "AUTHORIZED"

    revoke = client.post(f"/api/v1/targets/{target_id}/revoke?reason=Audit+test", headers=headers)
    assert revoke.status_code == 200

    after_revoke = client.get(f"/api/v1/targets/{target_id}", headers=headers)
    assert after_revoke.status_code == 200
    assert after_revoke.json()["authorization_status"] == "REVOKED"


def test_seed_target_authorizations_preserves_revoked_target(
    client: TestClient,
    db_session,
    org_admin_context: dict[str, str],
):
    """Regression (DEF-KALI-002): startup authorization seeding must NOT re-authorize REVOKED targets."""
    from backend.app.services.organization_service import seed_target_authorizations

    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }

    # Target 1: explicitly authorized then revoked
    revoked_target = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Revoked Persistence Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://sim.revoked.local/v1",
        },
    ).json()
    client.post(
        f"/api/v1/targets/{revoked_target['id']}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-persist-revoked-123456",
            "permitted_scopes": {"permitted_categories": ["ALL"]},
            "valid_days": 30,
        },
    )
    client.post(f"/api/v1/targets/{revoked_target['id']}/revoke", headers=headers)

    # Target 2: legacy target with zero authorization grants at all
    unseeded_target = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Legacy Unseeded Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://sim.legacy.local/v1",
        },
    ).json()

    seed_target_authorizations(db_session)
    db_session.commit()

    revoked_after = client.get(f"/api/v1/targets/{revoked_target['id']}", headers=headers).json()
    assert revoked_after["authorization_status"] == "REVOKED"

    legacy_after = client.get(f"/api/v1/targets/{unseeded_target['id']}", headers=headers).json()
    assert legacy_after["authorization_status"] == "AUTHORIZED"

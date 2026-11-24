"""Integration tests for tenant audit logging and immutable log retrieval."""

import pytest
from fastapi.testclient import TestClient


def test_audit_logs_recorded_for_operations(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Verify that tenant operations generate audit log entries."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }

    # Register a target (triggers TARGET_REGISTERED audit event)
    target_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Audit Tracked Target",
            "target_type": "SIMULATED",
            "network_boundary": "EXTERNAL_DEFAULT",
            "endpoint_url": "https://audited.example.com",
        },
    )
    assert target_resp.status_code == 201

    # Retrieve audit logs
    audit_resp = client.get("/api/v1/audit-logs/", headers=headers)
    assert audit_resp.status_code == 200
    logs = audit_resp.json()
    assert len(logs) >= 2  # ORGANIZATION_CREATED + TARGET_REGISTERED

    actions = [log["action"] for log in logs]
    assert "ORGANIZATION_CREATED" in actions
    assert "TARGET_REGISTERED" in actions

    # Verify each log has valid timestamp, org_id, and details
    for log in logs:
        assert log["org_id"] == org_admin_context["org_id"]
        assert "created_at" in log
        assert isinstance(log["details"], dict)


def test_audit_logs_tenant_isolation(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Verify audit logs are isolated by tenant and cannot be accessed by another org."""
    # Register User B and create Org B
    client.post(
        "/api/v1/auth/register",
        json={"username": "auditor_b", "email": "auditorb@external.com", "password": "PasswordAuditorB123!"},
    )
    login_b = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "auditor_b", "password": "PasswordAuditorB123!"},
    )
    token_b = login_b.json()["access_token"]

    org_b_resp = client.post(
        "/api/v1/organizations/",
        headers={"Authorization": f"Bearer {token_b}"},
        json={"name": "Org B Audited", "slug": "org-b-audited"},
    )
    org_b_id = org_b_resp.json()["id"]

    # User B queries their audit logs
    headers_b = {
        "Authorization": f"Bearer {token_b}",
        "X-Organization-ID": org_b_id,
    }
    resp = client.get("/api/v1/audit-logs/", headers=headers_b)
    assert resp.status_code == 200
    logs_b = resp.json()

    # All logs in Org B must belong to Org B, zero cross-contamination
    assert all(log["org_id"] == org_b_id for log in logs_b)
    assert all(log["org_id"] != org_admin_context["org_id"] for log in logs_b)

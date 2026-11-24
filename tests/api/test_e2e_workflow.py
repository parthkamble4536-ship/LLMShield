"""End-to-end full lifecycle integration test for Phase 2.

Covers:
1. User registration & Argon2id authentication.
2. Tenant organization provisioning & automatic ORG_ADMIN role binding.
3. Inviting a second user with the AUDITOR role.
4. Target AI application registration with encrypted credentials at rest.
5. Verification that plaintext credentials never leak in responses.
6. Formal target authorization grant issuance with replay-protected nonce.
7. Authorization status verification.
8. Emergency administrative authorization revocation.
9. Verification of authorization invalidation.
10. Immutable audit trace inspection verifying complete forensic trail.
"""

import pytest
from fastapi.testclient import TestClient


def test_full_lifecycle_phase_2(client: TestClient):
    # 1. Register Primary Security Admin
    admin_reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "lead_sec_admin",
            "email": "lead.admin@defense.enterprise",
            "password": "AdminMasterPassword2026#",
        },
    )
    assert admin_reg.status_code == 201
    admin_id = admin_reg.json()["id"]

    # 2. Login as Admin
    admin_login = client.post(
        "/api/v1/auth/login",
        json={
            "username_or_email": "lead_sec_admin",
            "password": "AdminMasterPassword2026#",
        },
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    admin_auth = {"Authorization": f"Bearer {admin_token}"}

    # 3. Provision Tenant Organization
    org_resp = client.post(
        "/api/v1/organizations/",
        headers=admin_auth,
        json={"name": "Global Defense Operations", "slug": "global-defense-ops"},
    )
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]
    org_headers = {
        "Authorization": f"Bearer {admin_token}",
        "X-Organization-ID": org_id,
    }

    # 4. Register Auditor User & Add to Org as AUDITOR
    auditor_reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "compliance_auditor",
            "email": "auditor@compliance.gov",
            "password": "AuditorPassword2026#",
        },
    )
    assert auditor_reg.status_code == 201
    auditor_id = auditor_reg.json()["id"]

    add_auditor = client.post(
        f"/api/v1/organizations/{org_id}/members",
        headers=org_headers,
        json={"user_id": auditor_id, "role_name": "AUDITOR"},
    )
    assert add_auditor.status_code == 201

    # 5. Register Target AI Application with Sensitive API Key
    target_secret_key = "sk-corp-production-ai-secret-999888777"
    target_resp = client.post(
        "/api/v1/targets/",
        headers=org_headers,
        json={
            "name": "Production Customer AI Chatbot",
            "target_type": "OPENAI_COMPATIBLE",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://ai.internal.corp/v1/chat/completions",
            "auth_token": target_secret_key,
            "max_rpm": 120,
            "timeout_seconds": 30,
        },
    )
    assert target_resp.status_code == 201
    target = target_resp.json()
    target_id = target["id"]
    assert target["has_encrypted_token"] is True
    assert target_secret_key not in str(target)  # Zero plaintext token leak

    # 6. Issue Formal Target Authorization Grant
    nonce = "e2e-crypto-nonce-9876543210-secure"
    grant_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=org_headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": nonce,
            "permitted_scopes": {
                "categories": ["PROMPT_INJECTION", "JAILBREAK", "SYSTEM_PROMPT_LEAK"],
                "max_requests": 1000,
            },
            "valid_days": 14,
        },
    )
    assert grant_resp.status_code == 201
    grant = grant_resp.json()
    assert grant["status"] == "ACTIVE"
    assert grant["authorization_nonce"] == nonce

    # 7. Verify Active Authorization Status
    verify_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=org_headers,
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["authorized"] is True

    # 8. Revoke Authorization
    revoke_resp = client.post(
        f"/api/v1/targets/{target_id}/revoke",
        headers=org_headers,
        params={"reason": "Red teaming exercise completed successfully"},
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"

    # 9. Verify Authorization is Now Denied
    reverify_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=org_headers,
    )
    assert reverify_resp.status_code == 400
    assert "No active authorization grant" in reverify_resp.json()["detail"]

    # 10. Login as Auditor and Verify Immutable Audit Logs
    auditor_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "compliance_auditor", "password": "AuditorPassword2026#"},
    )
    auditor_token = auditor_login.json()["access_token"]
    auditor_headers = {
        "Authorization": f"Bearer {auditor_token}",
        "X-Organization-ID": org_id,
    }

    audit_logs_resp = client.get("/api/v1/audit-logs/", headers=auditor_headers)
    assert audit_logs_resp.status_code == 200
    logs = audit_logs_resp.json()
    actions = [l["action"] for l in logs]

    assert "ORGANIZATION_CREATED" in actions
    assert "MEMBERSHIP_ASSIGNED" in actions
    assert "TARGET_REGISTERED" in actions
    assert "AUTHORIZATION_GRANT_ISSUED" in actions
    assert "AUTHORIZATION_REVOKED" in actions

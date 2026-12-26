"""Integration tests for organizations, tenancy, and RBAC membership management."""

import pytest
from fastapi.testclient import TestClient


def test_create_organization_assigns_admin(client: TestClient, auth_headers: dict[str, str]):
    """Test creating an organization successfully assigns creator as ORG_ADMIN."""
    resp = client.post(
        "/api/v1/organizations/",
        headers=auth_headers,
        json={"name": "Alpha Security Lab", "slug": "alpha-security-lab"},
    )
    assert resp.status_code == 201
    org = resp.json()
    assert org["name"] == "Alpha Security Lab"
    assert org["slug"] == "alpha-security-lab"
    assert org["is_active"] is True

    # Verify membership list shows creator with ORG_ADMIN
    members_resp = client.get(
        f"/api/v1/organizations/{org['id']}/members",
        headers={"Authorization": auth_headers["Authorization"], "X-Organization-ID": org["id"]},
    )
    assert members_resp.status_code == 200
    members = members_resp.json()
    assert len(members) >= 1
    assert any(m["role_name"] == "ORG_ADMIN" for m in members)


def test_duplicate_organization_slug_rejected(client: TestClient, auth_headers: dict[str, str]):
    """Test creating organization with duplicate slug is rejected."""
    payload = {"name": "First Org", "slug": "dup-slug-org"}
    resp1 = client.post("/api/v1/organizations/", headers=auth_headers, json=payload)
    assert resp1.status_code == 201

    resp2 = client.post("/api/v1/organizations/", headers=auth_headers, json=payload)
    assert resp2.status_code == 400
    assert "already exists" in resp2.json()["detail"]


def test_add_member_requires_invite_permission(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Test adding member requires user:invite privilege (ORG_ADMIN holds it)."""
    # 1. Register a second user to invite
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "operator_bob",
            "email": "bob@operator.net",
            "password": "PasswordBob1234!",
        },
    )
    assert reg_resp.status_code == 201
    bob_id = reg_resp.json()["id"]

    # 2. Add bob as OPERATOR using org_admin_context
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    add_resp = client.post(
        f"/api/v1/organizations/{org_admin_context['org_id']}/members",
        headers=headers,
        json={"user_id": bob_id, "role_name": "OPERATOR"},
    )
    assert add_resp.status_code == 201
    member_data = add_resp.json()
    assert member_data["user_id"] == bob_id
    assert member_data["role_name"] == "OPERATOR"

    # 3. Log in as Bob (who only has OPERATOR role, lacking user:invite)
    bob_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "operator_bob", "password": "PasswordBob1234!"},
    )
    bob_token = bob_login.json()["access_token"]
    bob_headers = {
        "Authorization": f"Bearer {bob_token}",
        "X-Organization-ID": org_admin_context["org_id"],
    }

    # 4. Bob attempts to add another member -> 403 Forbidden
    attempt_resp = client.post(
        f"/api/v1/organizations/{org_admin_context['org_id']}/members",
        headers=bob_headers,
        json={"user_id": bob_id, "role_name": "VIEWER"},
    )
    assert attempt_resp.status_code == 403
    assert "missing required privilege 'user:invite'" in attempt_resp.json()["detail"]


def test_get_and_update_organization_details_and_isolation(
    client: TestClient,
    org_admin_context: dict[str, str],
):
    """Stage D: Verify GET/PATCH organization details, validation, RBAC, and tenant isolation."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    org_id = org_admin_context["org_id"]

    # 1. Get details
    get_resp = client.get(f"/api/v1/organizations/{org_id}", headers=headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == org_id

    # 2. Update organization name and slug
    patch_resp = client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=headers,
        json={"name": "Acme Defense Renamed", "slug": "acme-defense-renamed"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["name"] == "Acme Defense Renamed"
    assert patch_resp.json()["slug"] == "acme-defense-renamed"

    # 3. Verify persistence via GET
    verify_resp = client.get(f"/api/v1/organizations/{org_id}", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["name"] == "Acme Defense Renamed"

    # 4. Invalid slug rejected (422)
    bad_slug = client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=headers,
        json={"slug": "INVALID SLUG!"},
    )
    assert bad_slug.status_code == 422

    # 5. Create second org and verify duplicate slug rejection + cross-tenant 403 isolation
    org2_resp = client.post(
        "/api/v1/organizations/",
        headers={"Authorization": org_admin_context["Authorization"]},
        json={"name": "Second Tenant", "slug": "second-tenant-org"},
    )
    assert org2_resp.status_code == 201
    org2_id = org2_resp.json()["id"]

    dup_patch = client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=headers,
        json={"slug": "second-tenant-org"},
    )
    assert dup_patch.status_code == 400

    cross_tenant_get = client.get(f"/api/v1/organizations/{org2_id}", headers=headers)
    assert cross_tenant_get.status_code == 403

    # 6. Non-admin member cannot PATCH organization (403)
    reg = client.post(
        "/api/v1/auth/register",
        json={"username": "auditor_orgtest", "email": "aud@orgtest.com", "password": "StrongPassword123#"},
    )
    aud_id = reg.json()["id"]
    client.post(
        f"/api/v1/organizations/{org_id}/members",
        headers=headers,
        json={"user_id": aud_id, "role_name": "AUDITOR"},
    )
    aud_token = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "auditor_orgtest", "password": "StrongPassword123#"},
    ).json()["access_token"]
    aud_patch = client.patch(
        f"/api/v1/organizations/{org_id}",
        headers={"Authorization": f"Bearer {aud_token}", "X-Organization-ID": org_id},
        json={"name": "Unauthorized Rename"},
    )
    assert aud_patch.status_code == 403

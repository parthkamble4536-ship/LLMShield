#!/usr/bin/env python3
import time
import httpx

time.sleep(1.0)
client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=10.0)

# 1. Probes
health = client.get("/health").json()
readiness = client.get("/readiness").json()
print(f"[✓] Server: {health['app']} (v{health['version']})")
print(f"[✓] Readiness: {readiness['status'].upper()} | Database: {readiness['database'].upper()}")

# 2. Test logins for all 3 RBAC roles
accounts = [
    ("admin@llmshield.ai", "AdminPass123!", "ORG_ADMIN"),
    ("lead@llmshield.ai", "LeadPass123!", "SECURITY_LEAD"),
    ("auditor@llmshield.ai", "AuditorPass123!", "AUDITOR"),
]

for email, pwd, expected_role in accounts:
    # Test login with email field
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
    assert resp.status_code == 200, f"Login failed for {email}: {resp.text}"
    data = resp.json()
    token = data["access_token"]
    user = data.get("user") or {}
    role = user.get("role")
    org_id = user.get("default_org_id")
    print(f"[✓] Logged in: {email} -> Role: {role} (Expected: {expected_role}) | Default Org ID: {org_id}")

    # Test /api/v1/auth/me
    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    me = me_resp.json()
    assert me["role"] == expected_role

    # Test list organizations
    orgs_resp = client.get("/api/v1/organizations/", headers={"Authorization": f"Bearer {token}"})
    assert orgs_resp.status_code == 200
    orgs = orgs_resp.json()
    org_names = [o["name"] for o in orgs]
    print(f"    Available Organizations for {email}: {org_names}")
    assert "Default Organization" in org_names

# 3. Test creating a new organization
admin_token = client.post("/api/v1/auth/login", json={"email": "admin@llmshield.ai", "password": "AdminPass123!"}).json()["access_token"]
new_org_resp = client.post(
    "/api/v1/organizations/",
    headers={"Authorization": f"Bearer {admin_token}"},
    json={"name": "Enterprise Security Unit", "slug": f"enterprise-sec-{int(time.time())}"},
)
assert new_org_resp.status_code == 201
new_org = new_org_resp.json()
print(f"[✓] Organization Creation Verified: {new_org['name']} (Slug: {new_org['slug']})")

print("\n[ALL CHECKS PASSED SUCCESSFULLY]")

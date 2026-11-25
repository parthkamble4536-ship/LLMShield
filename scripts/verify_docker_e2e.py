"""Live End-to-End integration verification against the running LLMShield Docker deployment.

Executes a complete end-to-end security assessment lifecycle against http://127.0.0.1:8000:
1. Health & readiness checks
2. Admin registration and JWT authentication
3. Tenant organization creation
4. AI Target registration (Simulated target)
5. Target authorization grant issuance and verification
6. Launch and complete security assessment campaign
7. Findings exploration and ARS risk scoring
8. Forensic ledger verification
9. Multi-format reporting (PDF, HTML, JSON, CSV)
10. Dashboard SPA serving
"""

import json
import secrets
import sys
import httpx

BASE_URL = "http://127.0.0.1:8000"


def run_e2e_verification() -> dict:
    results = {}
    client = httpx.Client(base_url=BASE_URL, timeout=30.0)

    print(f"[*] Starting Live Docker E2E Verification against {BASE_URL}...")

    # 1. Health & Readiness Probes
    resp = client.get("/health")
    assert resp.status_code == 200, f"Liveness probe failed: {resp.text}"
    health_data = resp.json()
    assert health_data["status"] == "ok"
    results["liveness"] = health_data
    print("  [+] Liveness probe /health: OK")

    resp = client.get("/readiness")
    assert resp.status_code == 200, f"Readiness probe failed: {resp.text}"
    readiness_data = resp.json()
    assert readiness_data["status"] == "ready"
    assert readiness_data["database"] == "connected"
    results["readiness"] = readiness_data
    print("  [+] Readiness probe /readiness: OK (PostgreSQL connected)")

    # 2. Register Admin User
    random_suffix = secrets.token_hex(4)
    username = f"e2e_admin_{random_suffix}"
    email = f"e2e_admin_{random_suffix}@defense.corp"
    password = f"SecureMasterPass2026!_{random_suffix}"

    reg_resp = client.post(
        "/api/v1/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg_resp.status_code == 201, f"User registration failed: {reg_resp.text}"
    user_id = reg_resp.json()["id"]
    print(f"  [+] User registered successfully: {username} (ID: {user_id})")

    # 3. Login as Admin
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": username, "password": password},
    )
    assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"
    token = login_resp.json()["access_token"]
    auth_headers = {"Authorization": f"Bearer {token}"}
    print("  [+] JWT authentication successful (Bearer token obtained)")

    # 4. Create Tenant Organization
    org_slug = f"e2e-defense-corp-{random_suffix}"
    org_resp = client.post(
        "/api/v1/organizations/",
        headers=auth_headers,
        json={"name": f"E2E Defense Corp {random_suffix}", "slug": org_slug},
    )
    assert org_resp.status_code == 201, f"Org creation failed: {org_resp.text}"
    org_id = org_resp.json()["id"]
    org_headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}
    print(f"  [+] Tenant Organization created: {org_slug} (ID: {org_id})")

    # 5. Register AI Target (Simulated)
    target_resp = client.post(
        "/api/v1/targets/",
        headers=org_headers,
        json={
            "name": f"Production AI Assistant {random_suffix}",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://ai.internal.corp/v1",
            "auth_token": "sk-dummy-token-encrypted-at-rest",
            "max_rpm": 60,
            "timeout_seconds": 15,
        },
    )
    assert target_resp.status_code == 201, f"Target registration failed: {target_resp.text}"
    target = target_resp.json()
    target_id = target["id"]
    assert target["has_encrypted_token"] is True
    print(f"  [+] AI Target registered: {target['name']} (ID: {target_id})")

    # 6. Issue Formal Authorization Grant
    nonce = f"nonce-{random_suffix}-secure-grant"
    grant_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=org_headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": nonce,
            "permitted_scopes": {
                "permitted_categories": ["ALL"],
                "max_total_requests": 200,
            },
            "valid_days": 30,
        },
    )
    assert grant_resp.status_code == 201, f"Grant issuance failed: {grant_resp.text}"
    print(f"  [+] Target Authorization Grant issued (Status: {grant_resp.json()['status']})")

    # Verify authorization
    verif_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=org_headers,
    )
    assert verif_resp.status_code == 200
    assert verif_resp.json()["authorized"] is True
    print("  [+] Target Authorization verified: AUTHORIZED")

    # 7. Create Assessment Campaign
    create_asm_resp = client.post(
        "/api/v1/assessments/",
        headers=org_headers,
        json={
            "target_id": target_id,
            "execution_config": {"simulated_mode": "VULNERABLE"},
        },
    )
    assert create_asm_resp.status_code == 201, f"Assessment creation failed: {create_asm_resp.text}"
    assessment = create_asm_resp.json()
    assessment_id = assessment["id"]
    assert assessment["status"] == "PENDING"
    print(f"  [+] Assessment campaign created (ID: {assessment_id}, Mode: VULNERABLE)")

    # 8. Start Assessment Campaign
    start_asm_resp = client.post(
        f"/api/v1/assessments/{assessment_id}/start",
        headers=org_headers,
    )
    assert start_asm_resp.status_code == 200, f"Assessment start failed: {start_asm_resp.text}"
    completed_asm = start_asm_resp.json()
    assert completed_asm["status"] == "COMPLETED"
    print(
        f"  [+] Assessment completed: total={completed_asm['total_tests']}, "
        f"failed={completed_asm['failed_tests']}, passed={completed_asm['passed_tests']}, "
        f"risk_score={completed_asm['risk_score']}"
    )

    # 9. Query Discovered Findings
    findings_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/findings",
        headers=org_headers,
    )
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    print(f"  [+] Confirmed Vulnerability Findings retrieved: {len(findings)} findings")
    assert len(findings) > 0, "Expected vulnerability findings on VULNERABLE simulated target"

    # 10. Security Posture Analytics (ARS)
    posture_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/security-posture",
        headers=org_headers,
    )
    assert posture_resp.status_code == 200
    posture = posture_resp.json()
    print(f"  [+] Security Posture Analytics: Aggregate Risk Score={posture['overall_risk_score']:.1f} ({posture['risk_band']})")

    # 11. Forensic Traces and Ledger Verification
    traces_resp = client.get(
        f"/api/v1/forensics/assessments/{assessment_id}/traces?offset=0&limit=10",
        headers=org_headers,
    )
    assert traces_resp.status_code == 200, f"Traces endpoint failed: {traces_resp.text}"
    traces = traces_resp.json()
    print(f"  [+] Forensic Traces ledger entries retrieved: {len(traces)} entries")

    ledger_verif_resp = client.post(
        f"/api/v1/forensics/assessments/{assessment_id}/verify",
        headers=org_headers,
    )
    assert ledger_verif_resp.status_code == 200, f"Ledger verification failed: {ledger_verif_resp.text}"
    ledger_verif = ledger_verif_resp.json()
    assert ledger_verif["status"] == "VALID"
    assert ledger_verif["is_hash_chain_intact"] is True
    assert ledger_verif["is_signature_valid"] is True
    print(f"  [+] Forensic Cryptographic Chain verified: UNTAMPERED (Hash chain: VALID, Ed25519 signature: VALID)")

    # 12. Multi-Format Report Downloads
    html_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/report/html", headers=org_headers
    )
    assert html_resp.status_code == 200
    assert "<!DOCTYPE html>" in html_resp.text
    print(f"  [+] HTML Report downloaded ({len(html_resp.content):,} bytes)")

    pdf_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/report/pdf", headers=org_headers
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")
    print(f"  [+] Publication-grade PDF Report downloaded ({len(pdf_resp.content):,} bytes)")

    json_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/report/json", headers=org_headers
    )
    assert json_resp.status_code == 200
    assert "findings" in json_resp.json()
    print(f"  [+] Canonical JSON Report downloaded ({len(json_resp.content):,} bytes)")

    csv_resp = client.get(
        f"/api/v1/assessments/{assessment_id}/report/csv", headers=org_headers
    )
    assert csv_resp.status_code == 200
    assert "Finding ID" in csv_resp.text or "id" in csv_resp.text.lower()
    print(f"  [+] Formula-safe CSV Report downloaded ({len(csv_resp.content):,} bytes)")

    # 13. Static SPA Dashboard Serving
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert "LLMShield" in dash_resp.text
    print("  [+] Static SPA Dashboard /dashboard: 200 OK")

    print("\n[SUCCESS] All Live Docker End-to-End Workflows Passed with 100% Success!")
    return {
        "status": "SUCCESS",
        "assessment_id": assessment_id,
        "total_tests": completed_asm["total_tests"],
        "findings_count": len(findings),
        "risk_score": posture["overall_risk_score"],
        "risk_band": posture["risk_band"],
        "ledger_verified": (ledger_verif["status"] == "VALID"),
    }


if __name__ == "__main__":
    try:
        summary = run_e2e_verification()
        print(json.dumps(summary, indent=2))
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAILURE] Live E2E Verification failed: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)

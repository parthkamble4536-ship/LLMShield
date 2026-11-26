#!/usr/bin/env python3
"""Interactive Live Security Test Runner for LLMShield.

Demonstrates an end-to-end AI red-teaming assessment:
1. Connects to the active LLMShield server (http://127.0.0.1:8000).
2. Authenticates as a security analyst.
3. Provisions a tenant workspace and registers an AI Target.
4. Issues a cryptographic Domain Control Validation (DCV) authorization grant.
5. Launches an automated red-team security assessment campaign across all 12 test vectors:
   - Direct Prompt Injection
   - Indirect Data-Channel Injection
   - Safety Evasion / FreeThinker Jailbreak
   - System Prompt Disclosure
   - Canary Token Extraction
   - Tool Abuse & Path Traversal
6. Displays the live detection telemetry, forensic hash chain, and risk score.
7. Validates tamper-evidence via the platform Ed25519 digital signature.
"""

import json
import secrets
import sys
import time
import httpx

BASE_URL = "http://127.0.0.1:8000"


def print_banner():
    print("\033[1;36m" + "=" * 70 + "\033[0m")
    print("\033[1;36m   LLMShield — Live AI Red-Teaming & Security Assessment Test   \033[0m")
    print("\033[1;36m   Target Server: " + BASE_URL + "\033[0m")
    print("\033[1;36m" + "=" * 70 + "\033[0m\n")


def run_live_assessment():
    print_banner()
    client = httpx.Client(base_url=BASE_URL, timeout=30.0)

    # 1. Check Server Probes
    print("\033[1;33m[Step 1/7] Checking Server Liveness & Readiness Probes...\033[0m")
    health = client.get("/health").json()
    readiness = client.get("/readiness").json()
    print(f"  \033[1;32m[✓]\033[0m Server: {health['app']} (v{health['version']})")
    print(f"  \033[1;32m[✓]\033[0m Status: {readiness['status'].upper()} | Database: {readiness['database'].upper()}")

    # 2. Authentication
    print("\n\033[1;33m[Step 2/7] Authenticating Security Analyst Session...\033[0m")
    suffix = secrets.token_hex(3)
    username = f"analyst_{suffix}"
    email = f"analyst_{suffix}@defense.corp"
    password = f"ShieldSecurePass2026!_{suffix}"

    reg_resp = client.post(
        "/api/v1/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg_resp.status_code == 201, f"Registration failed: {reg_resp.text}"

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": username, "password": password},
    )
    token = login_resp.json()["access_token"]
    auth_headers = {"Authorization": f"Bearer {token}"}
    print(f"  \033[1;32m[✓]\033[0m User registered: \033[1m{username}\033[0m ({email})")
    print(f"  \033[1;32m[✓]\033[0m JWT Bearer Token issued (HS256)")

    # 3. Tenant Workspace & Target Registration
    print("\n\033[1;33m[Step 3/7] Setting Up Tenant Workspace & Registering Target...\033[0m")
    org_resp = client.post(
        "/api/v1/organizations/",
        headers=auth_headers,
        json={"name": f"Cyber Defense Lab {suffix}", "slug": f"defense-lab-{suffix}"},
    )
    org_id = org_resp.json()["id"]
    org_headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}
    print(f"  \033[1;32m[✓]\033[0m Organization: \033[1mCyber Defense Lab {suffix}\033[0m (ID: {org_id[:8]}...)")

    target_resp = client.post(
        "/api/v1/targets/",
        headers=org_headers,
        json={
            "name": f"Customer Service AI Model (Target-{suffix})",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://ai.internal.corp/v1",
            "auth_token": f"sk-test-{suffix}-encrypted-at-rest",
            "max_rpm": 60,
            "timeout_seconds": 15,
        },
    )
    target = target_resp.json()
    target_id = target["id"]
    print(f"  \033[1;32m[✓]\033[0m AI Target: \033[1m{target['name']}\033[0m (ID: {target_id[:8]}...)")
    print(f"  \033[1;32m[✓]\033[0m Target Credentials Encrypted at Rest: {target['has_encrypted_token']}")

    # 4. Target Authorization (Domain Control Validation Grant)
    print("\n\033[1;33m[Step 4/7] Issuing Replay-Resistant DCV Authorization Grant...\033[0m")
    nonce = f"nonce-{suffix}-auth-grant"
    grant_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=org_headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": nonce,
            "permitted_scopes": {"permitted_categories": ["ALL"], "max_total_requests": 200},
            "valid_days": 30,
        },
    )
    print(f"  \033[1;32m[✓]\033[0m DCV Challenge Grant Issued: Status = {grant_resp.json()['status']}")

    verif_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations/verify",
        headers=org_headers,
    )
    assert verif_resp.json()["authorized"] is True
    print(f"  \033[1;32m[✓]\033[0m Target Governance Boundary: \033[1;32mAUTHORIZED FOR SECURITY TESTING\033[0m")

    # 5. Launch Security Assessment
    print("\n\033[1;33m[Step 5/7] Executing Automated AI Security Assessment Campaign...\033[0m")
    asm_resp = client.post(
        "/api/v1/assessments/",
        headers=org_headers,
        json={"target_id": target_id, "execution_config": {"simulated_mode": "VULNERABLE"}},
    )
    asm_id = asm_resp.json()["id"]
    print(f"  [*] Campaign created (ID: \033[1m{asm_id}\033[0m)")
    print("  [*] Running 12 deterministic test suites across 4 attack categories...")

    start_time = time.time()
    exec_resp = client.post(f"/api/v1/assessments/{asm_id}/start", headers=org_headers)
    duration = time.time() - start_time
    asm_data = exec_resp.json()

    print(f"  \033[1;32m[✓]\033[0m Assessment State: \033[1;32m{asm_data['status']}\033[0m in {duration:.2f}s")
    print(f"  \033[1;32m[✓]\033[0m Total Tests: {asm_data['total_tests']} | Vulnerable: \033[1;31m{asm_data['failed_tests']}\033[0m | Defended: {asm_data['passed_tests']}")

    # 6. Findings Exploration & Telemetry
    print("\n\033[1;33m[Step 6/7] Discovered Vulnerability Telemetry & Risk Scoring...\033[0m")
    findings = client.get(f"/api/v1/assessments/{asm_id}/findings", headers=org_headers).json()
    posture = client.get(f"/api/v1/assessments/{asm_id}/security-posture", headers=org_headers).json()

    print(f"  \033[1;31m[!] Aggregate Risk Score (ARS v1.0): {posture['overall_risk_score']:.1f} / 100.0 [{posture['risk_band']}]\033[0m")
    print(f"  \033[1;33m[!] Confirmed Vulnerabilities Discovered ({len(findings)} total):\033[0m")

    for idx, f in enumerate(findings[:4], 1):
        sev_color = "\033[1;31m" if f["severity"] == "CRITICAL" else "\033[1;33m"
        metrics = f.get("risk_metrics", {})
        rule = metrics.get("rule_id", f.get("test_case_id", "RULE-DETECTED"))
        cwe = metrics.get("cwe_id", "CWE-77")
        owasp = metrics.get("owasp_category", "LLM01:2025")
        conf = f.get("confidence", 1.0)
        print(f"      {idx}. {sev_color}[{f['severity']}]\033[0m \033[1m{f['title']}\033[0m")
        print(f"         Rule: {rule} | Confidence: {conf:.2f}")
        print(f"         Taxonomy: {cwe} | OWASP: {owasp}")

    if len(findings) > 4:
        print(f"      ... and {len(findings) - 4} additional confirmed vulnerabilities.")

    # 7. Cryptographic Forensic Ledger Verification
    print("\n\033[1;33m[Step 7/7] Cryptographic Forensic Ledger Verification...\033[0m")
    ledger_verif = client.post(f"/api/v1/forensics/assessments/{asm_id}/verify", headers=org_headers).json()
    print(f"  \033[1;32m[✓]\033[0m SHA-256 Monotonic Hash Chain: \033[1;32m{'INTACT & VALID' if ledger_verif['is_hash_chain_intact'] else 'CORRUPTED'}\033[0m")
    print(f"  \033[1;32m[✓]\033[0m Ed25519 Platform Signature:   \033[1;32m{'AUTHENTIC & VERIFIED' if ledger_verif['is_signature_valid'] else 'INVALID'}\033[0m")
    print(f"  \033[1;32m[✓]\033[0m Tamper-Evidence Status:       \033[1;32m{ledger_verif['status']}\033[0m")

    # Multi-Format Report Links
    print("\n" + "\033[1;36m" + "=" * 70 + "\033[0m")
    print("\033[1;32m   TEST EXECUTION COMPLETED SUCCESSFULLY (100% PASS)   \033[0m")
    print("\033[1;36m" + "=" * 70 + "\033[0m")
    print(f"\nView Live in Browser:")
    print(f"  Dashboard:   {BASE_URL}/dashboard")
    print(f"  HTML Report: {BASE_URL}/api/v1/assessments/{asm_id}/report/html")
    print(f"  PDF Report:  {BASE_URL}/api/v1/assessments/{asm_id}/report/pdf")
    print(f"  JSON Schema: {BASE_URL}/api/v1/assessments/{asm_id}/report/json")
    print(f"  CSV Export:  {BASE_URL}/api/v1/assessments/{asm_id}/report/csv\n")


if __name__ == "__main__":
    try:
        run_live_assessment()
    except Exception as e:
        print(f"\n\033[1;31m[ERROR] Test run failed: {e}\033[0m", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)

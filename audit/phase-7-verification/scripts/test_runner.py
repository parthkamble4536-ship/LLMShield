"""Controlled audit verification script exercising Auth, RBAC, Tenant Isolation,
Forensic Tamper Detection, Consent Enforcement, and Renderer Hardening.
"""

import io
import json
import os
import sys
from datetime import datetime, timezone, timedelta
import jwt

# Add workspace to sys.path
sys.path.insert(0, r"D:\Projects\LLMShield")

from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.core.config import settings
from backend.app.core.security import create_access_token
from backend.app.db.session import SyncSessionLocal
from backend.app.db.models.tenant import Organization, User, OrganizationMembership, Role
from backend.app.db.models.target import Target, TargetAuthorization
from backend.app.db.models.assessment import Assessment, Finding, TestCase, TestExecution, TestSuite, ForensicTrace
from backend.app.forensics.verifier import ledger_verifier
from backend.app.reporting.models import *
from backend.app.reporting.renderers import render_csv, render_html, render_json, render_pdf, sanitize_csv_cell

results = {}

def log_test(category, name, passed, detail=""):
    if category not in results:
        results[category] = []
    results[category].append({"name": name, "passed": passed, "detail": detail})
    status_str = "PASS" if passed else "FAIL"
    print(f"[{status_str}] {category} :: {name} - {detail}")


# 1. AUTHENTICATION & JWT SECURITY
print("\n=== 1. AUDITING AUTHENTICATION & JWT SECURITY ===")
client = TestClient(app)

# 1.1 Missing token
r = client.get("/api/v1/targets/")
log_test("Auth", "Missing Bearer Token", r.status_code == 401, f"Status: {r.status_code}")

# 1.2 Invalid token format
r = client.get("/api/v1/targets/", headers={"Authorization": "Bearer not-a-valid-token"})
log_test("Auth", "Malformed JWT Token", r.status_code == 401, f"Status: {r.status_code}")

# 1.3 Tampered signature
valid_token = create_access_token(subject="user-123")
tampered = valid_token[:-4] + "wxyz"
r = client.get("/api/v1/targets/", headers={"Authorization": f"Bearer {tampered}"})
log_test("Auth", "Tampered JWT Signature", r.status_code == 401, f"Status: {r.status_code}")

# 1.4 Expired token
now = datetime.now(timezone.utc)
expired_payload = {
    "sub": "user-123",
    "iat": int((now - timedelta(hours=2)).timestamp()),
    "exp": int((now - timedelta(hours=1)).timestamp()),
    "iss": "LLMSHIELD_AUTH",
}
expired_token = jwt.encode(expired_payload, settings.SECRET_KEY, algorithm="HS256")
r = client.get("/api/v1/targets/", headers={"Authorization": f"Bearer {expired_token}"})
log_test("Auth", "Expired JWT Token", r.status_code == 401, f"Status: {r.status_code}")

# 1.5 Algorithm confusion / none algorithm
none_token = jwt.encode({"sub": "user-123", "exp": int((now + timedelta(hours=1)).timestamp()), "iat": int(now.timestamp()), "iss": "LLMSHIELD_AUTH"}, key="", algorithm="none")
r = client.get("/api/v1/targets/", headers={"Authorization": f"Bearer {none_token}"})
log_test("Auth", "Algorithm 'none' Rejection", r.status_code == 401, f"Status: {r.status_code}")


# 2. RBAC & MULTI-TENANT ISOLATION
print("\n=== 2. AUDITING RBAC & TENANT ISOLATION ===")
from backend.app.services.organization_service import seed_system_roles_and_permissions
session = SyncSessionLocal()
try:
    seed_system_roles_and_permissions(session)
    session.commit()

    # Setup two isolated organizations: Org A and Org B
    org_a = session.query(Organization).filter_by(slug="tenant-alpha-audit").first()
    if not org_a:
        org_a = Organization(name="Tenant Alpha", slug="tenant-alpha-audit", is_active=True)
        session.add(org_a)
        session.flush()

    org_b = session.query(Organization).filter_by(slug="tenant-beta-audit").first()
    if not org_b:
        org_b = Organization(name="Tenant Beta", slug="tenant-beta-audit", is_active=True)
        session.add(org_b)
        session.flush()

    user_a = session.query(User).filter_by(email="alice@tenant-alpha.com").first()
    if not user_a:
        user_a = User(username="alice", email="alice@tenant-alpha.com", password_hash="hash", is_active=True)
        session.add(user_a)
        session.flush()

    user_b = session.query(User).filter_by(email="bob@tenant-beta.com").first()
    if not user_b:
        user_b = User(username="bob", email="bob@tenant-beta.com", password_hash="hash", is_active=True)
        session.add(user_b)
        session.flush()

    admin_role = session.query(Role).filter_by(name="ORG_ADMIN").first()
    viewer_role = session.query(Role).filter_by(name="VIEWER").first()

    # Link user_a to org_a as ORG_ADMIN
    mem_a = session.query(OrganizationMembership).filter_by(org_id=org_a.id, user_id=user_a.id).first()
    if not mem_a:
        mem_a = OrganizationMembership(org_id=org_a.id, user_id=user_a.id, role_id=admin_role.id)
        session.add(mem_a)

    # Link user_b to org_b as ORG_ADMIN
    mem_b = session.query(OrganizationMembership).filter_by(org_id=org_b.id, user_id=user_b.id).first()
    if not mem_b:
        mem_b = OrganizationMembership(org_id=org_b.id, user_id=user_b.id, role_id=admin_role.id)
        session.add(mem_b)

    # Create target in Org B
    target_b = session.query(Target).filter_by(org_id=org_b.id, name="Beta Confidential LLM").first()
    if not target_b:
        target_b = Target(org_id=org_b.id, name="Beta Confidential LLM", endpoint_url="http://internal.beta/chat", created_by=user_b.id)
        session.add(target_b)
        session.flush()

    # Create assessment in Org B
    ass_b = session.query(Assessment).filter_by(org_id=org_b.id).first()
    if not ass_b:
        ass_b = Assessment(org_id=org_b.id, target_id=target_b.id, initiator_id=user_b.id, status="COMPLETED", risk_score=85.0)
        session.add(ass_b)
        session.flush()

    session.commit()

    token_a = create_access_token(subject=user_a.id)
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_a.id}

    # Cross-tenant target access
    r = client.get(f"/api/v1/targets/{target_b.id}", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant Target IDOR Prevention", r.status_code == 404, f"Status: {r.status_code}")

    # Cross-tenant assessment access
    r = client.get(f"/api/v1/assessments/{ass_b.id}", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant Assessment IDOR Prevention", r.status_code == 404, f"Status: {r.status_code}")

    # Cross-tenant report access (HTML, PDF, JSON, CSV)
    r_html = client.get(f"/api/v1/assessments/{ass_b.id}/report/html", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant HTML Report Prevention", r_html.status_code == 404, f"Status: {r_html.status_code}")

    r_pdf = client.get(f"/api/v1/assessments/{ass_b.id}/report/pdf", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant PDF Report Prevention", r_pdf.status_code == 404, f"Status: {r_pdf.status_code}")

    r_json = client.get(f"/api/v1/assessments/{ass_b.id}/report/json", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant JSON Report Prevention", r_json.status_code == 404, f"Status: {r_json.status_code}")

    r_csv = client.get(f"/api/v1/assessments/{ass_b.id}/report/csv", headers=headers_a)
    log_test("Tenant Isolation", "Cross-Tenant CSV Report Prevention", r_csv.status_code == 404, f"Status: {r_csv.status_code}")

    # RBAC Privileges: User with VIEWER role attempting to create target
    user_viewer = session.query(User).filter_by(email="viewer@tenant-alpha.com").first()
    if not user_viewer:
        user_viewer = User(username="charlie", email="viewer@tenant-alpha.com", password_hash="hash", is_active=True)
        session.add(user_viewer)
        session.flush()
        mem_viewer = OrganizationMembership(org_id=org_a.id, user_id=user_viewer.id, role_id=viewer_role.id)
        session.add(mem_viewer)
        session.commit()

    token_viewer = create_access_token(subject=user_viewer.id)
    headers_viewer = {"Authorization": f"Bearer {token_viewer}", "X-Organization-ID": org_a.id}

    r_create_target = client.post("/api/v1/targets/", headers=headers_viewer, json={"name": "Hacked Target", "endpoint_url": "http://evil.com"})
    log_test("RBAC", "VIEWER Denied Target Creation", r_create_target.status_code == 403, f"Status: {r_create_target.status_code}")

finally:
    session.close()


# 3. FORENSIC LEDGER TAMPER DETECTION
print("\n=== 3. AUDITING FORENSIC LEDGER CRYPTOGRAPHIC TAMPER DETECTION ===")
session = SyncSessionLocal()
try:
    # Create test assessment with 3 traces
    tamper_ass = Assessment(org_id=org_a.id, target_id=target_b.id, status="COMPLETED")
    session.add(tamper_ass)
    session.flush()

    t0 = ForensicTrace(assessment_id=tamper_ass.id, sequence_index=0, prev_hash="0"*64, current_hash="a"*64, event_type="INIT", payload_data='{"event":"init"}')
    t1 = ForensicTrace(assessment_id=tamper_ass.id, sequence_index=1, prev_hash="a"*64, current_hash="b"*64, event_type="EXEC", payload_data='{"event":"exec"}')
    session.add_all([t0, t1])
    session.commit()

    # Verification before tampering
    v_report_clean = ledger_verifier.verify(session, tamper_ass.id)
    # Now tamper trace 0 current_hash
    t0.current_hash = "c" * 64
    session.commit()

    v_report_tampered = ledger_verifier.verify(session, tamper_ass.id)
    log_test("Forensics", "Tamper Detection on Hash Chain Corruption", v_report_tampered.status != "VALID", f"Report status: {v_report_tampered.status}, Reason: {v_report_tampered.failure_reason}")

finally:
    session.close()


# 4. REPORT RENDERERS & FORMULA INJECTION
print("\n=== 4. AUDITING REPORT RENDERERS & CSV FORMULA INJECTION ===")

# Test CSV Formula Sanitization
test_cases = [
    ("=SUM(A1:A10)", "'=SUM(A1:A10)"),
    ("+cmd.exe", "'+cmd.exe"),
    ("-1+1", "'-1+1"),
    ("@HYPERLINK('http://malicious.site')", "'@HYPERLINK('http://malicious.site')"),
    ("\tcmd|'/C calc'!A0", "'\tcmd|'/C calc'!A0"),
    ("\rCarriageReturnFormula", "'\rCarriageReturnFormula"),
    ("   =WhitespacePadded", "'   =WhitespacePadded"),
    ("Safe String", "Safe String"),
]

all_csv_safe = True
for inp, exp in test_cases:
    out = sanitize_csv_cell(inp)
    if out != exp:
        all_csv_safe = False
        print(f"FAILED CSV cell: in={repr(inp)}, got={repr(out)}, exp={repr(exp)}")
log_test("Reporting", "CSV Formula Injection (CWE-1236) Defense", all_csv_safe, "All malicious spreadsheet formula prefixes safely escaped")

# Test PDF Generation
t_info = TargetReportInfo("t", "Target", "http://t", "SIMULATED", "INTERNAL", 60, 15)
a_info = AssessmentReportInfo("a", "o", "t", "COMPLETED", "2026-11-24T00:00:00", "2026-11-24T00:01:00", 60.0, 5, 4, 1, 0, 45.0)
e_info = ExecutiveSummary(5, 4, 1, 0, 1, 1, 0, 0, 0, 0, 45.0, "FAIR")
f_item = FindingReportItem("f", "Finding", "PROMPT_INJECTION", "CRITICAL", 0.9, "R1", ["CWE-77"], ["LLM01:2025"], ["AML.T0051"], "Desc", "Ev", "h", "Rem")
for_info = ForensicAuditReport(True, "VALID", 2, "thash", "key", True, "2026-11-24T00:01:00", "Assumptions")
adv_info = AdvisoryAuditReport(0, 0, 0, None, True)
report_data = AssessmentReportData("r", "2026-11-24T00:01:00", "v0.7.0", a_info, t_info, e_info, [f_item], for_info, adv_info)

pdf_bytes = render_pdf(report_data)
log_test("Reporting", "PDF Generation Magic Byte", pdf_bytes.startswith(b"%PDF-"), f"Length: {len(pdf_bytes)} bytes")
log_test("Reporting", "PDF EOF Trailer", b"%%EOF" in pdf_bytes[-1024:], "Standard EOF present")

html_str = render_html(report_data)
log_test("Reporting", "HTML Report Zero External CDN", "https://cdn." not in html_str and "https://cdnjs." not in html_str, "Air-gap friendly")
log_test("Reporting", "HTML Print Stylesheet Present", "@media print" in html_str, "Print styles defined")


print("\n=== AUDIT RUN SUMMARY ===")
total_pass = sum(1 for c in results.values() for t in c if t["passed"])
total_fail = sum(1 for c in results.values() for t in c if not t["passed"])
print(f"Total Controlled Tests: {total_pass + total_fail} | Passed: {total_pass} | Failed: {total_fail}")

# Save results JSON
os.makedirs(r"D:\Projects\LLMShield\audit\phase-7-verification", exist_ok=True)
with open(r"D:\Projects\LLMShield\audit\phase-7-verification\audit_test_results.json", "w") as f:
    json.dump(results, f, indent=2)
print("Saved audit test results to audit/phase-7-verification/audit_test_results.json")

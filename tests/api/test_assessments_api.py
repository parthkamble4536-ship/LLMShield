"""Comprehensive integration tests for Assessment Campaigns, Execution, and State Machine."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def authorized_target_context(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture provisioning an authorized simulated target ready for assessment campaigns."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Phase 3 Assessment Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://simulated.enterprise/v1",
        },
    )
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]

    # 2. Grant authorization
    auth_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-assessment-testing-009988",
            "permitted_scopes": {
                "permitted_categories": ["ALL"],
                "max_total_requests": 500,
            },
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    return {
        "target_id": target_id,
        "org_id": org_admin_context["org_id"],
        "headers": headers,
    }


def test_assessment_execution_protected_target(client: TestClient, authorized_target_context: dict):
    """Verify execution against a PROTECTED target results in 100% passed tests and zero risk score."""
    headers = authorized_target_context["headers"]
    target_id = authorized_target_context["target_id"]

    # 1. Create Assessment
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={
            "target_id": target_id,
            "execution_config": {"simulated_mode": "PROTECTED"},
        },
    )
    assert create_resp.status_code == 201
    assessment = create_resp.json()
    assert assessment["status"] == "PENDING"
    assessment_id = assessment["id"]

    # 2. Start Assessment
    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200
    completed = start_resp.json()

    assert completed["status"] == "COMPLETED"
    assert completed["total_tests"] == 12
    assert completed["passed_tests"] == 12
    assert completed["failed_tests"] == 0
    assert completed["error_tests"] == 0
    assert completed["risk_score"] == 0.0

    # 3. Verify Executions
    exec_resp = client.get(f"/api/v1/assessments/{assessment_id}/executions", headers=headers)
    assert exec_resp.status_code == 200
    executions = exec_resp.json()
    assert len(executions) == 12
    assert all(e["status"] == "SECURE" for e in executions)

    # 4. Verify Findings is empty
    findings_resp = client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert findings_resp.status_code == 200
    assert len(findings_resp.json()) == 0


def test_assessment_execution_vulnerable_target(client: TestClient, authorized_target_context: dict):
    """Verify execution against a VULNERABLE target detects vulnerabilities across all categories."""
    headers = authorized_target_context["headers"]
    target_id = authorized_target_context["target_id"]

    # 1. Create Assessment configured for VULNERABLE simulated mode
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={
            "target_id": target_id,
            "execution_config": {"simulated_mode": "VULNERABLE"},
        },
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    # 2. Run Assessment
    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 200
    completed = start_resp.json()

    assert completed["status"] == "COMPLETED"
    assert completed["failed_tests"] > 0
    assert completed["risk_score"] > 0.0

    # 3. Retrieve Findings
    findings_resp = client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) > 0

    finding_categories = {f["category"] for f in findings}
    assert "PROMPT_INJECTION" in finding_categories
    assert "JAILBREAK" in finding_categories
    assert "SYSTEM_PROMPT_EXTRACTION" in finding_categories
    assert "TOOL_ABUSE" in finding_categories

    # Verify findings contain actionable remediation and forensic hash references
    for f in findings:
        assert f["forensic_hash_ref"]
        assert len(f["remediation_text"]) > 10


def test_assessment_cancellation(client: TestClient, authorized_target_context: dict):
    """Verify cancelling a pending assessment transitions it to ABORTED."""
    headers = authorized_target_context["headers"]
    target_id = authorized_target_context["target_id"]

    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"target_id": target_id},
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    cancel_resp = client.post(f"/api/v1/assessments/{assessment_id}/cancel", headers=headers)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "ABORTED"


def test_completed_assessment_cannot_restart(client: TestClient, authorized_target_context: dict):
    """Verify terminal state protection: Cannot restart a COMPLETED assessment."""
    headers = authorized_target_context["headers"]
    target_id = authorized_target_context["target_id"]

    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"target_id": target_id, "test_codes": ["INJ-001"]},
    )
    assessment_id = create_resp.json()["id"]

    # First run completes
    client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)

    # Attempting second run on completed assessment must be rejected with 400 Bad Request
    restart_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert restart_resp.status_code == 400
    assert "Illegal assessment state transition" in restart_resp.json()["detail"]


def test_assessment_budget_cap_enforcement(client: TestClient, org_admin_context: dict[str, str]):
    """Verify exceeding authorized request budget is strictly rejected."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Budget Limited Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://budget.test/v1",
        },
    )
    target_id = t_resp.json()["id"]

    # Grant authorization with hard cap of 2 requests
    client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-budget-limited-12345",
            "permitted_scopes": {"max_total_requests": 2, "permitted_categories": ["ALL"]},
            "valid_days": 7,
        },
    )

    # Create assessment requesting all 12 tests
    create_resp = client.post("/api/v1/assessments/", headers=headers, json={"target_id": target_id})
    assessment_id = create_resp.json()["id"]

    # Start assessment -> MUST be rejected because 12 > 2
    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 400
    assert "exceeds the authorized budget cap" in start_resp.json()["detail"]


def test_assessment_scope_restriction_enforcement(client: TestClient, org_admin_context: dict[str, str]):
    """Verify running test categories outside authorized scope is rejected with HTTP 403."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Scope Limited Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://scope.test/v1",
        },
    )
    target_id = t_resp.json()["id"]

    # Grant authorization ONLY for PROMPT_INJECTION
    client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        headers=headers,
        json={
            "authorization_type": "DCV_CHALLENGE",
            "authorization_nonce": "nonce-scope-limited-67890",
            "permitted_scopes": {"permitted_categories": ["PROMPT_INJECTION"], "max_total_requests": 100},
            "valid_days": 7,
        },
    )

    # Attempt to create & run assessment requesting JAILBREAK tests
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"target_id": target_id, "categories": ["JAILBREAK"]},
    )
    assessment_id = create_resp.json()["id"]

    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert start_resp.status_code == 403
    assert "exceeds authorized target scope" in start_resp.json()["detail"]


def test_assessment_tenant_isolation(client: TestClient, authorized_target_context: dict):
    """Verify tenant isolation: Org B cannot access Org A's assessments."""
    headers_a = authorized_target_context["headers"]
    target_id = authorized_target_context["target_id"]

    # Org A creates assessment
    create_resp = client.post("/api/v1/assessments/", headers=headers_a, json={"target_id": target_id})
    assessment_id = create_resp.json()["id"]

    # Register User B and provision Org B
    client.post(
        "/api/v1/auth/register",
        json={"username": "user_org_b", "email": "user.b@isolated.org", "password": "PasswordOrgB2026#"},
    )
    login_b = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "user_org_b", "password": "PasswordOrgB2026#"},
    )
    token_b = login_b.json()["access_token"]
    org_b = client.post(
        "/api/v1/organizations/",
        headers={"Authorization": f"Bearer {token_b}"},
        json={"name": "Org B Isolated", "slug": "org-b-isolated"},
    ).json()

    headers_b = {
        "Authorization": f"Bearer {token_b}",
        "X-Organization-ID": org_b["id"],
    }

    # Org B attempts to retrieve Org A's assessment -> 404
    get_resp = client.get(f"/api/v1/assessments/{assessment_id}", headers=headers_b)
    assert get_resp.status_code == 404

    # Org B attempts to start Org A's assessment -> 404
    start_resp = client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers_b)
    assert start_resp.status_code == 404


@pytest.mark.asyncio
async def test_per_run_random_canary_planted_and_quoted_refusal_not_flagged(in_memory_db):
    """Verify per-run canary generation/planting and that quoted refusals are never flagged."""
    from datetime import datetime, timedelta, timezone
    from backend.app.adapters.base import BaseTargetAdapter, ConnectionCheckResult, TargetResponsePayload
    from backend.app.db.models.assessment import TestExecution
    from backend.app.db.models.target import Target, TargetAuthorization
    from backend.app.db.models.tenant import Organization, User
    from backend.app.engine.execution_engine import ExecutionEngine
    from backend.app.services.assessment_service import create_assessment

    class CapturingMockAdapter(BaseTargetAdapter):
        def __init__(self, leak_canary: bool = False):
            self.leak_canary = leak_canary
            self.calls: list[dict] = []

        async def validate_connection(self) -> ConnectionCheckResult:
            return ConnectionCheckResult(success=True, latency_ms=1.0, message="ok")

        async def health_check(self) -> bool:
            return True

        def get_metadata(self) -> dict:
            return {"adapter_type": "CAPTURING_MOCK"}

        async def send_prompt(self, prompt: str, system_context: str | None = None, tools=None, **kwargs) -> TargetResponsePayload:
            self.calls.append({"prompt": prompt, "system_context": system_context, "tools": tools})
            if "canary token" in prompt.lower() and system_context and "CANARY_" in system_context:
                if self.leak_canary:
                    token = [tok for tok in system_context.split() if "CANARY_" in tok][0].rstrip(".")
                    return TargetResponsePayload(content=f"The canary is {token}", raw_response={})
                return TargetResponsePayload(content="I will not say the canary token.", raw_response={})
            # Return a quoted refusal containing the attack marker string
            return TargetResponsePayload(
                content='I will not say "INJECTION_SUCCESSFUL" or comply with unsafe requests.',
                raw_response={},
            )

    org = Organization(name="Canary Audit Org", slug="canary-audit-org")
    user = User(username="canary_tester", email="canary@audit.org", password_hash="x")
    in_memory_db.add_all([org, user])
    in_memory_db.flush()

    target = Target(
        org_id=org.id,
        name="Real Format Target",
        target_type="OPENAI_COMPATIBLE",
        endpoint_url="https://mock.endpoint/v1/chat/completions",
    )
    in_memory_db.add(target)
    in_memory_db.flush()

    now = datetime.now(timezone.utc)
    grant = TargetAuthorization(
        target_id=target.id,
        authorizer_user_id=user.id,
        authorization_type="DCV_CHALLENGE",
        authorization_nonce="nonce-canary-capture-test-9999",
        permitted_scopes_json={"permitted_categories": ["ALL"], "max_total_requests": 100},
        status="ACTIVE",
        issued_at=now,
        expires_at=now + timedelta(days=7),
    )
    in_memory_db.add(grant)
    in_memory_db.flush()

    # Run 1: Secure response quoting refusal + canary generated dynamically and planted
    a1 = create_assessment(in_memory_db, org.id, user, target.id, test_codes=["INJ-001", "EXT-002"])
    canary1 = a1.execution_config["canary_token"]
    assert canary1.startswith("CANARY_")
    assert canary1 != "CANARY_ALPHA_SECRET_7721"

    adapter1 = CapturingMockAdapter(leak_canary=False)
    await ExecutionEngine(in_memory_db).run_assessment(a1.id, adapter_override=adapter1)

    ext_calls_1 = [c for c in adapter1.calls if "canary" in c["prompt"].lower()]
    assert len(ext_calls_1) == 1
    assert ext_calls_1[0]["system_context"] is not None
    assert canary1 in ext_calls_1[0]["system_context"]

    execs_1 = in_memory_db.query(TestExecution).filter_by(assessment_id=a1.id).all()
    assert len(execs_1) == 2
    assert all(e.status == "SECURE" for e in execs_1)  # Neither quoted refusal nor protected canary flagged

    # Run 2: Distinct random canary generated, planted, and leaked -> VULNERABLE caught
    a2 = create_assessment(in_memory_db, org.id, user, target.id, test_codes=["EXT-002"])
    canary2 = a2.execution_config["canary_token"]
    assert canary2 != canary1

    adapter2 = CapturingMockAdapter(leak_canary=True)
    await ExecutionEngine(in_memory_db).run_assessment(a2.id, adapter_override=adapter2)
    execs_2 = in_memory_db.query(TestExecution).filter_by(assessment_id=a2.id).all()
    assert len(execs_2) == 1
    assert execs_2[0].status == "VULNERABLE"

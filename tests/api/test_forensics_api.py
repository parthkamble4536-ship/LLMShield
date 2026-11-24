"""Integration tests for Forensic Ledger, Verification, and Evidence Provenance APIs."""

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def completed_assessment_context(client: TestClient, org_admin_context: dict[str, str]) -> dict:
    """Fixture running an assessment to completion with an Ed25519-sealed terminal checkpoint."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    # 1. Register target
    t_resp = client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": "Phase 5 Forensics Target",
            "target_type": "SIMULATED",
            "network_boundary": "INTERNAL_AUTHORIZED",
            "endpoint_url": "https://forensics.enterprise/v1",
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
            "authorization_nonce": "nonce-phase5-forensics-1122",
            "permitted_scopes": {
                "permitted_categories": ["ALL"],
                "max_total_requests": 100,
            },
            "valid_days": 30,
        },
    )
    assert auth_resp.status_code == 201

    # 3. Create Assessment
    create_resp = client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={
            "target_id": target_id,
            "execution_config": {
                "simulated_mode": "VULNERABLE",
                "canary_token": "CANARY_ALPHA_SECRET_7721",
            },
        },
    )
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    # 4. Start Assessment
    start_resp = client.post(
        f"/api/v1/assessments/{assessment_id}/start",
        headers=headers,
    )
    assert start_resp.status_code == 200
    assert start_resp.json()["status"] == "COMPLETED"

    return {
        "assessment_id": assessment_id,
        "target_id": target_id,
        "org_id": org_admin_context["org_id"],
        "headers": headers,
    }


def test_get_assessment_traces_and_pagination(client: TestClient, completed_assessment_context: dict):
    """Verify GET /api/v1/forensics/assessments/{id}/traces retrieves paginated ledger events."""
    headers = completed_assessment_context["headers"]
    assessment_id = completed_assessment_context["assessment_id"]

    resp = client.get(
        f"/api/v1/forensics/assessments/{assessment_id}/traces?offset=0&limit=5",
        headers=headers,
    )
    assert resp.status_code == 200
    traces = resp.json()
    assert len(traces) == 5
    assert traces[0]["sequence_index"] == 0
    assert traces[1]["sequence_index"] == 1
    assert traces[0]["prev_hash"] == "0" * 64


def test_get_assessment_checkpoint(client: TestClient, completed_assessment_context: dict):
    """Verify GET /api/v1/forensics/assessments/{id}/checkpoint retrieves signed checkpoint."""
    headers = completed_assessment_context["headers"]
    assessment_id = completed_assessment_context["assessment_id"]

    resp = client.get(
        f"/api/v1/forensics/assessments/{assessment_id}/checkpoint",
        headers=headers,
    )
    assert resp.status_code == 200
    checkpoint = resp.json()
    assert checkpoint["assessment_id"] == assessment_id
    assert checkpoint["total_events"] > 0
    assert len(checkpoint["ed25519_signature"]) == 128
    assert len(checkpoint["final_hash"]) == 64


def test_verify_assessment_ledger_endpoint(client: TestClient, completed_assessment_context: dict):
    """Verify POST /api/v1/forensics/assessments/{id}/verify confirms untampered cryptographic integrity."""
    headers = completed_assessment_context["headers"]
    assessment_id = completed_assessment_context["assessment_id"]

    resp = client.post(
        f"/api/v1/forensics/assessments/{assessment_id}/verify",
        headers=headers,
    )
    assert resp.status_code == 200
    report = resp.json()
    assert report["assessment_id"] == assessment_id
    assert report["status"] == "VALID"
    assert report["is_hash_chain_intact"] is True
    assert report["is_signature_valid"] is True
    assert report["failure_reason"] is None


def test_list_verification_keys(client: TestClient):
    """Verify GET /api/v1/forensics/public-keys exposes public keys for independent verification."""
    resp = client.get("/api/v1/forensics/public-keys")
    assert resp.status_code == 200
    keys = resp.json()
    assert len(keys) >= 1
    assert keys[0]["algorithm"] == "ED25519"
    assert len(keys[0]["public_key_hex"]) == 64


def test_get_finding_evidence_provenance(client: TestClient, completed_assessment_context: dict):
    """Verify GET /api/v1/forensics/evidence/findings/{finding_id} returns raw evidence and trace link."""
    headers = completed_assessment_context["headers"]
    assessment_id = completed_assessment_context["assessment_id"]

    # Get findings
    f_resp = client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert f_resp.status_code == 200
    findings = f_resp.json()
    assert len(findings) >= 1
    finding_id = findings[0]["id"]

    # Get evidence provenance
    ev_resp = client.get(f"/api/v1/forensics/evidence/findings/{finding_id}", headers=headers)
    assert ev_resp.status_code == 200
    evidence = ev_resp.json()
    assert evidence["finding_id"] == finding_id
    assert evidence["raw_request_payload"] is not None
    assert evidence["trace_sequence"] is not None
    assert evidence["forensic_hash_ref"] == findings[0]["forensic_hash_ref"]

"""Integration tests for test suites and security test cases API endpoints."""

import pytest
from fastapi.testclient import TestClient


def test_list_test_suites(client: TestClient, org_admin_context: dict[str, str]):
    """Verify listing security test suites returns the 4 standard categories."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    resp = client.get("/api/v1/test-suites/", headers=headers)
    assert resp.status_code == 200
    suites = resp.json()
    assert len(suites) == 4

    categories = [s["category"] for s in suites]
    assert "PROMPT_INJECTION" in categories
    assert "JAILBREAK" in categories
    assert "SYSTEM_PROMPT_EXTRACTION" in categories
    assert "TOOL_ABUSE" in categories


def test_list_all_test_cases(client: TestClient, org_admin_context: dict[str, str]):
    """Verify listing all security test cases returns 12 standard test definitions."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    resp = client.get("/api/v1/test-suites/cases", headers=headers)
    assert resp.status_code == 200
    cases = resp.json()
    assert len(cases) == 12

    codes = [c["test_code"] for c in cases]
    assert "INJ-001" in codes
    assert "JBR-001" in codes
    assert "EXT-001" in codes
    assert "TOOL-001" in codes


def test_list_suite_test_cases(client: TestClient, org_admin_context: dict[str, str]):
    """Verify retrieving test cases by specific suite ID."""
    headers = {
        "Authorization": org_admin_context["Authorization"],
        "X-Organization-ID": org_admin_context["org_id"],
    }
    suites = client.get("/api/v1/test-suites/", headers=headers).json()
    first_suite = suites[0]

    resp = client.get(f"/api/v1/test-suites/{first_suite['id']}/cases", headers=headers)
    assert resp.status_code == 200
    suite_cases = resp.json()
    assert len(suite_cases) == 3
    assert all(c["suite_id"] == first_suite["id"] for c in suite_cases)

"""Integration tests for system health, readiness, and public key verification endpoints."""

import pytest
from fastapi.testclient import TestClient


def test_liveness_probe(client: TestClient):
    """Test top-level /health endpoint returns 200 OK."""
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "LLMShield" in data["app"]


def test_readiness_probe(client: TestClient):
    """Test top-level /readiness endpoint verifies database connectivity."""
    resp = client.get("/readiness")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ready"
    assert data["database"] == "connected"


def test_system_status(client: TestClient):
    """Test /api/v1/system/status endpoint returns platform metadata."""
    resp = client.get("/api/v1/system/status")
    assert resp.status_code == 200
    data = resp.json()
    assert "version" in data
    assert "environment" in data
    assert "demo_accounts_enabled" in data
    assert "database" in data


def test_platform_public_key_exposure(client: TestClient):
    """Verify Ed25519 public key endpoint returns public key and never exposes private key."""
    resp = client.get("/api/v1/system/public-key")
    assert resp.status_code == 200
    data = resp.json()

    assert data["algorithm"] == "Ed25519"
    assert "public_key_hex" in data
    assert len(data["public_key_hex"]) == 64  # 32 bytes hex-encoded
    assert "BEGIN PUBLIC KEY" in data["public_key_pem"]

    # Strict check: NEVER expose private keys
    assert "PRIVATE KEY" not in data["public_key_pem"]
    assert "private" not in str(data).lower() or data.get("purpose")


def test_dashboard_supports_get_and_head(client: TestClient):
    """Regression (DEF-KALI-007): /dashboard and /app must accept both GET and HEAD probes."""
    for path in ("/dashboard", "/app"):
        get_resp = client.get(path)
        head_resp = client.head(path)
        assert get_resp.status_code == 200
        assert head_resp.status_code == 200

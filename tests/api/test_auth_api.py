"""Integration tests for authentication API endpoints."""

import pytest
from fastapi.testclient import TestClient


def test_user_registration_success(client: TestClient):
    """Test successful user registration with valid credentials."""
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "new_auditor",
            "email": "auditor@enterprise.com",
            "password": "StrongPassword123#",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["username"] == "new_auditor"
    assert data["email"] == "auditor@enterprise.com"
    assert data["is_active"] is True
    assert "id" in data
    # Password hash must never be returned
    assert "password" not in data
    assert "password_hash" not in data


def test_duplicate_username_rejected(client: TestClient):
    """Test registering duplicate username is rejected with HTTP 400."""
    payload = {
        "username": "dup_user",
        "email": "user1@enterprise.com",
        "password": "StrongPassword123#",
    }
    resp1 = client.post("/api/v1/auth/register", json=payload)
    assert resp1.status_code == 201

    payload2 = {
        "username": "dup_user",
        "email": "user2@enterprise.com",
        "password": "StrongPassword123#",
    }
    resp2 = client.post("/api/v1/auth/register", json=payload2)
    assert resp2.status_code == 400
    assert "Username is already taken" in resp2.json()["detail"]


def test_duplicate_email_rejected(client: TestClient):
    """Test registering duplicate email is rejected with HTTP 400."""
    payload1 = {
        "username": "email_user_1",
        "email": "same_email@enterprise.com",
        "password": "StrongPassword123#",
    }
    client.post("/api/v1/auth/register", json=payload1)

    payload2 = {
        "username": "email_user_2",
        "email": "same_email@enterprise.com",
        "password": "StrongPassword123#",
    }
    resp = client.post("/api/v1/auth/register", json=payload2)
    assert resp.status_code == 400
    assert "Email is already registered" in resp.json()["detail"]


def test_short_password_rejected(client: TestClient):
    """Test validation rejection for password under 8 characters."""
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "shortpass_user",
            "email": "short@enterprise.com",
            "password": "short",
        },
    )
    assert resp.status_code == 422


def test_login_success(client: TestClient, registered_user: dict[str, str]):
    """Test user login returns valid JWT access token."""
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username_or_email": registered_user["username"],
            "password": registered_user["password"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["expires_in"] > 0


def test_login_invalid_password(client: TestClient, registered_user: dict[str, str]):
    """Test login with incorrect password returns HTTP 400."""
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username_or_email": registered_user["username"],
            "password": "WrongPassword999!",
        },
    )
    assert resp.status_code == 400
    assert "Invalid username or password" in resp.json()["detail"]


def test_get_current_user_profile(
    client: TestClient,
    registered_user: dict[str, str],
    auth_headers: dict[str, str],
):
    """Test GET /api/v1/auth/me returns profile for authenticated user."""
    resp = client.get("/api/v1/auth/me", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == registered_user["username"]
    assert data["email"] == registered_user["email"]


def test_get_current_user_unauthorized(client: TestClient):
    """Test GET /api/v1/auth/me without token returns HTTP 401."""
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401


def test_query_parameter_token_rejected(
    client: TestClient,
    auth_headers: dict[str, str],
):
    """Security regression (CWE-598): Bearer JWTs in query parameters must be rejected."""
    raw_token = auth_headers["Authorization"].split(" ", 1)[1]
    resp = client.get(f"/api/v1/auth/me?token={raw_token}")
    assert resp.status_code == 401

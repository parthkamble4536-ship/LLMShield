"""Pytest fixtures for Phase 2 API and integration tests."""

import pytest
from typing import Generator
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.deps import get_db
from backend.app.db.session import Base
from backend.app.main import app
from backend.app.services.organization_service import (
    create_organization,
    seed_system_roles_and_permissions,
)
from backend.app.services.auth_service import register_user


@pytest.fixture(scope="session")
def test_engine():
    """Create a single shared in-memory SQLite database engine for API tests."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return engine


@pytest.fixture
def db_session(test_engine) -> Generator[Session, None, None]:
    """Provide a transactional database session rolled back after each test."""
    connection = test_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, expire_on_commit=False)

    # Seed system roles
    seed_system_roles_and_permissions(session)
    session.commit()

    try:
        yield session
    finally:
        session.close()
        if transaction.is_active:
            transaction.rollback()
        connection.close()


@pytest.fixture
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """TestClient with get_db dependency overridden to the test session."""
    def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def registered_user(db_session: Session) -> dict[str, str]:
    """Register a baseline test user and return credentials."""
    user = register_user(
        session=db_session,
        username="sec_tester",
        email="tester@llmshield.security",
        password="SuperSecurePassword123!",
    )
    db_session.commit()
    return {
        "id": user.id,
        "username": "sec_tester",
        "email": "tester@llmshield.security",
        "password": "SuperSecurePassword123!",
    }


@pytest.fixture
def auth_headers(client: TestClient, registered_user: dict[str, str]) -> dict[str, str]:
    """Log in and return Authorization header with Bearer JWT."""
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username_or_email": registered_user["username"],
            "password": registered_user["password"],
        },
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def org_admin_context(
    client: TestClient,
    db_session: Session,
    registered_user: dict[str, str],
    auth_headers: dict[str, str],
) -> dict[str, str]:
    """Create an organization and return headers including X-Organization-ID."""
    resp = client.post(
        "/api/v1/organizations/",
        headers=auth_headers,
        json={"name": "Cyber Defense Corp", "slug": "cyber-defense-corp"},
    )
    assert resp.status_code == 201, f"Org creation failed: {resp.text}"
    org_data = resp.json()
    org_id = org_data["id"]

    return {
        "org_id": org_id,
        "org_name": org_data["name"],
        "user_id": registered_user["id"],
        "Authorization": auth_headers["Authorization"],
        "X-Organization-ID": org_id,
    }

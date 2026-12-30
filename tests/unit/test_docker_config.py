"""Static validation tests for Dockerfile, compose.yaml, and container hardening controls."""

from pathlib import Path
import pytest
import yaml


@pytest.fixture
def repo_root() -> Path:
    """Return repository root directory."""
    return Path(__file__).resolve().parent.parent.parent


def test_dockerfile_security_controls(repo_root: Path):
    """Verify Dockerfile adheres to container hardening guidelines."""
    df_path = repo_root / "Dockerfile"
    assert df_path.exists(), "Dockerfile must exist at repository root."

    content = df_path.read_text(encoding="utf-8")

    # 1. Multi-stage build
    assert "AS builder" in content
    assert "AS runtime" in content

    # 2. Non-root user
    assert "useradd" in content
    assert "USER 10001:10001" in content or "USER llmshield" in content

    # 3. Pinned Python version
    assert "python:3.13-slim" in content

    # 4. Healthcheck defined
    assert "HEALTHCHECK" in content

    # 5. Entrypoint defined
    assert "ENTRYPOINT" in content


def test_compose_yaml_orchestration(repo_root: Path):
    """Verify compose.yaml adheres to container orchestration and network security requirements."""
    compose_path = repo_root / "compose.yaml"
    assert compose_path.exists(), "compose.yaml must exist at repository root."

    content = compose_path.read_text(encoding="utf-8")
    data = yaml.safe_load(content)

    services = data.get("services", {})
    assert "llmshield-api" in services
    assert "llmshield-db" in services
    assert "llmshield-redis" in services

    api_svc = services["llmshield-api"]
    db_svc = services["llmshield-db"]

    # 1. Read-only root filesystem
    assert api_svc.get("read_only") is True

    # 2. Cap drop ALL
    assert "ALL" in api_svc.get("cap_drop", [])

    # 3. Security opt no-new-privileges
    assert any("no-new-privileges" in opt for opt in api_svc.get("security_opt", []))

    # 4. Resource limits defined
    assert "deploy" in api_svc and "resources" in api_svc["deploy"]
    assert "limits" in api_svc["deploy"]["resources"]

    # 5. Network segmentation: internal-net is internal: true
    networks = data.get("networks", {})
    assert "internal-net" in networks
    assert networks["internal-net"].get("internal") is True

    # 6. Database ports not exposed in compose.yaml
    assert "ports" not in db_svc, "PostgreSQL database must not expose ports publicly in compose.yaml."

    # 7. Persistent volumes configured
    volumes = data.get("volumes", {})
    assert "postgres_data" in volumes
    assert "evidence_data" in volumes
    assert "keys_data" in volumes

    # 8. Host binding defaults to loopback and passes ENVIRONMENT consistently
    api_ports = api_svc.get("ports", [])
    assert any(str(p).startswith("${API_BIND_HOST:-127.0.0.1}:") for p in api_ports)
    api_env = api_svc.get("environment", [])
    assert any("ENVIRONMENT=" in str(item) for item in api_env)
    assert not any(str(item).startswith("APP_ENV=") for item in api_env)

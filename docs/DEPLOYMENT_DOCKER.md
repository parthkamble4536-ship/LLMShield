# LLMShield Docker Deployment Guide

## 1. Overview

LLMShield provides production-ready containerization for standalone, team, and organization-wide deployments. The containerized deployment packages the FastAPI backend, integrated single-page frontend, deterministic testing engine, and persistence layers into a secure, minimal container image.

---

## 2. Multi-Container Production Architecture

The enterprise deployment uses Docker Compose (`compose.yaml`) to coordinate three hardened services:

```
+---------------------------------------------------------------------------------------+
| Host OS (Linux / Windows WSL2)                                                        |
|                                                                                       |
|  +---------------------------------------------------------------------------------+  |
|  | Bridge Network: internal-net (isolated, internal: true)                         |  |
|  |                                                                                 |  |
|  |  +--------------------------+       +-------------------+                       |  |
|  |  | llmshield-db             |       | llmshield-redis   |                       |  |
|  |  | (PostgreSQL 16 Alpine)   |       | (Redis 7 Alpine)  |                       |  |
|  |  | Internal port: 5432      |       | Internal port: 6379|                      |  |
|  |  +--------------------------+       +-------------------+                       |  |
|  |               ^                               ^                                 |  |
|  |               |                               |                                 |  |
|  |  +------------------------------------------------------+                       |  |
|  |  | llmshield-api (FastAPI + Gunicorn / Uvicorn)          |                       |  |
|  |  | - Unprivileged User: llmshield (UID 10001:10001)     |                       |  |
|  |  | - Read-Only Root Filesystem (read_only: true)         |                       |  |
|  |  | - Stripped Capabilities (cap_drop: [ALL])            |                       |  |
|  |  | - Security Opt: no-new-privileges: true              |                       |  |
|  |  | - Tmpfs: /tmp (64M, noexec, nosuid)                  |                       |  |
|  |  | - Persistent Volumes: keys_data, evidence_data        |                       |  |
|  |  +------------------------------------------------------+                       |  |
|  |               |                                                                 |  |
|  +---------------|-----------------------------------------------------------------+  |
|                  |                                                                    |
|                  v Port 8000 (127.0.0.1:8000 default via API_BIND_HOST)                  |
|             Host Gateway / Reverse Proxy (TLS Termination)                            |
+---------------------------------------------------------------------------------------+
```

### Key Security Characteristics:
- **Least Privilege User:** Runs as non-root user `llmshield` (UID `10001`, GID `10001`).
- **Capability Dropping:** Drops all Linux kernel capabilities (`cap_drop: [ALL]`).
- **Filesystem Immutability:** Application code and container root are mounted strictly read-only (`read_only: true`).
- **Tmpfs Hardening:** Ephemeral paths (`/tmp`, `/run`) are mounted with `noexec` and `nosuid` flags.
- **Zero Host Exposure of Datastores:** Neither PostgreSQL (5432) nor Redis (6379) publishes host ports; access is restricted to the internal Docker network.
- **SSRF Hardening:** Dedicated network isolation prevents testing target SSRF attacks against host infrastructure.

---

## 3. Dockerfile Architecture

The production Dockerfile employs a multi-stage, hardened build based on `python:3.13-slim`:
- **Builder Stage:** Compiles binary extensions with required headers.
- **Final Runtime Stage:** Minimal slim base image containing only required shared libraries (`libpq5`).
- Non-root user `llmshield` (`10001:10001`).
- Multi-worker entrypoint with database auto-migration and Ed25519 platform key seeding.

---

## 4. Production Compose Configuration (`compose.yaml`)

```yaml
services:
  llmshield-api:
    container_name: llmshield-api
    build:
      context: .
      dockerfile: Dockerfile
    restart: unless-stopped
    ports:
      - "${API_BIND_HOST:-127.0.0.1}:${API_PORT:-8000}:8000"
    environment:
      - DATABASE_URL=postgresql+psycopg2://${POSTGRES_USER:-llmshield}:${POSTGRES_PASSWORD:-llmshield_secure_pass}@llmshield-db:5432/${POSTGRES_DB:-llmshield}
      - DATABASE_SYNC_URL=postgresql+psycopg2://${POSTGRES_USER:-llmshield}:${POSTGRES_PASSWORD:-llmshield_secure_pass}@llmshield-db:5432/${POSTGRES_DB:-llmshield}
      - SECRET_KEY=${SECRET_KEY:-change_me_super_secret_enterprise_jwt_key_32bytes}
      - SIGNING_KEY_PATH=/app/data/keys/ed25519_platform.pem
      - DEBUG=${DOCKER_DEBUG:-false}
      - ENVIRONMENT=${DOCKER_ENVIRONMENT:-production}
      - ENABLE_DEMO_ACCOUNTS=${DOCKER_ENABLE_DEMO_ACCOUNTS:-false}
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=64m
      - /run:rw,noexec,nosuid,size=16m
    volumes:
      - evidence_data:/app/data/evidence
      - keys_data:/app/data/keys
    networks:
      - internal-net
      - egress-net
    depends_on:
      llmshield-db:
        condition: service_healthy
      llmshield-redis:
        condition: service_healthy
    deploy:
      resources:
        limits:
          cpus: '2.0'
          memory: 1G
        reservations:
          cpus: '0.5'
          memory: 256M

  llmshield-db:
    container_name: llmshield-db
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: ${POSTGRES_USER:-llmshield}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-llmshield_secure_pass}
      POSTGRES_DB: ${POSTGRES_DB:-llmshield}
    volumes:
      - postgres_data:/var/lib/postgresql/data
    networks:
      - internal-net
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-llmshield} -d ${POSTGRES_DB:-llmshield}"]
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 10s

  llmshield-redis:
    container_name: llmshield-redis
    image: redis:7-alpine
    restart: unless-stopped
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD:-redis_secure_pass}", "--appendonly", "yes"]
    volumes:
      - redis_data:/data
    networks:
      - internal-net
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "${REDIS_PASSWORD:-redis_secure_pass}", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3
      start_period: 5s

volumes:
  postgres_data:
  redis_data:
  evidence_data:
  keys_data:

networks:
  internal-net:
    driver: bridge
    internal: true
  egress-net:
    driver: bridge
```

---

## 5. Deployment Step-by-Step

### 5.1 Configure Environment Variables
Generate high-entropy credentials:
```bash
SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
POSTGRES_PASSWORD=$(python -c "import secrets; print(secrets.token_urlsafe(24))")
REDIS_PASSWORD=$(python -c "import secrets; print(secrets.token_urlsafe(24))")
```

Create `.env`:
```ini
API_BIND_HOST=127.0.0.1
API_PORT=8000
SECRET_KEY=<your_generated_secret_key>
POSTGRES_USER=llmshield
POSTGRES_PASSWORD=<your_generated_postgres_password>
POSTGRES_DB=llmshield
REDIS_PASSWORD=<your_generated_redis_password>
DOCKER_ENVIRONMENT=production
DOCKER_ENABLE_DEMO_ACCOUNTS=false
DOCKER_DEBUG=false
```

### 5.2 Build and Start the Stack
```bash
docker compose up -d --build
```

### 5.3 Verify Stack Status and Probes
```bash
# Check container status
docker compose ps

# Verify liveness
curl -s http://127.0.0.1:8000/health

# Verify database readiness
curl -s http://127.0.0.1:8000/readiness

# Run automated end-to-end integration verification
python scripts/verify_docker_e2e.py
```

---

## 6. Maintenance & Operational Procedures

| Task | Command |
| :--- | :--- |
| **View Live Logs** | `docker compose logs -f llmshield-api` |
| **Inspect System Diagnostics** | `docker compose exec llmshield-api python scripts/diagnose.py` |
| **Run Database Migrations** | `docker compose exec llmshield-api alembic upgrade head` |
| **Restart Stack** | `docker compose restart` |
| **Graceful Shutdown** | `docker compose stop` |
| **Tear Down (Preserving Data)** | `docker compose down` |
| **Check Resource Utilization** | `docker stats --no-stream` |

---

## 7. Reverse Proxy TLS Termination (Nginx Example)

```nginx
server {
    listen 443 ssl http2;
    server_name llmshield.corp.internal;

    ssl_certificate /etc/ssl/certs/llmshield.crt;
    ssl_certificate_key /etc/ssl/private/llmshield.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

# LLMShield Docker Deployment Guide

## 1. Overview

LLMShield provides production-ready containerization for standalone or organization-wide deployment. The containerized deployment packages the FastAPI backend, integrated single-page frontend, deterministic testing engine, and persistence layers into a secure, minimal container image.

---

## 2. Container Architecture

```
+-------------------------------------------------------------------------+
| Host OS (Linux / Windows / macOS)                                       |
|                                                                         |
|  +-------------------------------------------------------------------+  |
|  | Container Engine (Docker / Podman)                                |  |
|  |                                                                   |  |
|  |  +-------------------------------------------------------------+  |  |
|  |  | llmshield-app (Unprivileged user: llmshield UID 10001)       |  |  |
|  |  |                                                             |  |  |
|  |  |  +---------------------+       +-------------------------+  |  |  |
|  |  |  | FastAPI & Engine    | <---> | SQLite WAL (or Postgres)|  |  |  |
|  |  |  +---------------------+       +-------------------------+  |  |  |
|  |  |            ^                                                |  |  |
|  |  |            | Serves SPA                                     |  |  |
|  |  |  +---------------------+                                    |  |  |
|  |  |  | Static Frontend     |                                    |  |  |
|  |  |  +---------------------+                                    |  |  |
|  |  +-------------------------------------------------------------+  |  |
|  |               |                                                   |  |
|  |               v Port 8000 (HTTP / Ingress Reverse Proxy)          |  |
|  +-------------------------------------------------------------------+  |
|                  |                                                      |
|                  v Volume Mount: /app/data <--> host_volume/data        |
+-------------------------------------------------------------------------+
```

### Key Security Characteristics:
- **Least Privilege User:** Runs as non-root user `llmshield` (UID `10001`, GID `10001`).
- **Capability Dropping:** Drops all Linux kernel capabilities (`cap_drop: [ALL]`).
- **Filesystem Protection:** Application code is read-only; write permissions are restricted exclusively to `/app/data` and `/tmp`.
- **Zero Public Exposure of Database:** SQLite file resides within the mounted volume; if using PostgreSQL, database port is not bound to host interfaces.
- **SSRF Hardening:** Docker bridge network prevents unauthorized access to internal host services through adapter URL validation.

---

## 3. Dockerfile Specification

The production Dockerfile uses Python 3.11/3.12 slim Debian base:

```dockerfile
# Multi-stage or lean security-hardened Dockerfile
FROM python:3.11-slim-bookworm AS base

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Install security updates and minimal build tools
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root system group and user
RUN groupadd -g 10001 llmshield && \
    useradd -u 10001 -g llmshield -s /bin/false -M -d /app llmshield

# Install python dependencies
COPY pyproject.toml /app/
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir .

# Copy application source code
COPY backend /app/backend
COPY frontend /app/frontend
COPY scripts /app/scripts
COPY alembic.ini /app/alembic.ini

# Create data directories with correct ownership
RUN mkdir -p /app/data /app/data/keys /app/data/backups /app/data/logs && \
    chown -R llmshield:llmshield /app/data && \
    chmod 700 /app/data /app/data/keys /app/data/backups

# Switch to unprivileged user
USER 10001:10001

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://127.0.0.1:8000/api/v1/system/health || exit 1

EXPOSE 8000

# Entrypoint initializes database migrations and launches uvicorn
CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

---

## 4. Docker Compose Deployment

A hardened `docker-compose.yml` configuration:

```yaml
version: "3.8"

services:
  llmshield:
    build:
      context: .
      dockerfile: Dockerfile
    image: llmshield:0.1.0
    container_name: llmshield-app
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    ports:
      - "127.0.0.1:8000:8000"
    volumes:
      - llmshield-data:/app/data
    environment:
      - ENVIRONMENT=production
      - HOST=0.0.0.0
      - PORT=8000
      - SECRET_KEY=${SECRET_KEY}
      - DATABASE_URL=sqlite+aiosqlite:////app/data/llmshield.db
      - LOG_LEVEL=INFO
      - LOG_FILE=/app/data/logs/llmshield.log
      - RATE_LIMIT_ENABLED=true
      - RATE_LIMIT_AUTH_PER_MINUTE=20
      - RATE_LIMIT_SCANS_PER_MINUTE=30
      - GEMINI_API_KEY=${GEMINI_API_KEY:-}
      - CORS_ORIGINS=["http://127.0.0.1:8000","http://localhost:8000"]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:8000/api/v1/system/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s

volumes:
  llmshield-data:
    driver: local
```

---

## 5. Deployment Step-by-Step

### 5.1 Prepare Environment Variables
Create `.env.docker` on the host:
```bash
# Generate high-entropy 256-bit secret key
SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
cat <<EOF > .env.docker
SECRET_KEY=${SECRET_KEY}
ENVIRONMENT=production
LOG_LEVEL=INFO
GEMINI_API_KEY=
EOF
chmod 600 .env.docker
```

### 5.2 Build and Start Container
```bash
docker compose --env-file .env.docker up -d --build
```

### 5.3 Verify Container Health
```bash
docker compose ps
docker compose logs -f llmshield
curl -i http://127.0.0.1:8000/api/v1/system/health
```

### 5.4 Execute Database Backups in Container
To trigger a consistent online SQLite backup inside the running container:
```bash
docker compose exec llmshield python scripts/db_admin.py backup --output /app/data/backups/
```

To copy backups from container volume to host storage:
```bash
docker compose cp llmshield:/app/data/backups/ ./host_backups/
```

---

## 6. Reverse Proxy Configuration (Nginx / Caddy)

For enterprise TLS termination, place Nginx in front of LLMShield:

```nginx
server {
    listen 443 ssl http2;
    server_name llmshield.corp.internal;

    ssl_certificate /etc/ssl/certs/llmshield.crt;
    ssl_certificate_key /etc/ssl/private/llmshield.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    # Security Headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';" always;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support (for live scan progress updates)
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
    }
}
```

---

## 7. Container Lifecycle & Maintenance

| Action | Command |
|---|---|
| View real-time logs | `docker compose logs -f` |
| Run operational diagnostics | `docker compose exec llmshield python scripts/diagnose.py` |
| Run database migrations | `docker compose exec llmshield alembic upgrade head` |
| Stop container gracefully | `docker compose down` |
| Restart container | `docker compose restart llmshield` |
| Inspect resource usage | `docker stats llmshield-app` |

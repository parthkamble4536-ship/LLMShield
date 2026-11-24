# Deployment & Operations Guide — LLMShield

## 1. Overview & Architecture

LLMShield is deployed as a secure, containerized multi-service architecture using Docker Compose. The architecture comprises:

1. **`llmshield-api`**: FastAPI application service running Python 3.13, uvicorn, and deterministic security test execution engines.
2. **`llmshield-db`**: Hardened PostgreSQL 16 Alpine database with health checks and persistent volume storage.
3. **`llmshield-redis`**: Authenticated Redis 7 Alpine coordination and caching layer.

```
+-------------------------------------------------------------------+
|                        Docker Host                                |
|                                                                   |
|   +-----------------------+              +--------------------+   |
|   |     llmshield-api     |              |    llmshield-db    |   |
|   | (Non-root, Read-only) |<------------>|  (PostgreSQL 16)   |   |
|   +-----------------------+ internal-net +--------------------+   |
|               |                                                   |
|               |                                                   |
|               v internal-net                                      |
|   +-----------------------+                                       |
|   |    llmshield-redis    |                                       |
|   |    (Redis 7 Alpine)   |                                       |
|   +-----------------------+                                       |
|                                                                   |
|   +-----------------------+                                       |
|   |      egress-net       |-------> Outbound Authorized Targets   |
|   | (SSRF-Safe Transport) |         (DNS Pinning Enforced)        |
|   +-----------------------+                                       |
+-------------------------------------------------------------------+
```

---

## 2. Container Security Hardening

LLMShield enforces defense-in-depth container security controls:

- **Non-Root Execution**: Runs under dedicated unprivileged user `llmshield:llmshield` (UID 10001, GID 10001).
- **Read-Only Root Filesystem**: `read_only: true` enabled on the API container with temporary writable `tmpfs` mounts for `/tmp` and `/run`.
- **Capability Dropping**: All Linux kernel capabilities dropped (`cap_drop: [ALL]`).
- **Privilege Escalation Prevention**: `security_opt: [no-new-privileges:true]`.
- **Network Segmentation**:
  - `internal-net`: Isolated internal bridge network (`internal: true`). Database and Redis are strictly inaccessible from external host interfaces.
  - `egress-net`: Dedicated bridge network for outbound AI target testing. Target adapter connections remain strictly governed by LLMShield's two-tier SSRF defense and DNS socket pinning.
- **Persistent Data Protection**: Assessment evidence and Ed25519 platform keys are stored in dedicated named volumes (`evidence_data`, `keys_data`, `postgres_data`).
- **Resource Constraints**: Explicit CPU and memory limits prevent denial-of-service or unbounded resource consumption.

---

## 3. Deployment Environments & Profiles

| Profile | Target Use Case | Database Backend | Port Bindings |
|---|---|---|---|
| **DEV** | Local feature development & debugging | SQLite (`./data/llmshield.db`) or Docker PostgreSQL | `8000:8000`, `5432:5432` (optional) |
| **TEST** | Disposable CI/CD automated test runs | In-memory SQLite or disposable PostgreSQL | None (internal only) |
| **PROD** | Production enterprise security testing | Persistent PostgreSQL 16 Alpine | `8000:8000` (API only, behind reverse proxy) |

---

## 4. Operational Commands

### A. Environment Initialization
Copy the configuration template and populate secure secrets:
```bash
cp docker/.env.example .env
# Edit .env and configure SECRET_KEY, POSTGRES_PASSWORD, and REDIS_PASSWORD
```

### B. Building and Starting Services
```bash
# Build images using Docker BuildKit
docker compose build

# Start services in detached mode
docker compose up -d

# Verify service health status
docker compose ps
```

### C. Viewing Logs
```bash
# View aggregated streaming logs
docker compose logs -f

# View specific service logs
docker compose logs -f llmshield-api
```

### D. Applying Database Migrations
Migrations run automatically on container startup via `entrypoint.sh`. To run them manually:
```bash
docker compose exec llmshield-api alembic upgrade head
```

### E. Health & Liveness Verification
```bash
curl -f http://localhost:8000/health
curl -f http://localhost:8000/readiness
```

### F. Backup and Disaster Recovery
```bash
# Backup PostgreSQL database
docker compose exec -T llmshield-db pg_dump -U llmshield -d llmshield > llmshield_backup_$(date +%Y%m%d_%H%M%S).sql

# Restore PostgreSQL database
docker compose exec -T llmshield-db psql -U llmshield -d llmshield < llmshield_backup.sql
```

### G. Safe Teardown
```bash
# Stop containers without erasing persistent volumes
docker compose down

# WARNING: NEVER run 'docker compose down -v' in production as it destroys historical evidence!
```

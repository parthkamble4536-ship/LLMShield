# LLMShield — Linux Docker Deployment Verification Report (Stage I)

**Verification Date:** 2026-12-28  
**Host Engine:** Docker `28.5.2+dfsg4`, Docker Compose `2.40.3-3` on Kali Linux Rolling `2026.4` (`x86_64`)  
**Compose Stack:** `llmshield-api` (`llmshield-llmshield-api:latest`, `296MB`), `llmshield-db` (`postgres:16-alpine`), `llmshield-redis` (`redis:7-alpine`)  
**Verification Scripts:** `scripts/verify_docker_e2e.py`, `scratch/verify_stage_i.py`  

---

## 1. Deployment & Runtime Verification Matrix

| # | Requirement | Status | Observed Evidence |
| :--- | :--- | :--- | :--- |
| 1 | Docker engine health | **PASS** | `docker info` healthy (`overlay2`, `cgroup v2`, `apparmor`, `seccomp`) |
| 2 | Compose configuration validation | **PASS** | `docker compose config -q` exited `0` |
| 3 | API image build | **PASS** | Rebuilt multi-stage `Dockerfile` (`python:3.13-slim`, `cryptography==51.0.1`, `PyJWT==2.15.1`) |
| 4 | PostgreSQL startup & health | **PASS** | `llmshield-db` reached `Up (healthy)` via `pg_isready` |
| 5 | Redis startup & health | **PASS** | `llmshield-redis` reached `Up (healthy)` via `redis-cli ping` |
| 6 | API startup & migrations | **PASS** | `docker/entrypoint.sh` ran `alembic upgrade head`; `llmshield-api` reached `Up (healthy)` |
| 7 | Health & readiness probes | **PASS** | `/health` `200`, `/readiness` `200` (`database: connected`) |
| 8 | Service dependencies | **PASS** | `depends_on` waited for `llmshield-db` & `llmshield-redis` `service_healthy` |
| 9 | Loopback binding, internal network & DB/Redis isolation | **PASS** | `llmshield-api` bound to `127.0.0.1:8000` (`DEF-KALI-014`); `llmshield_internal-net` `Internal: true`; `llmshield-db` & `llmshield-redis` `PortBindings: {}` |
| 10 | Production mode & demo suppression (`DEF-KALI-012`/`014`) | **PASS** | `/api/v1/system/status` returned `environment="production"`, `demo_accounts_enabled=False`; logs confirmed `Skipping demo RBAC account seeding` |
| 11 | Non-root user execution | **PASS** | `docker exec llmshield-api id` -> `uid=10001(llmshield) gid=10001(llmshield)` |
| 12 | Read-only root filesystem | **PASS** | `HostConfig.ReadonlyRootfs=True`; `touch /app/ro_probe` exited `1` |
| 13 | Capabilities & privileges | **PASS** | `CapDrop=['ALL']`, `SecurityOpt=['no-new-privileges:true']` |
| 14 | Resource constraints | **PASS** | `Memory=1073741824` (`1G`), `NanoCpus=2000000000` (`2.0` CPUs) |
| 15 | Persistent volumes | **PASS** | `llmshield_postgres_data`, `llmshield_redis_data`, `llmshield_evidence_data`, `llmshield_keys_data` |
| 16 | Live E2E (`verify_docker_e2e.py`) | **PASS** | All 13 stages passed (`assessment_id=bf5a3148-28d9-4100-b03a-2f6b87972da7`, `12` findings, `risk_score=100.0`, `CRITICAL`, Ed25519 ledger `VALID`, HTML/PDF/JSON/CSV downloaded, `/dashboard` `200`) |
| 17 | Cross-tenant isolation | **PASS** | Org B user received `404` on Org A assessment and `403` on `X-Organization-ID` override |
| 18 | Redis persistence | **PASS** | Key written and `SAVE`d survived `docker compose restart llmshield-redis` (`value=kali_persisted`) |
| 19 | DB stop & recovery (`DEF-KALI-010`) | **PASS** | Stopping `llmshield-db` degraded `/readiness` to `503`; restarting healed `/readiness` immediately to `200` on first request via `pool_pre_ping=True` |
| 20 | PostgreSQL `pg_dump` & isolated restore | **PASS** | Exported live schema/data and restored into disposable `llmshield_restore_check` DB (`restored_assessments=4`) |
| 21 | Full stack restart persistence | **PASS** | Org and assessment records persisted across `docker compose stop` -> `docker compose up -d` |
| 22 | Graceful shutdown | **PASS** | `docker compose stop` exited `0` across all 3 services, preserving volumes and leaving unrelated host containers untouched |

---

## 2. Notes & Observations

1. **Loopback Port Binding (`API_BIND_HOST`):** `compose.yaml` binds `${API_BIND_HOST:-127.0.0.1}:${API_PORT:-8000}:8000` safely to loopback by default (`DEF-KALI-014`); override `API_BIND_HOST` only when fronted by an external TLS reverse proxy. `llmshield-db` (`5432`) and `llmshield-redis` (`6379`) remain strictly isolated on `internal-net` with zero host port bindings.
2. **Compose Variable Isolation (`DOCKER_ENVIRONMENT`):** Uses `DOCKER_ENVIRONMENT=${DOCKER_ENVIRONMENT:-production}` so native `.env` (`ENVIRONMENT=development`) cannot inadvertently downgrade Compose containers (`DEF-KALI-014`). Legacy `APP_ENV` is also accepted by `Settings.ENVIRONMENT` via `AliasChoices`.
3. **Redis Role Clarification:** `llmshield-redis` (`redis:7-alpine`) runs isolated on `internal-net` and passes health/persistence drills, while the current Python backend (`backend/app/`) does not consume `REDIS_URL` yet.
4. **Host Isolation:** Pre-existing host Docker containers (`7` stopped containers from unrelated projects) and images were strictly untouched.

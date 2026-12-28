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
| 3 | API image build | **PASS** | Multi-stage `Dockerfile` (`python:3.13-slim`) built cleanly (`296MB` image size) |
| 4 | PostgreSQL startup & health | **PASS** | `llmshield-db` reached `Up (healthy)` via `pg_isready` |
| 5 | Redis startup & health | **PASS** | `llmshield-redis` reached `Up (healthy)` via `redis-cli ping` |
| 6 | API startup & migrations | **PASS** | `docker/entrypoint.sh` ran `alembic upgrade head`; `llmshield-api` reached `Up (healthy)` |
| 7 | Health & readiness probes | **PASS** | `/health` `200`, `/readiness` `200` (`database: connected`) |
| 8 | Service dependencies | **PASS** | `depends_on` waited for `llmshield-db` & `llmshield-redis` `service_healthy` |
| 9 | Internal network & port isolation | **PASS** | `llmshield_internal-net` `Internal: true`; `llmshield-db` & `llmshield-redis` `PortBindings: {}` (zero host exposure) |
| 10 | Non-root user execution | **PASS** | `docker exec llmshield-api id` -> `uid=10001(llmshield) gid=10001(llmshield)` |
| 11 | Read-only root filesystem | **PASS** | `HostConfig.ReadonlyRootfs=True`; `touch /app/ro_probe` exited `1` |
| 12 | Capabilities & privileges | **PASS** | `CapDrop=['ALL']`, `SecurityOpt=['no-new-privileges:true']` |
| 13 | Resource constraints | **PASS** | `Memory=1073741824` (`1G`), `NanoCpus=2000000000` (`2.0` CPUs) |
| 14 | Persistent volumes | **PASS** | `llmshield_postgres_data`, `llmshield_redis_data`, `llmshield_evidence_data`, `llmshield_keys_data` |
| 15 | Live E2E (`verify_docker_e2e.py`) | **PASS** | All 13 stages passed (`assessment_id=30b8a109-08f6-4dae-aeda-f523f5306e39`, `12` findings, `risk_score=100.0`, `CRITICAL`, Ed25519 ledger `VALID`, HTML/PDF/JSON/CSV downloaded, `/dashboard` `200`) |
| 16 | Cross-tenant isolation | **PASS** | Org B user received `404` on Org A assessment and `403` on `X-Organization-ID` override |
| 17 | Redis persistence | **PASS** | Key written and `SAVE`d survived `docker compose restart llmshield-redis` (`value=kali_persisted`) |
| 18 | DB stop & recovery (`DEF-KALI-010`) | **PASS** | Stopping `llmshield-db` degraded `/readiness` to `503`; restarting healed `/readiness` immediately to `200` on first request via `pool_pre_ping=True` |
| 19 | Full stack restart persistence | **PASS** | Org and assessment records persisted across `docker compose stop` -> `docker compose up -d` |
| 20 | Graceful shutdown | **PASS** | `docker compose stop` exited `0` across all 3 services, preserving volumes and leaving unrelated host containers untouched |

---

## 2. Notes & Observations

1. **Docker Port Binding (`API_PORT`):** `compose.yaml` maps `${API_PORT:-8000}:8000` (binding `0.0.0.0:8000` by default on host unless placed behind a reverse proxy or changed to `127.0.0.1:8000:8000`), while `llmshield-db` (`5432`) and `llmshield-redis` (`6379`) remain strictly isolated on `internal-net` with zero host port bindings.
2. **`APP_ENV` vs `ENVIRONMENT`:** `compose.yaml` sets `APP_ENV=${APP_ENV:-production}`, whereas `backend/app/core/config.py` reads `ENVIRONMENT`. Retained `compose.yaml` structure to preserve Windows Docker parity and documented the behavior.
3. **Host Isolation:** Pre-existing host Docker containers (`7` stopped containers from unrelated projects) and images were strictly untouched.

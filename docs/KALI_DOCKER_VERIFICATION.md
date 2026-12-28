# LLMShield — Kali Linux Docker Verification Summary

**Verification Date:** 2026-12-28  
**Docker Engine / Compose:** `28.5.2+dfsg4` / `docker compose 2.40.3-3` on Kali Rolling `2026.4`  
**Image Built:** `llmshield-llmshield-api:latest` (`296MB`, `python:3.13-slim` multi-stage)  

---

## 1. Verified Stack & Runtime Controls

- **Services:** `llmshield-api` (FastAPI/Uvicorn), `llmshield-db` (`postgres:16-alpine`), `llmshield-redis` (`redis:7-alpine`) — all transitioned to `Up (healthy)`.
- **Security Hardening Verified (`docker inspect` & `docker exec`):**
  - Unprivileged user: `uid=10001(llmshield) gid=10001(llmshield)`
  - Immutable root filesystem: `ReadonlyRootfs=True` (writes to `/app` fail)
  - Dropped capabilities & privilege escalation block: `CapDrop=["ALL"]`, `no-new-privileges:true`
  - Resource limits: `1G` memory, `2.0` CPUs on `llmshield-api`
  - Network isolation: `llmshield_internal-net` (`Internal: true`); zero host port bindings for PostgreSQL (`5432`) and Redis (`6379`)
- **Live End-to-End Verification (`scripts/verify_docker_e2e.py`):**
  - Passed all 13 stages against PostgreSQL 16 (`12` findings, `ARS=100.0 CRITICAL`, Ed25519 ledger `VALID`, HTML/PDF/JSON/CSV exported, `/dashboard` `200 OK`).
  - Cross-tenant isolation confirmed (`404` on foreign assessment, `403` on foreign `X-Organization-ID`).
- **Persistence & Recovery Drills:**
  - Redis `SET`/`SAVE` persisted across `docker compose restart llmshield-redis`.
  - Stopping `llmshield-db` degraded `/readiness` cleanly to `503`; restarting healed `/readiness` immediately to `200` on the first request (`pool_pre_ping=True`, `DEF-KALI-010`).
  - PostgreSQL records persisted across full `docker compose stop` -> `docker compose up -d`.
  - Full detail: [DOCKER_VERIFICATION_REPORT.md](../audit/kali/DOCKER_VERIFICATION_REPORT.md).

# LLMShield Phase 10 Stage 1: Initial Environment & Architecture Audit

**Milestone:** Phase 10 — Stage 1 (Windows Docker Deployment & Runtime Verification)  
**Date:** November 2026  
**Auditor:** Principal DevSecOps Engineer & Backend Architect  
**Repository:** `D:\Projects\LLMShield`  
**Git Branch:** `main`  
**Baseline Commit:** `7c9bf11` (`release(phase-9): packaging, installation, recovery, and documentation`)  
**Working Tree:** Clean (verified via `git status`)  

---

## 1. Executive Summary

An independent, evidence-backed baseline audit was conducted across the LLMShield repository and the host Windows Docker environment. The audit establishes that:
1. The repository baseline is fully intact at commit `7c9bf11`.
2. Docker Engine (v29.9.3) and Docker Compose (v5.7.1) are operational on Windows via WSL2.
3. Docker Desktop storage is definitively hosted on drive `D:\` (`D:\DockerDesktopStorage\DockerDesktopWSL`), satisfying all disk isolation and storage constraints.
4. The containerized deployment architecture specifies a three-tier microservice topology (`llmshield-api`, `llmshield-db`, `llmshield-redis`) with strict network isolation, unprivileged user execution, read-only root filesystems, and healthcheck orchestration.

---

## 2. Docker & Host Runtime Environment Telemetry

The following environment parameters were verified via live non-destructive CLI queries:

```
[Docker Engine & Client]
Client Version:      29.9.3 (API: 1.56, Go: go1.26.10, Context: desktop-linux)
Server Version:      Docker Desktop 4.100.1 (Engine: 29.9.3, API: 1.56)
WSL2 Kernel:         6.6.114.1-microsoft-standard-WSL2 (x86_64)
Architecture:        linux/amd64 (8 CPUs, 2.809 GiB memory allocated)
Storage Driver:      overlayfs (io.containerd.snapshotter.v1)
Docker Compose:      v5.7.1
Active Context:      desktop-linux (npipe:////./pipe/dockerDesktopLinuxEngine)
```

### Storage Location Verification on D:
Direct inspection confirmed the Docker-managed WSL2 disk images reside on `D:\`:
- **Primary Data Disk:** `D:\DockerDesktopStorage\DockerDesktopWSL\disk\docker_data.vhdx` (14,694,744,064 bytes / ~14.6 GB)
- **Secondary WSL Disk:** `D:\DockerDesktopStorage\DockerDesktopWSL\main\ext4.vhdx` (100,663,296 bytes / ~100 MB)
- **Repository Location:** `D:\Projects\LLMShield`
- **Result:** Storage constraints fully satisfied. Zero modification to VHDX paths or WSL distribution registrations.

---

## 3. Architecture & Container Orchestration Inspection

### 3.1 Service Inventory (`compose.yaml`)

| Service Name | Container Image / Build | Role & Purpose | Exposed Host Port | Network Membership |
|---|---|---|:---:|---|
| `llmshield-api` | Built from `Dockerfile` (`python:3.13-slim`) | FastAPI core application, DAST testing engine, reporting | `8000:8000` (`${API_PORT}`) | `internal-net`, `egress-net` |
| `llmshield-db` | `postgres:16-alpine` | Relational persistence, assessment history, audit traces | *None (Strictly Internal)* | `internal-net` |
| `llmshield-redis` | `redis:7-alpine` | Task caching, coordinated state, worker locks | *None (Strictly Internal)* | `internal-net` |

### 3.2 Security Hardening Profiles
Inspection of `Dockerfile` and `compose.yaml` confirmed enterprise defense-in-depth controls:
- **Least Privilege User:** `llmshield-api` runs as dedicated unprivileged user `llmshield` (UID `10001`, GID `10001`).
- **Capability Dropping:** Drops all Linux kernel capabilities (`cap_drop: [ALL]`).
- **Privilege Escalation:** Disabled via `security_opt: [no-new-privileges:true]`.
- **Read-Only Root Filesystem:** Enabled on API container (`read_only: true`). Writable paths restricted to `tmpfs` mounts (`/tmp:size=64m`, `/run:size=16m`) and mounted persistent volumes.
- **Network Segmentation:**
  - `internal-net`: Bridge network marked `internal: true`. Guarantees database and Redis traffic is physically isolated from the host and cannot be accessed externally.
  - `egress-net`: Dedicated outbound bridge network allowing the API container to dispatch HTTP security probes to authorized target models.

### 3.3 Persistent Storage & Volume Layout

| Volume Identifier | Container Mount Target | Contents & Lifecycle |
|---|---|---|
| `postgres_data` (`llmshield_postgres_data`) | `/var/lib/postgresql/data` | PostgreSQL cluster data files, schemas, WAL archives. |
| `redis_data` (`llmshield_redis_data`) | `/data` | Redis RDB snapshots (configured with `--save 60 1`). |
| `evidence_data` (`llmshield_evidence_data`) | `/app/data/evidence` | Forensic evidence traces and immutable cryptographic ledger blocks. |
| `keys_data` (`llmshield_keys_data`) | `/app/data/keys` | Platform Ed25519 signing key (`ed25519_platform.pem`) and public keys. |

### 3.4 Startup & Dependency Orchestration
1. Service dependency graph enforces healthy dependencies:
   `llmshield-api` $\to$ depends on `llmshield-db` (`condition: service_healthy`) and `llmshield-redis` (`condition: service_healthy`).
2. `docker/entrypoint.sh`:
   - Checks if `DATABASE_URL` contains `postgresql`.
   - Executes polling loop with Python/SQLAlchemy checking TCP/socket connectivity.
   - Runs `alembic upgrade head` automatically to guarantee database tables exist before launching `uvicorn`.
   - Hands off execution to `uvicorn backend.app.main:app --host 0.0.0.0 --port 8000`.

---

## 4. Pre-Existing Issues & Gaps Identified

During inspection of `Dockerfile`, `compose.yaml`, and `docker/entrypoint.sh`, the following points were identified for verification during the build and runtime stages:
1. **Entrypoint Script Line Endings:** On Windows Git checkouts, shell scripts (`docker/entrypoint.sh`) must have POSIX LF line endings to execute inside Linux Alpine/Debian containers without `\r` syntax errors.
2. **PostgreSQL Client Libraries:** `Dockerfile` installs `libpq-dev` in the builder stage and `libpq5` in runtime stage to support `psycopg2-binary` / `psycopg2`.
3. **Healthcheck Alignment:** `Dockerfile` healthcheck targets `http://localhost:8000/health`. Verified that `backend/app/main.py` explicitly mounts `/health` (liveness) and `/readiness` (readiness with `SELECT 1`).
4. **Environment Variables:** `compose.yaml` relies on `${SECRET_KEY}`, `${POSTGRES_PASSWORD}`, `${REDIS_PASSWORD}`. A safe, high-entropy `.env.docker` should be utilized to ensure zero default credentials in production.

---

## 5. Audit Baseline Conclusion

The repository and Docker environment are healthy, clean, and ready for Stage 1C (Docker Image Build Verification).

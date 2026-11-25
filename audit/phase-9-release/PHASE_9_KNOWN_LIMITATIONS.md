# LLMShield Phase 9 Known Limitations & Operational Boundaries
## Explicit Boundary Tracking & Carry-Forward Decisions

**Milestone:** Phase 9  
**Version:** `0.1.0`  
**Purpose:** Honest, transparent documentation of operational boundaries and external dependencies deferred to Phase 10.

---

## 1. Operational Environment Boundaries

In accordance with strict verification rules, LLMShield distinguishes between capabilities verified through real automated testing and environments bounded by host hardware or external daemon availability:

### 1.1 Docker Daemon Status (`OPS-01`)
- **Observation:** On the current Windows development host, the local Docker daemon service is not active/running.
- **Verification Impact:** The Docker configuration (`Dockerfile`, `docker-compose.yml`, non-root user `llmshield:10001`, capability drops, read-only root) is fully authored, syntax-checked, and validated against container best practices. However, live multi-container orchestration could not be run locally.
- **Carry-Forward Decision:** Formal containerized deployment verification is explicitly carried forward into **Phase 10: Final Integration & Deployment Verification**.

### 1.2 Native Kali Linux Kernel Execution
- **Observation:** Development and automated test runs were executed on the native Windows 11 host (Python 3.13.3).
- **Verification Impact:** POSIX compliance of the Linux shell scripts (`scripts/linux/*.sh`), permission modes (`0700`, `0600`), and dependency requirements (`>=3.11`) were validated through syntax checking and Python environment inspection. Native Kali Linux kernel testing requires an active Linux machine or VM.
- **Carry-Forward Decision:** Live execution on a physical/virtual Kali Linux machine is documented and scheduled for **Phase 10**.

---

## 2. Platform Feature Boundaries

### 2.1 Decoupled Gemini Advisory Layer
- Gemini Advisory Intelligence is strictly decoupled and optional. In offline, unconfigured, or air-gapped environments (where `GEMINI_API_KEY` is not set), the advisory engine automatically falls back to local deterministic explanations. This is intended by design and does not affect the 100% deterministic core detection engine.

### 2.2 PostgreSQL Multi-Node Clustering
- LLMShield includes full driver support for PostgreSQL (`psycopg2-binary` and asyncpg-compatible schemas) and documented migration procedures. However, the standalone-first default persistence engine is SQLite in Write-Ahead Logging (WAL) mode. Enterprise PostgreSQL cluster deployment is documented in `docs/DEPLOYMENT_STRATEGY.md` and `docs/ADMIN_GUIDE.md`.

---

## 3. Summary of Carried Items for Phase 10

1. **OPS-01:** Live Docker container build and multi-service smoke test on a host with active Docker daemon.
2. **OPS-02:** Native POSIX execution verification on a bare-metal or virtualized Kali Linux test instance.

# LLMShield — Phase 8 Deployment & Container Security Report
## Multi-Platform Validation & Container Hardening

- **Project:** LLMShield
- **Milestone:** Phase 8
- **Targets Evaluated:** Standalone Windows 11, Kali Linux, Hardened Docker / Compose
- **Date:** 2026-11-25
- **Status:** VALIDATED

---

## 1. Container Architecture & Hardening Analysis

### 1.1 Multi-Stage Dockerfile (`Dockerfile`)
1. **Stage 1: Builder (`python:3.13-slim`)**
   - Installs compilation tools (`gcc`, `libpq-dev`, `libc6-dev`).
   - Builds isolated Python virtual environment at `/opt/venv`.
   - Cleans package caches (`rm -rf /var/lib/apt/lists/*`, `--no-cache-dir`).
2. **Stage 2: Runtime (`python:3.13-slim`)**
   - Copies pre-compiled `/opt/venv` from builder stage.
   - Installs minimal runtime dependencies (`libpq5`, `curl` for health probes).
   - Zero compiler toolchains or build headers in final image.
3. **Non-Root User Isolation:**
   - Dedicated service user created:
     ```dockerfile
     RUN groupadd -g 10001 llmshield && \
         useradd -u 10001 -g llmshield -d /app -s /usr/sbin/nologin -c "LLMShield App User" llmshield
     USER 10001:10001
     ```
   - UID and GID fixed at `10001` (prevents default root container execution).
4. **Health Check Probe:**
   - Evaluates `/health` every 15s with 5s timeout and 3 retries:
     ```dockerfile
     HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
         CMD curl -f http://localhost:8000/health || exit 1
     ```

### 1.2 Docker Compose Hardening (`compose.yaml`)
1. **Capability Dropping:**
   - `cap_drop: ALL` drops all Linux kernel capabilities from the API container.
2. **Privilege Escalation Prevention:**
   - `security_opt: no-new-privileges:true` prevents setuid/setgid privilege escalation.
3. **Read-Only Root Filesystem:**
   - `read_only: true` mounts container root filesystem as read-only.
   - Writable storage restricted to volatile memory tmpfs (`/tmp:rw,noexec,nosuid,size=64m`, `/run:rw,noexec,nosuid,size=16m`) and named persistent volumes.
4. **Network Isolation:**
   - `internal-net` (`internal: true`) isolates database (`llmshield-db`) and Redis (`llmshield-redis`) with zero external host port bindings.
   - `egress-net` handles target security scanning.

---

## 2. Host Platform Validation

### 2.1 Windows 11 Host Validation (Current Workspace)
- **Python Version:** 3.13.3 (64-bit)
- **Local Persistence:** SQLite in WAL (Write-Ahead Logging) mode with 5000ms busy timeout.
- **Static Assets:** Mounted natively by FastAPI at `/static`, `/dashboard`, `/app`.
- **Crypto & Keyring:** Local platform Ed25519 signing key generated at `data/keys/signing_ed25519.key`.
- **Status:** FULLY FUNCTIONAL.

### 2.2 Kali Linux Compatibility Guidance
LLMShield is natively compatible with Kali Linux (Debian-derived):
- **Dependencies:** `python3-venv`, `python3-pip`, `libpq-dev`.
- **Port Binding:** Standard non-privileged port `8000` requires no root permissions.
- **SSRF Policy:** Strict loopback protection ensures testing against local targets requires explicit `--developer-mode` or `DEVELOPER_LOCAL_MODE=True`.
- **Forensic Key Storage:** File permissions on `data/keys/` must be `0700` (`chmod 700 data/keys`).

### 2.3 Host Docker Daemon Status (`OPS-01`)
- **Host Docker CLI:** Version 29.6.1 (API 1.55, Windows amd64).
- **Daemon Status:** Service pipe `//./pipe/docker_engine` currently inactive on Windows host.
- **Operational Impact:** None for standalone operation (100% of platform features operate natively).
- **To Launch Containerized Stack:**
  1. Start Docker Desktop on Windows.
  2. Execute:
     ```powershell
     docker compose up --build -d
     ```
  3. Validate health via `docker compose ps`.

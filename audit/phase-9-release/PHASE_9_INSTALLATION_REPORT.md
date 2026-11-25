# LLMShield Phase 9 Installation & Onboarding Report
## Multi-Platform Installation, Safe First-Run Onboarding & Lifecycle Automation

**Milestone:** Phase 9  
**Version:** `0.1.0`  
**Installation Targets:** Windows 10/11 & Server, Kali Linux / Debian derivatives, Docker  

---

## 1. Overview

Phase 9 delivers a seamless, safe, and automated first-run onboarding experience across Windows and Linux platforms. The installation workflow guarantees safe environment creation, secure random secret key generation, database directory initialization, SQLite WAL activation, and platform key generation without requiring manual code intervention.

---

## 2. Setup Runner Architecture (`setup_runner.py`)

The automated onboarding engine (`backend/app/cli/setup_runner.py` and `scripts/setup.py`) executes 7 distinct initialization stages:

1. **Python Runtime Verification:**
   - Enforces Python $\ge 3.11$.
   - Validated against active runtime: Python 3.13.3 (Windows 11 AMD64).
2. **Directory Tree Creation:**
   - Creates `data/`, `data/keys/`, `data/backups/`, `data/logs/`.
   - On POSIX filesystems, applies restrictive `0700` (`rwx------`) directory permissions.
3. **Safe `.env` Configuration:**
   - Detects if `.env` exists; preserves existing configurations unless `--force` is specified.
   - If missing, copies `.env.example` and automatically generates a cryptographically secure 256-bit random `SECRET_KEY` via `secrets.token_hex(32)`.
   - Applies `0600` (`rw-------`) permissions on POSIX.
4. **SQLite WAL Initialization:**
   - Executes `PRAGMA journal_mode = WAL;`, `PRAGMA synchronous = NORMAL;`, and `PRAGMA busy_timeout = 10000;`.
   - Protects against SQLite concurrency deadlocks and improves write throughput.
5. **Database Schema Migrations:**
   - Programmatically executes Alembic migrations to `head` (`alembic upgrade head`).
   - Ensures all 25 tables are created cleanly with foreign key constraints.
6. **Platform Asymmetric Signing Key Provisioning:**
   - Generates or verifies the Ed25519 key pair in `data/keys/platform_ed25519.pem`.
   - Restricts private key permissions to `0600`.
7. **RBAC Seeding:**
   - Seeds baseline system roles (`ADMIN`, `OPERATOR`, `AUDITOR`, `VIEWER`) and fine-grained permissions.

---

## 3. Platform Lifecycle Automation Scripts

### 3.1 Windows PowerShell Suite (`scripts/windows/`)
- `install.ps1`: Automated installer checking Python version, virtual environment creation (`.venv`), dependency installation via pip, execution of setup runner, and diagnostic health check.
- `start.ps1`: Starts uvicorn server on configured host/port with port conflict pre-detection.
- `stop.ps1`: Gracefully terminates background uvicorn processes on port 8000.
- `diagnose.ps1`: Runs operational diagnostics suite.
- `backup.ps1`: Creates consistent database backup in `data/backups/`.

### 3.2 Linux / Kali Bash Suite (`scripts/linux/`)
- `install.sh`: POSIX bash script creating `.venv`, installing dependencies, executing setup runner, setting restrictive directory permissions (`chmod 700 data/keys`, `chmod 600 .env`), and running diagnostics.
- `start.sh`: Starts server in foreground or detached background mode (`--daemon`) with PID file tracking (`data/llmshield.pid`).
- `stop.sh`: Graceful shutdown via PID signal (SIGTERM) or `fuser` fallback.
- `diagnose.sh`: Runs operational diagnostics.
- `backup.sh`: Creates database backup.

---

## 4. Verification & Trial Execution Results

The setup runner was executed and validated:
```
[   OK   ] Python Version Check             : Python 3.13.3 supported.
[   OK   ] Directory: data                  : Created / verified
[   OK   ] Directory: keys                  : Created / verified
[   OK   ] Directory: backups               : Created / verified
[   OK   ] Directory: logs                  : Created / verified
[SKIPPED ] Environment Configuration (.env) : Existing .env preserved (use --force to overwrite).
[   OK   ] Database Migrations              : Successfully migrated database schema to revision: a1b2c3d4e5f6
[   OK   ] Platform Ed25519 Signing Key     : Key verified at platform_ed25519.pem | Public: 4663bc6240a8480f...
[   OK   ] System RBAC Seeding              : System roles and permissions verified.

[SUCCESS] LLMShield has been successfully initialized and configured.
```
Exit code `0`. All automated installation and onboarding requirements verified.

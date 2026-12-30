# LLMShield — Native Kali Linux Deployment Guide

**Target OS:** Kali Linux Rolling (Debian Testing derivative)  
**Supported Architectures:** x86_64, aarch64 (ARM64)  
**Python Runtime:** Python 3.11, 3.12, 3.13, 3.14  
**Security Boundary:** Dedicated Non-Root User (`kali`)  

---

## 1. System Prerequisites

Before deploying LLMShield on Kali Linux, ensure the system meets these baseline hardware and kernel specifications:
- **CPU:** 2 cores minimum (4 cores recommended for concurrent assessment campaigns)
- **RAM:** 2 GB minimum (4 GB recommended)
- **Disk Space:** 2 GB free on target partition
- **Network:** Outbound HTTPS access during installation for Python wheels

---

## 2. Supported Python Runtime

LLMShield requires Python **3.11 or newer**. Modern Kali Linux rolling releases ship with Python 3.11 through 3.14 pre-installed.

Verify your installed Python version:
```bash
python3 --version
```
*Expected: `Python 3.11.x` through `Python 3.14.x` (verified on Kali Rolling 2026.4 with `Python 3.14.11`).*

---

## 3. Required Kali / Debian System Packages

Under Debian and Kali Linux PEP 668 (`EXTERNALLY-MANAGED`), system-wide pip package installations are blocked by default. You must install the `python3-venv` package to allow creating isolated virtual environments.

Update the package lists and install required native dependencies:
```bash
sudo apt update && sudo apt install -y \
    git \
    python3 \
    python3-venv \
    python3-pip \
    libpq-dev \
    build-essential \
    curl \
    ca-certificates
```

---

## 4. Repository Clone & Setup

Clone the repository to your chosen deployment path (e.g. `~/tools/LLMShield` or `/opt/llmshield` if using an unprivileged service account):

```bash
cd ~
git clone https://github.com/parthkamble4536-ship/LLMShield.git
cd LLMShield
```

---

## 5. Automated Installation & Setup

LLMShield provides a hardened, idempotent installation script that validates prerequisites, creates the `.venv` virtual environment, installs Python wheels, provisions directories with restrictive POSIX permissions, initializes database schema, and seeds platform signing keys.

Make the script executable and execute it:
```bash
chmod +x scripts/linux/*.sh
./scripts/linux/install.sh
```

### Installation Options:
- `./scripts/linux/install.sh --dev`: Also installs development and pytest testing dependencies.
- `./scripts/linux/install.sh --force-env`: Generates a fresh `.env` file even if one already exists.

---

## 6. Manual Setup (Alternative Step-by-Step)

If you prefer step-by-step manual setup without the installer wrapper:

```bash
# 1. Create and activate virtual environment (PEP 668 compliant)
python3 -m venv .venv
source .venv/bin/activate

# 2. Upgrade core packaging tools
pip install --upgrade pip setuptools wheel

# 3. Install dependencies
pip install -r requirements.txt
pip install -e . --no-deps

# 4. Run automated setup runner
export PYTHONPATH="$(pwd)"
python scripts/setup.py

# 5. Enforce restrictive POSIX access permissions
mkdir -p data/keys data/backups data/logs
chmod 700 data data/keys data/backups data/logs
chmod 600 .env data/llmshield.db* data/keys/signing_ed25519.key 2>/dev/null || true
```

---

## 7. Environment Configuration (`.env`)

During installation, a `.env` configuration file is automatically created from `.env.example` with a cryptographically strong 256-bit random `SECRET_KEY`.

Review or customize `.env`:
```ini
# Core Environment
ENVIRONMENT=production
DEBUG=false
HOST=127.0.0.1
PORT=8000

# Cryptographic Secret Key (auto-generated during setup)
SECRET_KEY=your_generated_secure_secret_key_here

# Database Configuration (Default: SQLite WAL)
DATABASE_URL=sqlite+aiosqlite:///./data/llmshield.db
DATABASE_SYNC_URL=sqlite:///./data/llmshield.db

# Platform Ed25519 Signing Key
SIGNING_KEY_PATH=./data/keys/signing_ed25519.key

# Optional: Google Gemini API Key for AI Advisory Intelligence
# GEMINI_API_KEY=your_gemini_api_key_here
```

---

## 8. Database Architecture: SQLite WAL vs PostgreSQL

LLMShield supports dual database backends on Kali Linux:

### Option A: Embedded SQLite (Default & Recommended for Standalone Kali)
- Zero external services required.
- Automatically configured in Write-Ahead Logging mode (`WAL`) for high concurrent read performance.
- Database resides at `data/llmshield.db`.

### Option B: External PostgreSQL (Enterprise Deployment)
If connecting to an external or local PostgreSQL service:
1. Ensure PostgreSQL is running: `sudo systemctl start postgresql`
2. Update `.env`:
   ```ini
   DATABASE_URL=postgresql+psycopg2://user:pass@localhost:5432/llmshield
   DATABASE_SYNC_URL=postgresql+psycopg2://user:pass@localhost:5432/llmshield
   ```
3. Run migrations: `.venv/bin/python -m alembic upgrade head`

---

## 9. Cryptographic Platform Signing Keys

LLMShield signs all forensic audit checkpoints with an Ed25519 digital signature.
- The private key is provisioned automatically at `data/keys/signing_ed25519.key` (configurable via `SIGNING_KEY_PATH`).
- POSIX permissions are strictly locked to `0600` (`-rw-------`).
- The platform public key is available programmatically via `GET /api/v1/system/public-key`.

---

## 10. Application Startup

LLMShield supports two operating modes on Linux:

### Mode 1: Interactive Foreground Mode
Best for live assessment monitoring and interactive debugging:
```bash
./scripts/linux/start.sh
```
- Listens on `http://127.0.0.1:8000`
- Web Dashboard: `http://127.0.0.1:8000/dashboard`
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs`
- Press `Ctrl+C` for graceful shutdown.

### Mode 2: Background Daemon Mode
Runs LLMShield as a background service:
```bash
./scripts/linux/start.sh --daemon
```
- Spawns background process, writes PID to `data/llmshield.pid`.
- Directs structured server logs to `data/logs/server.log`.
- Automatically verifies process health 2 seconds post-launch.

---

## 11. Health & Readiness Verification

Verify service health from the terminal:
```bash
# Liveness probe
curl -s http://127.0.0.1:8000/health | jq .

# Readiness probe (verifies database connectivity)
curl -s http://127.0.0.1:8000/readiness | jq .
```

*Expected outputs:*
- `/health`: `{"status": "ok", "app": "LLMShield ...", "version": "0.1.0"}`
- `/readiness`: `{"status": "ready", "database": "connected", "version": "0.1.0"}`

---

## 12. Application Shutdown

To stop a running background daemon:
```bash
./scripts/linux/stop.sh
```
- Inspects `data/llmshield.pid` and verifies process identity.
- Dispatches graceful `SIGTERM` allowing active assessment tests to complete.
- Polls for up to 10 seconds, escalating to `SIGKILL` only if unresponsive.
- Cleans up `data/llmshield.pid`.

---

## 13. Operational Health Diagnostics

Execute the diagnostics suite to inspect host environment, storage space, POSIX file permissions, process status, and database integrity:

```bash
./scripts/linux/diagnose.sh
```

For JSON output:
```bash
./scripts/linux/diagnose.sh --json
```

---

## 14. Database Backup & History

LLMShield performs atomic online SQLite backups using SQLite's native backup API:
```bash
./scripts/linux/backup.sh
```

View backup catalog:
```bash
.venv/bin/python scripts/db_admin.py list
```

Verify structural and cryptographic integrity of any backup:
```bash
.venv/bin/python scripts/db_admin.py verify data/backups/llmshield_backup_<timestamp>.db
```

---

## 15. Safe Database Restoration

To restore the database from a verified backup:
```bash
./scripts/linux/restore.sh data/backups/llmshield_backup_<timestamp>.db
```

### Safety Features:
1. Validates structural and cryptographic integrity before touching the active database.
2. Prompts for interactive confirmation (pass `--yes` to skip in automated scripts).
3. Automatically creates a safety snapshot of the active database before restoring (`pre_restore_safety_snapshot_<timestamp>.db`).
4. Enforces `0600` permissions on restored database files.

---

## 16. Security Hardening Recommendations

1. **Loopback Binding:** Keep `HOST=127.0.0.1` unless behind a TLS-terminating reverse proxy (Nginx). Never expose port 8000 directly on public Wi-Fi interfaces during security engagements.
2. **Restrictive Permissions:** Keep permissions at `0700` on `data/`, `data/keys/`, and `0600` on `.env`.
3. **Secret Rotation:** If moving to a new engagement or client, rotate `SECRET_KEY` and regenerate signing keys.

---

## 17. Optional Systemd Service Unit

To run LLMShield as a systemd service managed by systemctl (e.g. for persistent red-team assessment dropboxes):

Create `/etc/systemd/system/llmshield.service`:
```ini
[Unit]
Description=LLMShield Enterprise AI Security Platform
After=network.target

[Service]
Type=simple
User=kali
WorkingDirectory=/home/kali/LLMShield
EnvironmentFile=/home/kali/LLMShield/.env
ExecStart=/home/kali/LLMShield/.venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
LimitNOFILE=65536

# Security Sandboxing
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=/home/kali/LLMShield/data
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now llmshield
```

---

## 18. Troubleshooting Guide

| Issue | Root Cause | Solution |
| :--- | :--- | :--- |
| `ERROR: python3-venv missing` | PEP 668 on Debian/Kali | Run `sudo apt install -y python3-venv` |
| `Port 8000 is already in use` | Another service is using port 8000 | Run `PORT=8080 ./scripts/linux/start.sh` |
| `Database connectivity unavailable (503)` | Corrupted SQLite file or permissions | Run `./scripts/linux/diagnose.sh` to identify cause |
| `Stale PID file detected` | System was abruptly rebooted | Run `./scripts/linux/stop.sh` or remove `data/llmshield.pid` |

---

## 19. Uninstallation & Data Retention

To cleanly uninstall LLMShield while preserving forensic records:
```bash
# 1. Stop server
./scripts/linux/stop.sh

# 2. Archive evidence and database
tar -czvf llmshield_forensic_archive.tar.gz data/ .env

# 3. Clean virtual environment
rm -rf .venv/
```

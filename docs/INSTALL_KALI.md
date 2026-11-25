# Installing LLMShield on Kali Linux / Debian / Ubuntu

This guide documents the native installation, filesystem permission hardening, and operational lifecycle of **LLMShield** on **Kali Linux 2024.x+**, Debian 12+, or Ubuntu 22.04/24.04 LTS.

---

## 1. System Prerequisites

1. Update package manager and install Python 3, venv, and build libraries:
   ```bash
   sudo apt update
   sudo apt install -y python3 python3-venv python3-pip libpq-dev curl
   ```
2. Verify Python version ($\ge 3.11$):
   ```bash
   python3 --version
   ```

---

## 2. Automated Installation

1. Navigate to the LLMShield directory:
   ```bash
   cd /path/to/LLMShield
   ```
2. Ensure the installer is executable and run it:
   ```bash
   chmod +x scripts/linux/*.sh
   ./scripts/linux/install.sh
   ```
3. The script will:
   - Verify Python $\ge 3.11$.
   - Create an isolated virtual environment at `.venv/`.
   - Install all runtime dependencies from `requirements.txt`.
   - Run `scripts/setup.py` (generating `.env`, initializing SQLite WAL, applying Alembic migrations).
   - Enforce strict Linux filesystem permissions (`chmod 700 data/keys` and `chmod 600 .env`).

---

## 3. Server Lifecycle Commands

### Starting the Server
To run in the foreground:
```bash
./scripts/linux/start.sh
```
To run as a detached background daemon:
```bash
./scripts/linux/start.sh --daemon
```
- Web Dashboard: `http://127.0.0.1:8000/dashboard`
- API Documentation: `http://127.0.0.1:8000/docs`
- Logs (when in background): `data/logs/server.log`

### Stopping the Server
```bash
./scripts/linux/stop.sh
```

### Running Operational Diagnostics
```bash
./scripts/linux/diagnose.sh
```

### Creating Database Backup
```bash
./scripts/linux/backup.sh
```

---

## 4. Security & Network Boundary Notes for Kali Linux

- **Loopback Testing:** When targeting local LLM servers (e.g. Ollama, LocalAI, vLLM on `localhost`), set `DEVELOPER_LOCAL_MODE=true` in `.env` or register the target with boundary `INTERNAL_AUTHORIZED`. In `EXTERNAL_DEFAULT` mode, loopback destinations (`127.0.0.1`, `localhost`) are strictly blocked to protect against SSRF.
- **Key Storage:** Cryptographic Ed25519 private keys are stored in `data/keys/`. Only the owner (`chmod 700`) has read/write permissions.

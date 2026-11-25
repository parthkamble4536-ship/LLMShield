# LLMShield — Native Kali Linux Verification Checklist

**Purpose:** Actionable, evidence-driven verification checklist for testing LLMShield on a physical/bare-metal or dedicated virtual machine running Kali Linux.  
**Execution Context:** To be executed by the developer after booting the dedicated Kali Linux machine and cloning the GitHub repository.  
**Current Baseline Status:** **PENDING — DEFERRED UNTIL PHYSICAL KALI MACHINE BOOT**  

---

## 1. Physical Environment & Prerequisite Verification

### Check 1.1: Operating System & Kernel Verification
- **Objective:** Verify native Kali Linux environment and Linux kernel.
- **Command:**
  ```bash
  uname -srm && cat /etc/os-release | grep -E "(PRETTY_NAME|VERSION_ID)"
  ```
- **Expected Result:** Output indicates `Linux ... Kali GNU/Linux Rolling`.
- **Evidence to Capture:** Terminal stdout of `uname` and `os-release`.
- **Status:** `PENDING`

### Check 1.2: Python Runtime Check
- **Objective:** Verify Python version is $\ge 3.11$.
- **Command:**
  ```bash
  python3 --version
  ```
- **Expected Result:** `Python 3.11.x`, `Python 3.12.x`, or `Python 3.13.x`.
- **Evidence to Capture:** Python version string.
- **Status:** `PENDING`

### Check 1.3: Package Prerequisites Installation
- **Objective:** Ensure Debian native build tools and PEP 668 venv packages are installed.
- **Command:**
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-venv python3-pip libpq-dev build-essential curl ca-certificates
  ```
- **Expected Result:** Packages install cleanly with exit code 0.
- **Evidence to Capture:** Apt installation summary.
- **Status:** `PENDING`

---

## 2. Installation & Setup Verification

### Check 2.1: Repository Clone & Script Permissions
- **Objective:** Clone repository and grant executable permissions to Linux scripts.
- **Command:**
  ```bash
  git clone <repository_url> && cd LLMShield && chmod +x scripts/linux/*.sh
  ```
- **Expected Result:** Git working tree clean on branch `main`.
- **Evidence to Capture:** `git status` and `ls -la scripts/linux/`.
- **Status:** `PENDING`

### Check 2.2: Automated Installation Execution
- **Objective:** Run automated installer to provision `.venv`, dependencies, directories, and baseline configuration.
- **Command:**
  ```bash
  ./scripts/linux/install.sh --dev
  ```
- **Expected Result:** All 6 installation steps pass with `[SUCCESS]`.
- **Evidence to Capture:** Full terminal output of `install.sh`.
- **Status:** `PENDING`

### Check 2.3: Installation Idempotency
- **Objective:** Verify that running `install.sh` a second time preserves existing data, `.env`, and signing keys.
- **Command:**
  ```bash
  ./scripts/linux/install.sh
  ```
- **Expected Result:** Skips existing `.env`, preserves database, returns code 0.
- **Evidence to Capture:** Output showing `Existing virtual environment found` and `Existing .env preserved`.
- **Status:** `PENDING`

### Check 2.4: Restrictive POSIX Permissions Audit
- **Objective:** Confirm least-privilege POSIX permissions on sensitive persistence paths.
- **Command:**
  ```bash
  stat -c "%a %n" data data/keys data/backups data/logs .env data/llmshield.db
  ```
- **Expected Result:**
  - `data`, `data/keys`, `data/backups`, `data/logs`: `700` (`drwx------`)
  - `.env`, `data/llmshield.db`: `600` (`-rw-------`)
- **Evidence to Capture:** Terminal output of `stat`.
- **Status:** `PENDING`

---

## 3. Application Lifecycle Management

### Check 3.1: Foreground Interactive Execution
- **Objective:** Verify foreground startup, banner display, and Ctrl+C graceful shutdown.
- **Command:**
  ```bash
  ./scripts/linux/start.sh
  # In terminal: wait 5s, then press Ctrl+C
  ```
- **Expected Result:** Uvicorn starts on `http://127.0.0.1:8000`, traps SIGINT, and exits cleanly.
- **Evidence to Capture:** Server startup and shutdown log output.
- **Status:** `PENDING`

### Check 3.2: Daemon Background Execution
- **Objective:** Verify daemon startup, PID file creation, and health verification loop.
- **Command:**
  ```bash
  ./scripts/linux/start.sh --daemon
  ```
- **Expected Result:** Outputs `LLMShield daemon started successfully (PID: <pid>)`.
- **Evidence to Capture:** Process ID and `cat data/llmshield.pid`.
- **Status:** `PENDING`

### Check 3.3: Duplicate Instance Prevention
- **Objective:** Verify that launching a second instance detects the active daemon and exits safely.
- **Command:**
  ```bash
  ./scripts/linux/start.sh --daemon
  ```
- **Expected Result:** Outputs `LLMShield is already running in background with PID <pid>` with exit code 0.
- **Evidence to Capture:** Duplicate launch terminal output.
- **Status:** `PENDING`

---

## 4. Operational Probes & Live Integration

### Check 4.1: Health & Readiness Probes
- **Objective:** Verify HTTP liveness and database readiness endpoints.
- **Command:**
  ```bash
  curl -s http://127.0.0.1:8000/health && echo "" && curl -s http://127.0.0.1:8000/readiness
  ```
- **Expected Result:**
  - `/health`: `{"status": "ok", "app": "LLMShield ...", "version": "0.1.0"}`
  - `/readiness`: `{"status": "ready", "database": "connected", "version": "0.1.0"}`
- **Evidence to Capture:** HTTP response bodies.
- **Status:** `PENDING`

### Check 4.2: Frontend Dashboard Serving
- **Objective:** Verify that FastAPI serves the single-page frontend.
- **Command:**
  ```bash
  curl -sI http://127.0.0.1:8000/dashboard | grep "HTTP/"
  ```
- **Expected Result:** `HTTP/1.1 200 OK`.
- **Evidence to Capture:** HTTP response header.
- **Status:** `PENDING`

### Check 4.3: Live End-to-End Workflow Execution
- **Objective:** Execute full security assessment cycle on live Kali service.
- **Command:**
  ```bash
  .venv/bin/python scripts/verify_docker_e2e.py
  ```
- **Expected Result:** All 13 workflow stages pass with `100% Success!` (Admin onboarding, simulated target test, 12 findings, ARS score 100.0, forensic chain verified, 4-format reports downloaded).
- **Evidence to Capture:** JSON test summary and stdout.
- **Status:** `PENDING`

---

## 5. Diagnostics, Backup & Recovery

### Check 5.1: Operational Diagnostics
- **Objective:** Execute health diagnostic inspection.
- **Command:**
  ```bash
  ./scripts/linux/diagnose.sh
  ```
- **Expected Result:** All host checks report OK; overall platform health: `HEALTHY`.
- **Evidence to Capture:** Terminal diagnostics report.
- **Status:** `PENDING`

### Check 5.2: Atomic Online Database Backup
- **Objective:** Create consistent database backup and verify file permissions.
- **Command:**
  ```bash
  ./scripts/linux/backup.sh --desc "Physical Kali test backup"
  ```
- **Expected Result:** Backup created in `data/backups/`, permissions set to `0600`.
- **Evidence to Capture:** Backup creation stdout and `ls -l data/backups/`.
- **Status:** `PENDING`

### Check 5.3: Backup Integrity Verification
- **Objective:** Cryptographically and structurally verify the backup archive.
- **Command:**
  ```bash
  .venv/bin/python scripts/db_admin.py verify $(ls -t data/backups/*.db | head -n 1)
  ```
- **Expected Result:** `Integrity Check: ok`, `Foreign Keys: PASS`, `[PASS] Database file is structurally valid`.
- **Evidence to Capture:** Verification tool output.
- **Status:** `PENDING`

### Check 5.4: Safe Database Restoration
- **Objective:** Restore database from backup with pre-verification and safety snapshots.
- **Command:**
  ```bash
  ./scripts/linux/restore.sh $(ls -t data/backups/*.db | head -n 1) --yes
  ```
- **Expected Result:** Pre-verifies archive, creates pre-restore safety snapshot, restores active database, returns code 0.
- **Evidence to Capture:** Terminal stdout of `restore.sh`.
- **Status:** `PENDING`

---

## 6. Shutdown & Full Regression Testing

### Check 6.1: Graceful Daemon Shutdown
- **Objective:** Terminate background daemon cleanly using `stop.sh`.
- **Command:**
  ```bash
  ./scripts/linux/stop.sh
  ```
- **Expected Result:** Sends `SIGTERM`, verifies termination, deletes `data/llmshield.pid`.
- **Evidence to Capture:** Shutdown stdout and `test ! -f data/llmshield.pid && echo "PID cleanly removed"`.
- **Status:** `PENDING`

### Check 6.2: Full Automated Pytest Regression Suite
- **Objective:** Execute full 248-test automated test suite on native Kali hardware.
- **Command:**
  ```bash
  .venv/bin/python -m pytest --cov=backend/app --cov-report=term-missing
  ```
- **Expected Result:** `248 passed`, zero failures, $\ge 88\%$ statement coverage.
- **Evidence to Capture:** Full pytest summary output.
- **Status:** `PENDING`

---

## 7. Verification Sign-Off Table

| Category | Total Checks | PASS | FAIL | BLOCKED | PENDING |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Prerequisites** | 3 | 0 | 0 | 0 | **3** |
| **2. Installation** | 4 | 0 | 0 | 0 | **4** |
| **3. Lifecycle** | 3 | 0 | 0 | 0 | **3** |
| **4. Live Integration**| 3 | 0 | 0 | 0 | **3** |
| **5. Backup & Recovery**| 4 | 0 | 0 | 0 | **4** |
| **6. Shutdown & Tests** | 2 | 0 | 0 | 0 | **2** |
| **Total** | **19** | **0** | **0** | **0** | **19 (Deferred)** |

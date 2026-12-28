# LLMShield — Native Kali Linux Verification Checklist

**Purpose:** Actionable, evidence-driven verification checklist for testing LLMShield on a physical/bare-metal or dedicated virtual machine running Kali Linux.  
**Execution Context:** Executed directly on native Kali GNU/Linux Rolling 2026.4 (`7.3.7+kali.3-amd64`, `x86_64`) in `/home/blaze-talson/.gemini/antigravity/scratch/LLMShield`.  
**Current Verification Status:** **COMPLETE — 19/19 CHECKS PASSED ON KALI LINUX (2026-12-28)**  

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
- **Status:** `PASS` — Observed: `Linux 7.3.7+kali.3-amd64 x86_64`, `Kali GNU/Linux Rolling 2026.4` (`audit/kali/BASELINE_AUDIT.md`).

### Check 1.2: Python Runtime Check
- **Objective:** Verify Python version is $\ge 3.11$.
- **Command:**
  ```bash
  python3 --version
  ```
- **Expected Result:** `Python 3.11.x` through `Python 3.14.x`.
- **Evidence to Capture:** Python version string.
- **Status:** `PASS` — Observed: `Python 3.14.11` (`python3 --version`).

### Check 1.3: Package Prerequisites Installation
- **Objective:** Ensure Debian native build tools and PEP 668 venv packages are installed.
- **Command:**
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-venv python3-pip libpq-dev build-essential curl ca-certificates
  ```
- **Expected Result:** Packages install cleanly with exit code 0.
- **Evidence to Capture:** Apt installation summary.
- **Status:** `PASS` — Verified `git 2.53.0`, `python3 3.14.11`, `python3-venv 3.14.8-1`, `python3-pip 26.3+dfsg-1`, `build-essential 12.13`, `curl 8.24.0~rc2-1`, `ca-certificates 20261130` installed (`libpq-dev` omitted cleanly because `psycopg2-binary==2.9.13` resolves via `cp314` wheel).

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
- **Status:** `PASS` — Cloned `https://github.com/parthkamble4536-ship/LLMShield.git` at baseline `9711082fc2c96e39cb5ed864e333f1af12400fdd` (`main`), set `chmod +x scripts/linux/*.sh`, all 6 scripts pass `bash -n`.

### Check 2.2: Automated Installation Execution
- **Objective:** Run automated installer to provision `.venv`, dependencies, directories, and baseline configuration.
- **Command:**
  ```bash
  ./scripts/linux/install.sh --dev
  ```
- **Expected Result:** All 6 installation steps pass with `[SUCCESS]`.
- **Evidence to Capture:** Full terminal output of `install.sh`.
- **Status:** `PASS` — `./scripts/linux/install.sh --dev` exited `0`, provisioned `.venv` (`Python 3.14.11`), `.venv/bin/llmshield`, `.env`, SQLite WAL DB (`a1b2c3d4e5f6`), and `data/keys/signing_ed25519.key` (`DEF-KALI-001` resolved).

### Check 2.3: Installation Idempotency
- **Objective:** Verify that running `install.sh` a second time preserves existing data, `.env`, and signing keys.
- **Command:**
  ```bash
  ./scripts/linux/install.sh
  ```
- **Expected Result:** Skips existing `.env`, preserves database, returns code 0.
- **Evidence to Capture:** Output showing `Existing virtual environment found` and `Existing .env preserved`.
- **Status:** `PASS` — Re-run `./scripts/linux/install.sh` exited `0`, preserved `.env` (`sha256: f1396b9e...`), signing key (`sha256: 1d0b62ba...`), and SQLite schema.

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
- **Status:** `PASS` — Verified `700` on `data`, `data/keys`, `data/backups`, `data/logs`, and `600` on `.env`, `data/llmshield.db`, `data/keys/signing_ed25519.key`.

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
- **Status:** `PASS` — Bound `http://127.0.0.1:8000`, `/health` and `/readiness` returned `200`, handled signal cleanly (`audit/kali/NATIVE_DEPLOYMENT_REPORT.md`).

### Check 3.2: Daemon Background Execution
- **Objective:** Verify daemon startup, PID file creation, and health verification loop.
- **Command:**
  ```bash
  ./scripts/linux/start.sh --daemon
  ```
- **Expected Result:** Outputs `LLMShield daemon started successfully (PID: <pid>)`.
- **Evidence to Capture:** Process ID and `cat data/llmshield.pid`.
- **Status:** `PASS` — Daemon start polls `/health` up to 15s (`DEF-KALI-003`), creates `0600` PID and log files, and exits `0` once ready.

### Check 3.3: Duplicate Instance Prevention
- **Objective:** Verify that launching a second instance detects the active daemon and exits safely.
- **Command:**
  ```bash
  ./scripts/linux/start.sh --daemon
  ```
- **Expected Result:** Outputs `LLMShield is already running in background with PID <pid>` with exit code 0.
- **Evidence to Capture:** Duplicate launch terminal output.
- **Status:** `PASS` — Exited `0` with `[!] LLMShield is already running in background with PID ...` without launching a second process.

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
- **Status:** `PASS` — `/health` and `/readiness` both returned HTTP `200` with SQLite WAL connectivity (`audit/kali/BACKEND_AND_DATABASE_VERIFICATION.md`).

### Check 4.2: Frontend Dashboard Serving
- **Objective:** Verify that FastAPI serves the single-page frontend.
- **Command:**
  ```bash
  curl -sI http://127.0.0.1:8000/dashboard | grep "HTTP/"
  ```
- **Expected Result:** `HTTP/1.1 200 OK`.
- **Evidence to Capture:** HTTP response header.
- **Status:** `PASS` — `/dashboard` serves `200 OK` on both `GET` and `HEAD` after `DEF-KALI-007` fix (`test_dashboard_supports_get_and_head` & Playwright `/dashboard` load).

### Check 4.3: Live End-to-End Workflow Execution
- **Objective:** Execute full security assessment cycle on live Kali service.
- **Command:**
  ```bash
  .venv/bin/python scripts/verify_docker_e2e.py
  ```
- **Expected Result:** All 13 workflow stages pass with `100% Success!` (Admin onboarding, simulated target test, 12 findings, ARS score 100.0, forensic chain verified, 4-format reports downloaded).
- **Evidence to Capture:** JSON test summary and stdout.
- **Status:** `PASS` — Native API (`29/29` checks) and headless Playwright Chromium GUI (`27/27` checks, PDF/HTML/JSON/CSV downloads) passed on native Kali; `scripts/verify_docker_e2e.py` also passed (`12` findings, `100.0` `CRITICAL`, `ledger_verified=True`) against Docker stack.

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
- **Status:** `PASS` — `./scripts/linux/diagnose.sh` exited `0` reporting `Overall Platform Health Status: HEALTHY` (`Python 3.14.11`, SQLite WAL `ok`, `25` tables, `a1b2c3d4e5f6`, Ed25519 key verified).

### Check 5.2: Atomic Online Database Backup
- **Objective:** Create consistent database backup and verify file permissions.
- **Command:**
  ```bash
  ./scripts/linux/backup.sh --desc "Physical Kali test backup"
  ```
- **Expected Result:** Backup created in `data/backups/`, permissions set to `0600`.
- **Evidence to Capture:** Backup creation stdout and `ls -l data/backups/`.
- **Status:** `PASS` — `./scripts/linux/backup.sh` created online backup `.db` + `.json` SHA-256 manifest with `0600` permissions (`audit/kali/RECOVERY_VERIFICATION.md`).

### Check 5.3: Backup Integrity Verification
- **Objective:** Cryptographically and structurally verify the backup archive.
- **Command:**
  ```bash
  .venv/bin/python scripts/db_admin.py verify $(ls -t data/backups/*.db | head -n 1)
  ```
- **Expected Result:** `Integrity Check: ok`, `Foreign Keys: PASS`, `[PASS] Database file is structurally valid`.
- **Evidence to Capture:** Verification tool output.
- **Status:** `PASS` — `scripts/db_admin.py verify` reported `Integrity Check: ok`, `foreign_keys_ok: true`, SHA-256 manifest matched.

### Check 5.4: Safe Database Restoration
- **Objective:** Restore database from backup with pre-verification and safety snapshots.
- **Command:**
  ```bash
  ./scripts/linux/restore.sh $(ls -t data/backups/*.db | head -n 1) --yes
  ```
- **Expected Result:** Pre-verifies archive, creates pre-restore safety snapshot, restores active database, returns code 0.
- **Evidence to Capture:** Terminal stdout of `restore.sh`.
- **Status:** `PASS` — Verified on isolated disposable DB copy (`restore.sh ... --yes` pre-verified integrity, created safety snapshot, restored with `0600` perms, booted healthy on port `8002`; rejected corrupted `.db` and `'n'` prompt).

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
- **Status:** `PASS` — Fixed zombie-PID wait via `/proc/<pid>/stat` (`DEF-KALI-003`); `stop.sh` completed cleanly in `0.535s` and removed `data/llmshield.pid`.

### Check 6.2: Full Automated Pytest Regression Suite
- **Objective:** Execute full 248-test automated test suite on native Kali hardware.
- **Command:**
  ```bash
  .venv/bin/python -m pytest tests/ --cov=backend/app --cov-report=term-missing -q
  ```
- **Expected Result:** All tests passing, zero failures/skips, $\ge 88\%$ statement coverage.
- **Evidence to Capture:** Full pytest summary output.
- **Status:** `PASS` — **`258 passed, 0 failed, 0 skipped` in `62.08s`, `89%` overall statement coverage (`5,082` statements)** (`audit/kali/REGRESSION_TEST_REPORT.md`).

---

## 7. Verification Sign-Off Table

| Category | Total Checks | PASS | FAIL | BLOCKED | PENDING |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Prerequisites** | 3 | **3** | 0 | 0 | 0 |
| **2. Installation** | 4 | **4** | 0 | 0 | 0 |
| **3. Lifecycle** | 3 | **3** | 0 | 0 | 0 |
| **4. Live Integration**| 3 | **3** | 0 | 0 | 0 |
| **5. Backup & Recovery**| 4 | **4** | 0 | 0 | 0 |
| **6. Shutdown & Tests** | 2 | **2** | 0 | 0 | 0 |
| **Total** | **19** | **19** | **0** | **0** | **0** |

# Phase 10 Stage 2A — Initial Linux Implementation Audit

**Project:** LLMShield  
**Component:** Linux / Kali Lifecycle & Operational Architecture  
**Execution Timestamp:** 2026-11-25 22:15:00 UTC+05:30  
**Audit Scope:** `scripts/linux/`, `backend/app/cli/`, `backend/app/db/recovery.py`, `pyproject.toml`, `requirements.txt`  
**Status:** **AUDIT COMPLETE — GAPS IDENTIFIED & ROADMAP DEFINED**

---

## 1. Executive Summary

A comprehensive architectural and static audit was conducted across all existing Linux deployment scripts and related platform management utilities in LLMShield.

The platform provides a solid foundation established during Phase 9, including Python-based setup runners, atomic SQLite backup/recovery routines, and structured operational diagnostics. However, the bash wrapper scripts in `scripts/linux/` exhibit several operational fragility points when applied to a native Kali Linux / Debian rolling distribution:
1. Missing directory creation for `data/logs` before background redirection in `start.sh`.
2. Lack of process termination verification and graceful timeout escalation in `stop.sh`.
3. Absence of Debian/Kali package prerequisite checks (`python3-venv`, `libpq-dev`, `build-essential`) in `install.sh`.
4. Missing dedicated safe recovery/restore script (`restore.sh`) with confirmation guards.
5. Lack of Linux host-level environment checks (disk space, POSIX permissions, open listening sockets) in `diagnose.sh`.

---

## 2. Inventory of Existing Linux Assets

| File | Purpose | Current Strengths | Identified Fragilities / Gaps |
| :--- | :--- | :--- | :--- |
| `scripts/linux/install.sh` | Automated installer & setup | Checks Python >= 3.11, creates `.venv`, runs `scripts/setup.py`, enforces 0700 on `data/keys`. | Does not check for `python3-venv` (PEP 668 on Debian/Kali), does not verify disk space, does not install pip wheel/setuptools defensively. |
| `scripts/linux/start.sh` | ASGI server startup | Supports `--daemon` background mode, writes PID file `data/llmshield.pid`. | Line 24 creates `mkdir -p data` but NOT `data/logs`; redirecting `> data/logs/server.log` fails if `data/logs` missing. Foreground mode does not check if daemon is already running on port 8000. Does not poll process health after daemon launch. |
| `scripts/linux/stop.sh` | Process termination | Reads `data/llmshield.pid`, sends `SIGTERM`. | Deletes PID file immediately without waiting for process to actually exit. Falls back to `fuser -k` (which sends SIGKILL without warning and requires `psmisc`). Does not verify process identity before sending signals. |
| `scripts/linux/diagnose.sh` | Diagnostics runner | Delegates to `scripts/diagnose.py`. | Relies solely on Python diagnostics; does not inspect Linux host system resources (available disk space, file ownership/permissions on `.env`, socket binding status). |
| `scripts/linux/backup.sh` | Database backup | Delegates to `scripts/db_admin.py backup`. | Works well for backups, but has no companion `restore.sh` for safe, guarded database recovery. |

---

## 3. Detailed Audit Against 12 Core Evaluation Criteria

### 3.1 Idempotency
- **Current State:** `install.sh` invokes `scripts/setup.py`. In `setup_runner.py`, existing `.env` files are preserved unless `--force-env` is passed. Directories are created with `mkdir -p`. System roles are seeded idempotently in PostgreSQL/SQLite.
- **Verdict:** **Mostly Idempotent.** Re-running `install.sh` preserves existing data and keys, but does not verify whether `.venv` pip dependencies need re-checking or updating.

### 3.2 Handling Missing Dependencies
- **Current State:** `install.sh` checks if `python3` command exists. If missing, it outputs an error message suggesting `sudo apt install python3 python3-venv python3-pip`.
- **Verdict:** **Needs Hardening.** On Debian/Kali, `python3` may exist without `python3-venv`. In that case, `python3 -m venv .venv` fails with Debian's standard error. The script should explicitly test `python3 -c "import venv"` and `python3 -c "import ensurepip"` before attempting to create the venv.

### 3.3 Python Version Detection
- **Current State:** Python version is extracted via `python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"` and validated `>= 3.11`.
- **Verdict:** **Pass.** Correctly handles Python 3.11, 3.12, and 3.13 on modern Kali rolling releases.

### 3.4 Virtual Environment & PEP 668 Handling
- **Current State:** Installs exclusively within `.venv`. Avoids global `pip install` or `sudo pip install`.
- **Verdict:** **Pass.** Complies with PEP 668 (`EXTERNALLY-MANAGED` distribution environment on Kali).

### 3.5 Permission Failures & Security Boundaries
- **Current State:** `chmod 700 data/keys` and `chmod 600 .env` are executed at the end of `install.sh`.
- **Verdict:** **Needs Hardening.** Should also protect `data/backups` (0700), `data/logs` (0700), and `data/llmshield.db` (0600) to prevent unprivileged local users from reading forensic ledgers or SQLite WAL files.

### 3.6 Configuration Initialization
- **Current State:** `setup_runner.py` generates a cryptographically strong 256-bit URL-safe `SECRET_KEY` if `.env` does not exist.
- **Verdict:** **Pass.** Preserves existing configuration and ensures high entropy for JWT signing.

### 3.7 Data Preservation
- **Current State:** Setup runner does not overwrite databases or signing keys if already present.
- **Verdict:** **Pass.** Data directories are strictly preserved across installation passes.

### 3.8 Process Detection & Lifecycle Tracking
- **Current State:** `start.sh --daemon` records `$!` in `data/llmshield.pid`.
- **Verdict:** **Fragile.** If a process terminates abnormally, a stale PID file remains. In `stop.sh`, fallback blindly runs `fuser -k 8000/tcp`, which could terminate an unrelated web service if LLMShield is stopped. `stop.sh` must check process command line (`/proc/$PID/cmdline` or `ps -p $PID -o comm=`) to verify the process is indeed Python/uvicorn running LLMShield.

### 3.9 Startup and Shutdown Failure Handling
- **Current State:** In `start.sh`, `nohup` launches the process into background.
- **Verdict:** **Needs Hardening.** `start.sh --daemon` should pause 1–2 seconds and verify that the spawned PID is still alive and responsive, rather than immediately claiming success.

### 3.10 Backup & Recovery Safety
- **Current State:** `scripts/db_admin.py` supports `backup`, `verify`, and `restore`.
- **Verdict:** **Missing Shell Wrapper.** While `backup.sh` exists, administrators on Kali lack a guarded `restore.sh` script with explicit confirmation prompts to prevent catastrophic accidental database overwrites.

### 3.11 Ubuntu vs Debian/Kali Assumptions
- **Current State:** Scripts do not use Ubuntu-specific PPA repositories or systemd assumptions.
- **Verdict:** **Pass.** Shell syntax is generic POSIX/Bash.

### 3.12 Kali Linux Ecosystem Suitability
- **Current State:** Tools rely on standard Python stdlib and wheels.
- **Verdict:** **Compatible.** Kali's standard package repos (`apt install python3 python3-venv python3-pip libpq-dev build-essential`) provide all prerequisites.

---

## 4. Targeted Remediation Plan

1. **Harden `install.sh`:**
   - Add prerequisite checks for `python3-venv` and native build tools.
   - Check available disk space (minimum 500 MB recommended).
   - Enforce POSIX file modes (`0700` on `data/`, `data/keys`, `data/backups`, `data/logs`; `0600` on `.env` and `data/llmshield.db`).
   - Add `--dev` flag option to install development dependencies.
2. **Harden `start.sh`:**
   - Create `data/logs` before background execution.
   - Verify PID health 2 seconds post-launch.
   - Detect if port is already bound before launching.
3. **Harden `stop.sh`:**
   - Verify process ownership/command line before sending signals.
   - Graceful termination loop: send SIGTERM, wait up to 10s, escalate to SIGKILL only if necessary.
   - Clean up PID file only after confirmed exit.
4. **Harden `diagnose.sh`:**
   - Add native Linux host health checks (kernel version, disk space, file permissions, listening ports) alongside Python diagnostics.
5. **Implement `restore.sh`:**
   - Create `scripts/linux/restore.sh` with interactive confirmation, pre-restore safety snapshot, and backup integrity validation.
6. **Create Automated Test Harness:**
   - Develop comprehensive automated tests validating bash script syntax, idempotency, process management, and error handling.

# LLMShield — Backup, Restore & Failure Recovery Verification (Stage G)

**Verification Date:** 2026-12-28  
**Environment:** Native Kali Linux (`Python 3.14.11`, SQLite WAL `data/llmshield.db`)  
**Drill Runner:** `scratch/verify_stage_g.py` (disposable copy isolation preserved live DB intact)  

---

## 1. Backup Verification (`./scripts/linux/backup.sh`)

| Check | Outcome | Observed Evidence |
| :--- | :--- | :--- |
| Atomic online SQLite backup (`sqlite3.Connection.backup`) | **PASS** | Created `data/backups/llmshield_backup_20261228_122351.db` |
| SHA-256 companion manifest | **PASS** | Companion `.json` SHA-256 digest matched `hashlib.sha256()` byte-for-byte |
| Restrictive POSIX permissions (`0600`) | **PASS** | `llmshield_backup_*.db` (`0o600`), `.json` (`0o600`), `data/backups/` (`0o700`) |
| Structural & foreign-key verification (`db_admin.py verify`) | **PASS** | `integrity_check = ok`, `foreign_keys_ok = True`, `25` tables |
| Persistence across application restart | **PASS** | Backup file and SHA-256 unchanged after `start.sh --daemon` / `stop.sh` |

---

## 2. Disposable Restore Verification (`./scripts/linux/restore.sh`)

All restore tests were executed inside an isolated temporary directory copy (`/tmp/llmshield_stage_g_*`) so the active `data/llmshield.db` was never exposed to destructive writes or corruption.

| Check | Outcome | Observed Evidence |
| :--- | :--- | :--- |
| Corrupted backup pre-verification rejection | **PASS** | `restore.sh corrupt_test.db --yes` exited `1` (`Backup verification failed. Aborting restore`) without touching active DB |
| Interactive confirmation guard | **PASS** | Answering `n` to `restore.sh <backup>` cancelled cleanly (`exit 0`) and left mutated DB row intact |
| Pre-restore safety snapshot creation | **PASS** | `pre_restore_safety_snapshot_*.db` automatically created in `data/backups/` prior to restore |
| Database restoration & `0600` hardening | **PASS** | Mutated marker row removed, `PRAGMA integrity_check = ok`, restored DB permissions `0o600` |
| Post-restore application health | **PASS** | Booted daemon on port `8002` against restored DB; `/health` `200` and `/readiness` `200` |

---

## 3. Failure Recovery Verification

| Failure Scenario | Outcome | Observed Evidence |
| :--- | :--- | :--- |
| Corrupt DB file at startup | **PASS** | Uvicorn aborted cleanly during `lifespan` (`exit=3`) without hanging or silent data corruption |
| Database connectivity loss on `/readiness` | **PASS (via Stage I & unit check)** | When Postgres/DB connection fails, `/readiness` returns HTTP `503` without stack traces; *(note: on pooled SQLite `SELECT 1`, existing open connection does not fail until file descriptor/new query fails — verified full container DB stop recovery in Stage I)* |
| Insecure `SECRET_KEY` in `production` mode | **PASS** | `scripts/diagnose.py --json` exited `1` with `overall_status = UNAVAILABLE` (`Security Secret Key: FAIL`) |
| Port `8000` collision | **PASS (Stage B)** | `start.sh --daemon` detected occupied port and exited `1` with explicit error message |
| Stale PID file (`999999`) | **PASS (Stage B)** | `stop.sh` / `start.sh` cleaned stale `data/llmshield.pid` safely without impacting unrelated processes |
| Application restart | **PASS (Stage B & C)** | Clean `stop.sh` (`0.535s`) and `start.sh --daemon`, preserving assessments, targets, and `REVOKED` state |

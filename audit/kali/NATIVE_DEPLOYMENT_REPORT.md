# LLMShield — Native Kali Linux Deployment Report (Stage B)

**Verification Date:** 2026-12-28  
**Target Host:** Kali GNU/Linux Rolling 2026.4 (`7.3.7+kali.3-amd64`, `x86_64`)  
**Python Runtime:** `Python 3.14.11`  
**Repository Commit:** `9711082fc2c96e39cb5ed864e333f1af12400fdd` (`main`)  

---

## 1. Prerequisites Verification (Stage B1)

| Prerequisite | Required | Observed State | Notes |
| :--- | :--- | :--- | :--- |
| Python >= 3.11 | >= 3.11 | `Python 3.14.11` | Installed at `/usr/bin/python3` |
| `python3-venv` | Required (PEP 668) | `3.14.8-1` | Installed; `.venv` isolation functional |
| `python3-pip` | Required | `26.3+dfsg-1` | Installed |
| `git` | Required | `2.53.0` | Installed |
| `build-essential` / `gcc` | Build tools | `12.13` / `4:16.2.0-1` | Installed |
| `curl` / `ca-certificates` | HTTP / TLS | `8.24.0~rc2-1` / `20261130` | Installed |
| `sqlite3` / `jq` | CLI utilities | `3.54.1-2` / `1.8.2-1` | Installed |
| `libpq-dev` | Documented in guide | Not installed | Not required at runtime because `psycopg2-binary==2.9.13` resolved via wheel on `cp314` |
| Disk space | >= 500 MB | `156 GiB` free | Sufficient on `/dev/sda5` |

---

## 2. Linux Script Review (Stage B2)

Reviewed `scripts/linux/{install,start,stop,diagnose,backup,restore}.sh` prior to execution:
- All 6 scripts pass `bash -n` GNU Bash syntax validation (`BASH_SYNTAX_OK`) and enforce `#!/usr/bin/env bash` + `set -euo pipefail`.
- **Issues Identified by Static & Runtime Inspection:**
  1. `install.sh` line 96 runs `pip install -e . --quiet --no-deps 2>/dev/null || true`, silently ignoring editable build failures; `pyproject.toml` lacks `[tool.setuptools.packages.find]`, so setuptools aborts with `Multiple top-level packages discovered in a flat-layout: ['data', 'audit', 'docker', 'backend', 'frontend']` and `.venv/bin/llmshield` is never installed.
  2. `install.sh` line 119 references `data/keys/ed25519_platform.pem`, whereas `.env.example` and `backend/app/core/config.py` use `./data/keys/signing_ed25519.key` (the Python code still enforces `0600` directly in `crypto.py:save_private_key`).
  3. `install.sh --dev` installs unpinned `pytest pytest-asyncio pytest-cov pytest-mock ruff mypy` instead of `-r requirements-dev.txt`, pulling `pytest 9.2.0` and `pytest-asyncio 1.5.0` rather than `<9.0` / `<0.25`.
  4. `start.sh --daemon` waits a fixed `sleep 2` and only checks `kill -0`, returning success before Uvicorn finishes cold-start seeding and port binding (~3–4s on this host).
  5. `stop.sh` and `start.sh` rely solely on `kill -0 "$PID"`, which returns `0` for `Z` (zombie/defunct) processes when PID 1 does not reap orphaned children, causing `stop.sh` to wait 10s and falsely escalate to `SIGKILL` even after Uvicorn exited cleanly.

---

## 3. Clean Native Installation (`./scripts/linux/install.sh --dev`) (Stage B3)

Executed `./scripts/linux/install.sh --dev` inside `/home/blaze-talson/.gemini/antigravity/scratch/LLMShield`:
- Exit code: `0` (Duration: `2m41s` including PyPI wheel downloads).
- Virtual environment created at `.venv` (`Python 3.14.11`).
- Runtime + dev packages installed cleanly inside `.venv` (including `fastapi==0.141.1`, `uvicorn==0.52.4`, `pydantic==2.13.5`, `pydantic_core==2.46.5`, `SQLAlchemy==2.1.10`, `cryptography==46.0.7`, `psycopg2-binary==2.9.13`, `reportlab==5.0.1`, `google-genai==1.75.0`, `PyYAML==6.0.5`, `pytest==9.2.0`).
- `scripts/setup.py` executed all 7 setup stages (`[OK]`):
  - Created directories `data`, `data/keys`, `data/backups`, `data/logs` with `0700` permissions.
  - Generated `.env` from `.env.example` with a random 64-hex-char `SECRET_KEY` and `0600` permissions.
  - Initialized SQLite database `data/llmshield.db` in `WAL` mode and applied all 3 Alembic migrations (`7b143006c75b` -> `9a2b3c4d5e6f` -> `a1b2c3d4e5f6`).
  - Generated Ed25519 signing key `data/keys/signing_ed25519.key` (Public prefix: `c208a8141f85a7f6...`) with `0600` permissions.
  - Seeded 5 system RBAC roles and 12 permissions.
- **Defect Confirmed:** `.venv/bin/llmshield` CLI console script was not created due to the `pyproject.toml` flat-layout discovery error.

### Verified File Permissions
```text
600 .env
700 data
700 data/keys
700 data/backups
700 data/logs
600 data/llmshield.db
600 data/keys/signing_ed25519.key
```

---

## 4. Installer Idempotency Verification (Stage B4)

Re-ran `./scripts/linux/install.sh` (without `--force-env`):
- Exit code: `0`.
- `Environment Configuration (.env)` reported `[SKIPPED] Existing .env preserved`.
- Verified SHA-256 digests and database state before and after re-execution:
  - `.env` SHA-256 unchanged: `f1396b9e141f98dbb6bf2468e600f8e5603b8c1702397cbecc6a91c2d0cddbb9`
  - `data/keys/signing_ed25519.key` SHA-256 unchanged: `1d0b62ba138120ebe6bf64920032ef1721d3f0bb5342b6adadffbfb8dc63d40b`
  - SQLite schema unchanged: `5` roles, `12` permissions, Alembic head `a1b2c3d4e5f6`.

---

## 5. Native Lifecycle & Deployment Acceptance (Stage B5)

| Test Case | Command / Method | Result | Observed Evidence |
| :--- | :--- | :--- | :--- |
| 1. Foreground startup | `./scripts/linux/start.sh` | **PASS** | Bound `127.0.0.1:8000` at 4s; `/health` & `/readiness` returned 200; terminated cleanly on signal |
| 2. Daemon startup | `./scripts/linux/start.sh --daemon` | **PASS** | Created `data/llmshield.pid` (with `0600` perms after remediation), wrote `data/logs/server.log` (`0600`), and polls `GET /health` up to 15s (`DEF-KALI-003` fixed) |
| 3. Duplicate-start prevention | Second `./scripts/linux/start.sh --daemon` | **PASS** | Exited `0` with `[!] LLMShield is already running in background with PID 33` |
| 4. PID tracking | `cat data/llmshield.pid` + `ps -p` | **PASS** | PID matched active `.venv/bin/python -m uvicorn backend.app.main:app` process |
| 5. Process identity check | Foreign `python3` PID written to `data/llmshield.pid` | **PASS** | `stop.sh` warned `does not appear to be LLMShield. Skipping kill.` and left foreign process alive |
| 6. Stale PID cleanup | `999999` written to `data/llmshield.pid` | **PASS** | `stop.sh` detected stale PID and removed `data/llmshield.pid` |
| 7. Graceful shutdown | `./scripts/linux/stop.sh` | **PASS (Post-Remediation)** | Initially hung 10s on zombie (`Z`) PID (`DEF-KALI-003`); fixed via `/proc/<pid>/stat` `is_pid_active()` check and re-verified clean exit in `0.535s` |
| 8. Port conflict handling | Socket bound to `127.0.0.1:8000`, then `start.sh --daemon` | **PASS** | Exited `1` with `ERROR: Port 8000 on 127.0.0.1 is already in use by another process.` |
| 9. Restart behavior | `start.sh --daemon` -> `stop.sh` -> `start.sh --daemon` | **PASS (with note)** | Fresh PID (`114`) launched cleanly; immediate zero-wait curl failed before startup window completed (~2–4s) |
| 10. Logging | Inspect `data/logs/server.log` | **PASS** | Structured JSON logs recorded startup, WAL mode, signing key hex (public only), RBAC seeding, and HTTP requests; zero secrets logged |
| 11. Diagnostics | `./scripts/linux/diagnose.sh` & `--json` | **PASS** | Reported `Overall Platform Health Status: HEALTHY`, Python `3.14.11`, SQLite WAL `ok` (`25` tables), Alembic `a1b2c3d4e5f6`, Ed25519 key verified |
| 12. Native API & Dashboard endpoints | `curl` to `/health`, `/readiness`, `/dashboard`, `/docs`, `/api/v1/system/public-key` | **PASS (Post-Remediation)** | `GET /health` `200`, `GET /readiness` `200`, `GET/HEAD /dashboard` `200` (`DEF-KALI-007` fixed), `GET /docs` `200`, `GET /api/v1/system/public-key` `200` |

---

## 6. Stage B Verdict (Post-Remediation Update)

Native Kali installation, database/key initialization, idempotency, diagnostics, and API/dashboard serving succeeded on `Python 3.14.11`. All deployment-related defects identified during Stage B — `DEF-KALI-001` (`pyproject.toml` flat-layout / `.venv/bin/llmshield` CLI install / `*.key` `0600` hardening), `DEF-KALI-003` (`start.sh` readiness polling + `0600` PID/log permissions + `stop.sh` `/proc/<pid>/stat` zombie guard), and `DEF-KALI-007` (`HEAD /dashboard` support) — were subsequently remediated and re-verified (`0.535s` clean shutdown, immediate `/health` `200`, `.venv/bin/llmshield version` & `diagnostics --json` exit `0`). See `audit/kali/DEFECT_REGISTER.md` for full closure evidence.

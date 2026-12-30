# LLMShield — Native Kali Linux Baseline Audit (Stage A)

**Audit Date:** 2026-12-28  
**Auditor Role:** Principal Linux Deployment Engineer / Security & QA Lead  
**Repository:** `https://github.com/parthkamble4536-ship/LLMShield.git`  
**Local Clone Path:** `/home/blaze-talson/.gemini/antigravity/scratch/LLMShield`  
**Target Branch:** `main`  

---

## 1. Environment Information

All measurements below were collected directly on the target Kali Linux system prior to dependency installation or code changes:

| Metric | Observed Value |
| :--- | :--- |
| **Distribution** | Kali GNU/Linux Rolling (`ID=kali`, `VERSION_ID="2026.4"`, `VERSION_CODENAME=kali-rolling`) |
| **Kernel** | `7.3.7+kali.3-amd64` (`#1 SMP PREEMPT_DYNAMIC Kali 7.3.7-1kali4 (2026-12-14)`) |
| **Architecture** | `x86_64` (8 logical CPUs, AMD Ryzen 5 3500U with Radeon Vega Mobile Gfx) |
| **Python Runtime** | `Python 3.14.11` (`/usr/bin/python3`) |
| **Python Packaging** | `python3-venv` (`3.14.8-1`), `python3-pip` (`26.3+dfsg-1`) |
| **Memory** | `5.7 GiB` total (`2.1 GiB` available), `5.9 GiB` swap |
| **Disk Space** | `156 GiB` available on `/dev/sda5` (`189 GiB` total, `14%` used) |
| **Git** | `git version 2.53.0` |
| **Build & CLI Tools** | `build-essential` (`12.13`), `gcc` (`4:16.2.0-1`), `curl` (`8.24.0~rc2-1`), `ca-certificates`, `jq` (`1.8.2-1`), `sqlite3` (`3.54.1-2`) |
| **Docker Tooling** | `docker` (`28.5.2+dfsg4`), `docker compose` (`2.40.3-3`), `docker-buildx` (`0.29.1+ds1-4`) installed; daemon unreachable in sandboxed shell (`/var/run/docker.sock` absent in sandbox — host daemon state deferred to Stage I) |
| **Desktop / Browser Tools** | `/usr/bin/firefox`, `/usr/bin/libreoffice` installed; `chromium`, `google-chrome`, `playwright`, `poppler-utils`, `shellcheck` not installed |

---

## 2. Repository & Git Commit Baseline

- **Active Branch:** `main` (`HEAD -> main, origin/main, origin/HEAD`)
- **Current Commit:** `9711082fc2c96e39cb5ed864e333f1af12400fdd`
- **Commit Author & Date:** `parth.kamble <parth.kamble4536@gmail.com>`, `2026-12-27 01:28:35 +0530`
- **Commit Message:** `docs(audit): complete Windows functional stabilization and Stage B Docker verification`
- **Working Tree Status:** Clean prior to creating this baseline audit
- **Historical Windows Commit Confirmation:** `9711082fc2c96e39cb5ed864e333f1af12400fdd` is present and is the exact tip of `origin/main`
- **`.github/` Configuration:** Absent (`.github/` directory does not exist in the repository)

---

## 3. Existing Deployment Architecture & Documentation Comparison

### Application Architecture (Verified Against Source)
- **Backend:** FastAPI ASGI application (`backend/app/main.py`) with 14 modular routers under `/api/v1` (`health`, `auth`, `dashboard`, `organizations`, `targets`, `audit_logs`, `assessments`, `reports`, `test_suites`, `forensics`, `replay`, `regression`, `advisory`) plus top-level `/health`, `/readiness`, `/dashboard`, `/app`, and `/docs`.
- **Persistence:** SQLAlchemy 2.x sync + async engines (`backend/app/db/session.py`) with Alembic migrations (`backend/alembic/versions/` — 3 revisions up to `a1b2c3d4e5f6`). Defaults to SQLite WAL (`sqlite+aiosqlite:///./data/llmshield.db` / `sqlite:///./data/llmshield.db`); Docker uses PostgreSQL 16 + Redis 7 (`compose.yaml`).
- **Frontend:** Standalone vanilla HTML5 / CSS3 / ES6 SPA mounted directly from `backend/app/static/` (`index.html`, `css/dashboard.css`, `js/api.js`, `js/app.js`), requiring no Node.js build toolchain (`frontend/package.json` is metadata only).
- **Security & Forensics:** Argon2id password hashing, JWT Bearer tokens (`Authorization` header only; query-token auth removed in `a6e5d84`), RBAC permission checks, SHA-256 hash-chained forensic ledger with RFC 8785 JCS and Ed25519 signatures, two-tier SSRF policy, and optional Gemini AI advisory layer with deterministic offline fallback.
- **Reporting:** Multi-format renderer (`backend/app/reporting/renderers/`) producing ReportLab PDF (with XML entity escaping), standalone HTML, canonical JSON, and formula-safe CSV.

### Existing Linux Support (Verified Against Source)
- **Shell Scripts (`scripts/linux/`):** `install.sh`, `start.sh`, `stop.sh`, `diagnose.sh`, `backup.sh`, `restore.sh`. All 6 pass `bash -n` syntax validation on Kali.
- **Python CLI Runners:** `scripts/setup.py` (`backend/app/cli/setup_runner.py`), `scripts/diagnose.py` (`backend/app/cli/diagnostics.py`), `scripts/db_admin.py` (`backend/app/db/recovery.py`), `scripts/verify_docker_e2e.py`.
- **Documentation:** `docs/KALI_LINUX_DEPLOYMENT.md`, `docs/KALI_NATIVE_VERIFICATION_CHECKLIST.md` (all 19 checks currently `PENDING`), `docs/INSTALL_KALI.md`.
- **Containerization:** Multi-stage `Dockerfile` (`python:3.13-slim`, UID `10001`), `compose.yaml` (`internal-net` marked `internal: true`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`), `docker-compose.prod.yaml`, `docker/entrypoint.sh`.

### Test Suite Baseline
- **Test Files Inventory:** 50 `test_*.py` files across `tests/unit` (26), `tests/api` (17), `tests/integration` (4), `tests/release` (2), and `tests/security` (1).
- **Historical Windows Baseline (Unverified on Kali yet):** 253 passed, 0 failed, 0 skipped, 88% statement coverage (5,536 statements).
- **Kali Execution Status:** Not yet executed; runtime test verification will begin after Stage B native `.venv` installation.

---

## 4. Identified Risks, Missing Prerequisites & Initial Findings

### Missing Prerequisites
1. **`libpq-dev` not installed:** Listed in `docs/KALI_LINUX_DEPLOYMENT.md`; needed if `psycopg2-binary` compiles from source on Python 3.14.
2. **Browser automation / PDF CLI tools absent:** `playwright`, `chromium`, `poppler-utils`, and `shellcheck` are not currently installed (Firefox and LibreOffice are present; Playwright or system browser tooling will be evaluated for Stage D).
3. **Docker daemon & Git auth unavailable inside sandbox:** `/var/run/docker.sock` and user Git credentials (`~/.config/gh`, `~/.git-credentials`, `~/.ssh`) are not exposed inside the sandboxed execution context; host access will be checked when required.

### Technical Risks & Initial Findings (Observed by Static Inspection — To Verify at Runtime)
1. **[RISK-01 / High] Python 3.14.11 Compatibility:** `pyproject.toml`, `README.md`, `Dockerfile`, and `docs/KALI_LINUX_DEPLOYMENT.md` target Python 3.11–3.13, while Kali Rolling 2026.4 defaults to **Python 3.14.11**. Wheel availability (`pydantic-core`, `psycopg2-binary`, `cryptography`, `argon2-cffi`, `greenlet`, `httptools`) and Python 3.14 behavioral differences must be tested immediately in Stage B.
2. **[FINDING-01 / Medium] `PyYAML` Missing from Install Specifications:** `tests/unit/test_docker_config.py` imports `yaml` (`PyYAML`). `PyYAML==6.0.4` is listed in `requirements.lock`, but omitted from `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`, and `scripts/linux/install.sh --dev`. Running `./scripts/linux/install.sh --dev` in a clean `.venv` may fail `test_docker_config.py` unless `PyYAML` is a transitive dependency or explicitly installed.
3. **[FINDING-02 / Medium] Signing Key Path Mismatch Across Config vs. Linux Docs/Scripts:** `.env.example` and `backend/app/core/config.py` default `SIGNING_KEY_PATH` to `./data/keys/signing_ed25519.key`, whereas `scripts/linux/install.sh` (line 119), `compose.yaml`, `docker/.env.example`, and `docs/KALI_LINUX_DEPLOYMENT.md` reference `ed25519_platform.pem`.
4. **[FINDING-03 / Medium] Silent Editable Install Suppression in `install.sh`:** `scripts/linux/install.sh` line 96 runs `pip install -e . --quiet --no-deps 2>/dev/null || true`, masking installation errors.
5. **[FINDING-04 / Potential Security/Logic Defect] Startup Target Re-Authorization Override:** `backend/app/main.py` calls `seed_target_authorizations(session)` on every startup, and `backend/app/services/organization_service.py` grants a fresh `ACTIVE` `INTERNAL_ADMIN_OVERRIDE` authorization to *any* target lacking an `ACTIVE` grant — potentially silently re-authorizing targets that were intentionally `REVOKED` or `EXPIRED` once the server restarts.
6. **[FINDING-05 / Security Review Item] Unconditional Default Accounts Seeding:** `seed_default_users_and_organization(session)` creates fixed accounts (`admin`/`AdminPass123!`, `lead`/`LeadPass123!`, `auditor`/`AuditorPass123!`) at every startup, including when `ENVIRONMENT=production`.
7. **[FINDING-06 / Minor] Docs Clone URL Placeholder:** `docs/KALI_LINUX_DEPLOYMENT.md` uses `https://github.com/your-org/LLMShield.git` instead of the actual repository URL, and `restore.sh` / `recovery.py` safety snapshot timestamps lack sub-second disambiguation (`%f`) when executed twice within one second.
8. **[GAP-01 / CI/CD] No `.github/workflows/` CI Pipeline:** No automated GitHub Actions workflows exist yet.

---

## 5. Proposed Milestone Plan

| Milestone | Scope | Verification Gate |
| :--- | :--- | :--- |
| **Milestone 1** | Native Kali installation, prerequisite resolution, Python 3.14 compatibility fix (if needed), idempotency, lifecycle scripts (`start.sh`, `stop.sh`, `diagnose.sh`) | Gate A (Native Kali) |
| **Milestone 2** | Complete Backend, Database (SQLite WAL, Alembic, FK, persistence), Auth, RBAC, Tenant Isolation, Target/Assessment/Findings/Replay/Forensics API verification | Gate B (API/Backend) |
| **Milestone 3** | Real browser GUI acceptance across all views, 4 viewports (1920/1366/1024/768), and independent PDF/HTML/JSON/CSV download validation | Gate B (GUI/Reports) |
| **Milestone 4** | Defect remediation (`audit/kali/DEFECT_REGISTER.md`), regression tests, and full pytest suite (`0` failures, coverage maintained/improved) | Gate C (Regression) |
| **Milestone 5** | Backup, restore, failure recovery drills, and security/permissions hardening review (`SECURITY_REVIEW.md`, `RECOVERY_VERIFICATION.md`) | Gate C (Reliability) |
| **Milestone 6** | Linux Docker Compose build, runtime, network/container security controls, persistence, and live E2E verification | Gate D (Docker) |
| **Milestone 7** | GitHub Actions CI/CD workflow creation, push, and live GitHub Actions run inspection | Gate E (CI/CD) |
| **Milestone 8** | Final documentation synchronization (`PROJECT_STATUS.md`, `docs/`, `audit/kali/`) and release acceptance | Final Acceptance |

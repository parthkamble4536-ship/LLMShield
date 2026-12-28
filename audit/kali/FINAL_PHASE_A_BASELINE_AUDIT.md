# LLMShield — Phase A Baseline Audit & Enterprise Findings Register

**Audit Date:** 2026-12-28  
**Host Environment:** Kali GNU/Linux Rolling `2026.4` (`7.3.7+kali.3-amd64`, `x86_64`, `Python 3.14.11`)  
**Workspace Path:** `/home/blaze-talson/.gemini/antigravity/scratch/LLMShield`  
**Official Remote:** `https://github.com/parthkamble4536-ship/LLMShield.git`  

---

## 1. Phase A — Git State & Commit Ancestry Verification

- **Current Branch:** `main` (`[origin/main: ahead 5]`, clean working tree)
- **Local Tag List:** None (`git tag -l` empty)
- **Remote Baseline (`origin/main`, verified via `git ls-remote origin HEAD`):** `9711082fc2c96e39cb5ed864e333f1af12400fdd` (`docs(audit): complete Windows functional stabilization and Stage B Docker verification`)
- **Local `HEAD`:** `181283123d227c7c670c449523a019d945fa4252`
- **Verified Unpushed Milestone Commits Descending Directly from `9711082` (Preserved Intact):**
  1. `abc800d84ea33d6c2bffda91ee757ff2b95564c3` — `fix(linux): harden native Kali packaging, installer permissions, and daemon lifecycle`
  2. `d1995dbeb73c0b6bf562518189b7ad88c177cbc4` — `fix(backend): preserve revoked authorizations on restart and fix SSRF transport and validator logger`
  3. `f4196f3325cf1ad6a809347f353e33d570bde63a` — `fix(ui,reporting): resolve PDF cover overlap, report filters, dashboard HEAD route, and XSS-safe handlers`
  4. `0669ab55cafa2ffe071b2ae377df3998dd87bfab` — `fix(db): enable SQLAlchemy pool_pre_ping for PostgreSQL connection recovery`
  5. `181283123d227c7c670c449523a019d945fa4252` — `ci,docs: add GitHub Actions workflow and publish Kali Linux verification reports`
- **GitHub Actions Workflow Present Locally:** `.github/workflows/ci.yml` (`test` matrix `3.11`–`3.14`, `quality-and-security`, `docker-build`).

---

## 2. Coverage Baseline Comparison (Windows `5,536` vs. Kali `5,082` Statements)

Verified empirical cause of statement-count difference across identical `backend/app/` code:
- Historical Windows run used Python `3.13.3` where PEP 649 was not active and `dataclass` / Pydantic attribute type annotations were tracked as executed module-level statements (e.g., `backend/app/reporting/models.py` reported `94` statements in `audit/phase-8-security/PHASE_8_REGRESSION_REPORT.md` vs. `36` statements on Kali Python `3.14.11` with `coverage 7.18.1` because Python 3.14 defers annotations into lazy `__annotate__` functions).
- Zero tests were removed (`253` baseline tests grew to `258` with `+5` Kali regression tests), and overall coverage improved from `88%` to `89%`.

---

## 3. Verified Phase B / C / G / I / L Actionable Findings

1. **[SEC-01 / HIGH] Dependency Vulnerabilities (`pip-audit -r requirements.txt`):**
   - `cryptography==46.0.7`: `7` advisories (`GHSA-537c-gmf6-5ccf`, `PYSEC-2026-3552` / `CVE-2026-69247`, `PYSEC-2026-3553` / `CVE-2026-69249`, `PYSEC-2026-3554` / `CVE-2026-69248`), fixed in `<=50.0.0` (PyPI latest: `51.0.1`).
   - `pyjwt==2.10.1`: `22` advisories covering `17` distinct IDs (`16` fixed in `<=2.15.0`, PyPI latest: `2.15.1`; `PYSEC-2025-183` / `CVE-2025-45768` disputed by upstream with no fix version).
   - `pillow==13.0.0` (transitive via `reportlab`): `CVE-2026-137940` (`fix_versions: []`, `13.0.0` is PyPI latest; limited to `ImageMath` TIFF `INT32_MIN % -1`, unused by LLMShield).
2. **[SEC-02 / HIGH] Unconditional Demo User Auto-Seeding & Auto-Login in Production:**
   - `backend/app/main.py` calls `seed_default_users_and_organization()` unconditionally on startup in all environments, creating `admin@llmshield.ai`/`AdminPass123!`, `lead@llmshield.ai`/`LeadPass123!`, and `auditor@llmshield.ai`/`AuditorPass123!`.
   - `backend/app/static/js/app.js` auto-logs in as `admin@llmshield.ai` and `index.html` `#authModal` exposes only quick-login demo buttons without a standard username/password form.
3. **[SEC-03 / MEDIUM] Authentication Failure Returns HTTP `400` Instead of `401`:**
   - `backend/app/services/auth_service.py` raises `LLMShieldError` (mapped to `400` by `main.py`) on invalid credentials and inactive accounts instead of HTTP `401 Unauthorized` with `WWW-Authenticate: Bearer`.
4. **[DOCKER-01 / MEDIUM] Host Port Exposure (`0.0.0.0:8000`) & `APP_ENV`/`ENVIRONMENT` Mismatch:**
   - `compose.yaml` binds `"${API_PORT:-8000}:8000"` on all host interfaces by default instead of `${API_BIND_HOST:-127.0.0.1}:${API_PORT:-8000}:8000`.
   - `compose.yaml`, `docker-compose.prod.yaml`, and `docker/.env.example` define `APP_ENV=production` while `backend/app/core/config.py` reads `ENVIRONMENT`, causing containerized runs to default to `environment="development"`.
   - `backend/app/cli/diagnostics.py` checks only `DEFAULT_INSECURE_SECRET` and misses Compose placeholder `change_me_super_secret_enterprise_jwt_key_32bytes`.
   - Infrastructure observation: `llmshield-redis` runs isolated on `internal-net`, while `backend/app/` does not connect to Redis (`REDIS_URL` is unused in Python runtime).
5. **[CI-01 / LOW] CI Workflow Hardening & Local Validation:**
   - `.github/workflows/ci.yml` references major tags (`@v4`, `@v5`) without SHA pinning and sets `continue-on-error: true` on `pip-audit` instead of targeted ignore flags or strict validation once dependencies are patched.
6. **[DOC-01 / LOW] Documentation Drift Across `README.md` & Reference Guides:**
   - `README.md` advertises 5 test suites (actual `registry.py`: 4 suites / 12 tests), Python `3.11–3.13` (supported `3.11–3.14`), placeholder `<repo-url>`, and `APP_ENV`/deprecated env vars appear in older guides (`ADMIN_GUIDE.md`, `API_REFERENCE.md`, `USER_GUIDE.md`, `DEPLOYMENT_DOCKER.md`).

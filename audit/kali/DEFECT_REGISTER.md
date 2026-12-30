# LLMShield — Kali Verification Defect Register (Stage E)

**Audit Baseline Commit:** `9711082fc2c96e39cb5ed864e333f1af12400fdd` (`main`)  
**Target Platform:** Kali GNU/Linux Rolling `2026.4` (`Python 3.14.11`)  

---

## Defect Summary Table

| ID | Severity | Module | Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| **DEF-KALI-001** | **P1** | `pyproject.toml`, `scripts/linux/install.sh`, `requirements-dev.txt` | **FIXED & VERIFIED** | Editable package install (`pip install -e .`) failed on flat-layout discovery; `install.sh` masked failure; `PyYAML` missing from dev requirements |
| **DEF-KALI-002** | **P1** | `backend/app/services/organization_service.py` | **FIXED & VERIFIED** | `seed_target_authorizations()` silently re-authorized `REVOKED` targets on server restart |
| **DEF-KALI-003** | **P2** | `scripts/linux/{install,start,stop}.sh` | **FIXED & VERIFIED** | `install.sh` targeted wrong key name; `start.sh --daemon` exited before `/health` ready; `stop.sh`/`start.sh` treated zombie (`Z`) processes as alive |
| **DEF-KALI-004** | **P2** | `backend/app/static/js/app.js` | **FIXED & VERIFIED** | Inline `onclick` handlers embedded escaped display strings (`t.name`, `f.title`), breaking JS syntax when containing apostrophes `'` |
| **DEF-KALI-005** | **P2** | `backend/app/reporting/renderers/pdf.py` | **FIXED & VERIFIED** | Cover page ARS score (`28pt`) overlapped `"Aggregate Risk Score (ARS)"` vertically |
| **DEF-KALI-006** | **P2** | `backend/app/reporting/renderers/{json_csv,html}.py` | **FIXED & VERIFIED** | `render_csv()` omitted `summary` key for finding advisories; `render_html()` used `onkeyup` instead of `oninput` |
| **DEF-KALI-007** | **P3** | `backend/app/static/js/{api,app}.js`, `backend/app/main.py` | **FIXED & VERIFIED** | `showToast()` interpolated HTML via `innerHTML`; Forensics/Replay defaulted to `ABORTED` assessment; `HEAD /dashboard` returned `405` |
| **DEF-KALI-008** | **P1** | `backend/app/adapters/network/transport.py` | **FIXED & VERIFIED** | `SSRFSyncNetworkBackend` / `SSRFAsyncNetworkBackend` inherited abstract `httpcore` base classes (`NotImplementedError`) and passed invalid `limits=` kwarg (`TypeError`), breaking all live `OPENAI_COMPATIBLE` connections |
| **DEF-KALI-009** | **P2** | `backend/app/testing/validators.py` | **FIXED & VERIFIED** | `get_validator()` referenced undefined `logger` (`NameError`) on unknown validator fallback |
| **DEF-KALI-010** | **P2** | `backend/app/db/session.py` | **FIXED & VERIFIED** | Missing `pool_pre_ping=True` on SQLAlchemy engines caused stale PostgreSQL connections to fail `/readiness` (`503`) after DB container restart |
| **DEF-KALI-011** | **P1** | `requirements.txt`, `pyproject.toml`, `requirements.lock`, `sbom.json` | **FIXED & VERIFIED** | Pinned `cryptography==46.0.7` & `pyjwt==2.10.1` carried `29` known CVEs; upgraded cleanly to `cryptography==51.0.1` & `PyJWT==2.15.1` |
| **DEF-KALI-012** | **P1** | `backend/app/{main.py,core/config.py,services/organization_service.py,cli/diagnostics.py}`, `backend/app/static/` | **FIXED & VERIFIED** | Demo accounts (`admin@llmshield.ai` etc.) & auto-login ran unconditionally in production; gated behind `demo_accounts_enabled` + added Sign-In/Register UI |
| **DEF-KALI-013** | **P2** | `backend/app/{core/exceptions.py,services/auth_service.py,main.py}`, `backend/app/static/js/api.js` | **FIXED & VERIFIED** | Invalid/inactive login returned HTTP `400` instead of `401 Unauthorized` with `WWW-Authenticate: Bearer` |
| **DEF-KALI-014** | **P2** | `compose.yaml`, `docker-compose.prod.yaml`, `docker/.env.example`, `backend/app/core/config.py` | **FIXED & VERIFIED** | Compose exposed `0.0.0.0:8000` by default & used `APP_ENV` / `${ENVIRONMENT}`, causing host dev `.env` to downgrade Docker containers to `development` |

---

## Detailed Defect Resolution Records

### DEF-KALI-001 (P1 — Packaging / Editable Install & Dev Dependencies)
- **Affected Modules:** `pyproject.toml`, `scripts/linux/install.sh`, `requirements-dev.txt`
- **Reproduction:** Run `.venv/bin/llmshield --help` after `./scripts/linux/install.sh --dev` on baseline `9711082`.
- **Root Cause:** `pyproject.toml` omitted `[tool.setuptools.packages.find]` (`include = ["backend*"]`), causing setuptools flat-layout error while `install.sh` suppressed stderr (`2>/dev/null || true`). `requirements-dev.txt` lacked `pyyaml` and capped `pytest<9.0.0` despite Python 3.14 compatibility.
- **Fix Applied:** Added `[tool.setuptools.packages.find]` (`where = ["."]`, `include = ["backend*"]`) and Python 3.14 classifier to `pyproject.toml`; updated `requirements-dev.txt` (`pyyaml>=6.0.0,<7.0.0`, `pytest>=8.2.0,<10.0.0`, `pytest-asyncio>=0.23.0,<2.0.0`, `pytest-cov>=5.0.0,<8.0.0`); updated `install.sh` to install `-e . --no-deps --no-build-isolation` without error masking and use `requirements-dev.txt`.
- **Regression Test:** `tests/release/test_linux_readiness.py::TestLinuxScriptIntegrity::test_install_script_safeguards`
- **Verification Result:** **PASS** — `./scripts/linux/install.sh --dev` exits `0`; `.venv/bin/llmshield version` and `diagnostics --json` succeed.

### DEF-KALI-002 (P1 — Revoked Target Authorization Bypass on Restart)
- **Affected Module:** `backend/app/services/organization_service.py` (`seed_target_authorizations`)
- **Reproduction:** Register target, authorize, revoke (`REVOKED`), restart daemon (`stop.sh && start.sh --daemon`), query `GET /api/v1/targets/{id}`.
- **Root Cause:** `seed_target_authorizations()` checked only `filter_by(target_id=target.id, status="ACTIVE").first()`, creating a fresh `ACTIVE` `INTERNAL_ADMIN_OVERRIDE` grant whenever no active grant existed.
- **Fix Applied:** Updated `seed_target_authorizations()` to check `filter_by(target_id=target.id).first()` regardless of status, seeding only targets with zero authorization history.
- **Regression Test:** `tests/api/test_targets_api.py::test_seed_target_authorizations_preserves_revoked_target`
- **Verification Result:** **PASS** — Live Stage C restart test (`verify_stage_c.py`) confirmed revoked target remains `REVOKED` across daemon restart; pytest regression passes.

### DEF-KALI-003 (P2 — Linux Installer Permissions, Readiness Wait & Zombie PID Handling)
- **Affected Modules:** `scripts/linux/install.sh`, `scripts/linux/start.sh`, `scripts/linux/stop.sh`
- **Reproduction:** Run `install.sh` and inspect permissions on `signing_ed25519.key` / `llmshield.db*`; run `start.sh --daemon` followed immediately by `curl /health`; run `stop.sh` in a PID namespace where PID 1 leaves reparented children in `Z` state.
- **Root Cause:** `install.sh` hardened `ed25519_platform.pem` instead of `*.key`/`*.pem` and `llmshield.db*`; `start.sh` waited a fixed 2s without probing `/health`; `start.sh`/`stop.sh` used `kill -0` which returns `0` on `Z` zombies.
- **Fix Applied:** Added `is_pid_active()` reading `/proc/${PID}/stat` (`!= Z/X`) in `start.sh` and `stop.sh`; added `/health` polling loop (up to 15s) in `start.sh --daemon`; hardened `0600` on `data/keys/*.key`, `data/keys/*.pem`, `data/llmshield.db*`, and `data/logs/server.log`.
- **Regression Test:** `tests/release/test_linux_readiness.py::TestLinuxScriptIntegrity::{test_install_script_safeguards,test_start_script_safeguards,test_stop_script_safeguards}`
- **Verification Result:** **PASS** — Immediate post-start `curl /health` returns `200 OK`; `stop.sh` completes cleanly in `0.535s` with zero false `SIGKILL` escalation.

### DEF-KALI-004 (P2 — Apostrophe in Target/Finding Name Breaks Inline `onclick`)
- **Affected Module:** `backend/app/static/js/app.js`
- **Reproduction:** Create target `Throwaway's_37ebf915` in GUI and click `Delete`.
- **Root Cause:** `this.escape()` escapes `'` as `&#39;`, which HTML decodes into literal `'` inside inline `onclick="..."` strings prior to JS execution (`SyntaxError: missing ) after argument list`).
- **Fix Applied:** Removed display-name arguments from `deleteTargetConfirm(targetId)` and `promoteFindingToRegression(findingId)`, resolving titles safely in JS from `_targetsCache` and `_findingsCache`.
- **Verification Result:** **PASS** — Playwright Stage D verified creating and deleting `Throwaway's_bba82a6c` via GUI with `0` page errors.

### DEF-KALI-005 (P2 — PDF Cover Page ARS Text Overlap)
- **Affected Module:** `backend/app/reporting/renderers/pdf.py`
- **Reproduction:** Export PDF for a completed assessment and render page 1 via Ghostscript (`gs`).
- **Root Cause:** Inline `<font size=28>` inside `Paragraph(..., style_body)` used `leading=13.5`, overlapping the `100.0` score onto `"Aggregate Risk Score (ARS)"`.
- **Fix Applied:** Rendered cover posture left cell as three separate stacked `Paragraph` objects using `style_cover_ars_score` (`leading=32`) for the 28pt score.
- **Verification Result:** **PASS** — Re-rendered `pdf_page_1.png` confirmed clean separation between `"Aggregate Risk Score (ARS)"`, `"100.0 / 100.0"`, and `"Security Posture Tier: CRITICAL"`.

### DEF-KALI-006 (P2 — CSV Advisory Summary Blank & HTML Search `onkeyup`)
- **Affected Modules:** `backend/app/reporting/renderers/json_csv.py`, `backend/app/reporting/renderers/html.py`
- **Reproduction:** Export CSV with finding advisory and paste/fill search input in downloaded HTML report.
- **Root Cause:** `render_csv()` did not check `analysis_dict.get("summary")`; `render_html()` bound `onkeyup` instead of `oninput`.
- **Fix Applied:** Added `analysis_dict.get("summary")` to `render_csv()` fallback chain and switched `#findingSearch` in `render_html()` to `oninput="filterFindings()"`.
- **Regression Test:** `tests/unit/test_reporting_renderers.py::test_render_pdf_handles_xml_special_chars_and_long_content`
- **Verification Result:** **PASS** — Browser CSV download populated `Advisory Summary` (`1/12`); Playwright `fill("Canary")` filtered downloaded HTML report from 12 cards to 3 matching cards.

### DEF-KALI-007 (P3 — Toast XSS Hygiene, Default Completed Assessment Selector, `HEAD /dashboard`)
- **Affected Modules:** `backend/app/static/js/{api,app}.js`, `backend/app/main.py`
- **Reproduction:** Display toast with `<Shield>`, open Forensics/Replay with an aborted assessment at index 0, send `HEAD /dashboard`.
- **Root Cause:** `showToast()` used `innerHTML`; `load_forensics()`/`load_replay()` used `assessments[0]`; `/dashboard` only registered `GET`.
- **Fix Applied:** Built toast spans using `textContent`; defaulted Forensics/Replay to the latest `COMPLETED` assessment; added `HEAD` method to `/dashboard` and `/app`.
- **Regression Test:** `tests/api/test_system_api.py::test_dashboard_supports_get_and_head`
- **Verification Result:** **PASS** — `HEAD /dashboard` returns `200 OK`; Forensics/Replay auto-select completed assessments; toast displays `Kali <Shield> & Target` safely as plain text.

### DEF-KALI-008 (P1 — `OpenAICompatibleAdapter` Runtime Failure via `httpcore` Base Classes & `limits=`)
- **Affected Module:** `backend/app/adapters/network/transport.py` (`SSRFSafeAsyncTransport`, `SSRFSafeSyncTransport`, `SSRFAsyncNetworkBackend`, `SSRFSyncNetworkBackend`)
- **Reproduction:** Instantiate `create_safe_async_client(NetworkSecurityPolicy())` or run `OpenAICompatibleAdapter.validate_connection()` against a permitted endpoint.
- **Root Cause:** `SSRFSyncNetworkBackend` inherited `httpcore._backends.sync.NetworkBackend` (abstract base raising `NotImplementedError`) instead of `SyncBackend`; `SSRFAsyncNetworkBackend` inherited `AsyncNetworkBackend` instead of `AutoBackend`; and `ConnectionPool`/`AsyncConnectionPool` received invalid `limits=` instead of `max_connections`/`max_keepalive_connections`/`keepalive_expiry`.
- **Fix Applied:** Inherited concrete `SyncBackend` / `AutoBackend` classes and unpacked `httpx.Limits` into `max_connections`, `max_keepalive_connections`, and `keepalive_expiry`.
- **Regression Test:** `tests/integration/test_adapters.py::test_ssrf_safe_http_transports_construct_and_reach_local_mock`
- **Verification Result:** **PASS** — Live SSRF-pinned sync client, async `validate_connection()`, and `send_prompt()` succeeded against a local mock OpenAI HTTP server.

### DEF-KALI-009 (P2 — Undefined `logger` in `get_validator` Fallback)
- **Affected Module:** `backend/app/testing/validators.py`
- **Reproduction:** Call `get_validator("UNKNOWN")` (`F821 Undefined name 'logger'` detected by `ruff`).
- **Root Cause:** Missing `from backend.app.core.logging import logger`.
- **Fix Applied:** Added missing `logger` import.
- **Regression Test:** `tests/unit/test_security_validators.py::test_get_validator_unknown_type_falls_back_cleanly`
- **Verification Result:** **PASS** — `ruff check --select E9,F821` reports zero errors and unit test passes.

### DEF-KALI-010 (P2 — Stale PostgreSQL Pool Connections After DB Container Restart)
- **Affected Module:** `backend/app/db/session.py` (`sync_engine`, `async_engine`)
- **Reproduction:** Run live queries against Docker Compose stack, execute `docker compose restart llmshield-db`, wait for `llmshield-db` healthy, and immediately call `GET /readiness`.
- **Root Cause:** `create_engine()` / `create_async_engine()` omitted `pool_pre_ping=True`, so closed PostgreSQL connections remained in `QueuePool` and failed the first post-restart query with `503`.
- **Fix Applied:** Added `pool_pre_ping=True` to `sync_engine` and `async_engine`.
- **Regression Test:** `tests/integration/test_sqlite_lifecycle.py::test_engine_pool_pre_ping_enabled`
- **Verification Result:** **PASS** — `verify_stage_i.py` confirmed `/readiness` degrades to `503` when `llmshield-db` is stopped and recovers immediately to `200` on first request after `llmshield-db` restarts.

### DEF-KALI-011 (P1 — Vulnerable `cryptography` and `pyjwt` Dependency Constraints)
- **Affected Modules:** `requirements.txt`, `pyproject.toml`, `requirements.lock`, `sbom.json`, `THIRD_PARTY_LICENSES.md`
- **Reproduction:** Run `pip-audit -r requirements.txt` against `46.0.7` / `2.10.1` pins (`30` advisories across `cryptography`, `pyjwt`, `pillow`).
- **Fix Applied:** Upgraded upper bounds and installed `cryptography==51.0.1` (`>=50.0.0,<52.0.0`) and `PyJWT==2.15.1` (`>=2.15.0,<3.0.0`), regenerated `sbom.json` & `THIRD_PARTY_LICENSES.md`, and rebuilt Docker image.
- **Verification Result:** **PASS** — Re-running `pip-audit` eliminated all `29` direct advisories (`cryptography` `0`, `pyjwt` `0`), leaving only `1` upstream unfixed transitive `pillow 13.0.0` advisory (`CVE-2026-137940`, `ImageMath` TIFF unused by LLMShield); `pip check` passes both natively and inside Docker.

### DEF-KALI-012 (P1 — Unconditional Demo Seeding & UI Auto-Login in Production)
- **Affected Modules:** `backend/app/core/config.py`, `backend/app/services/organization_service.py`, `backend/app/api/v1/health.py`, `backend/app/cli/diagnostics.py`, `backend/app/static/{index.html,js/app.js}`
- **Reproduction:** Boot with `ENVIRONMENT=production`; `admin@llmshield.ai`/`AdminPass123!` was seeded and `#authModal` auto-logged into `admin@llmshield.ai` without showing standard login fields.
- **Fix Applied:** Added `Settings.demo_accounts_enabled` (`development`/`testing` or `ENABLE_DEMO_ACCOUNTS=true`), skipped seeding hardcoded demo credentials in non-development environments, exposed `demo_accounts_enabled` in `/api/v1/system/status`, added standard Sign-In and Register forms to `#authModal`, prevented unauthenticated/no-org route calls from firing spurious `401`/`403` console errors, and expanded `diagnostics.py` placeholder secret detection.
- **Regression Test:** `tests/api/test_auth_api.py::test_seed_default_users_skipped_in_production`, `tests/unit/test_config.py::test_app_env_fallback_and_demo_accounts_gating`, `tests/api/test_system_api.py::test_system_status`
- **Verification Result:** **PASS** — `verify_prod_auth.py` confirmed fresh production runtime rejects `admin@llmshield.ai` (`401`), hides quick-login, handles invalid login (`401`), and supports UI registration + organization onboarding with zero unexpected errors.

### DEF-KALI-013 (P2 — Login Failure HTTP Status Code (`400` vs. `401`))
- **Affected Modules:** `backend/app/core/exceptions.py`, `backend/app/services/auth_service.py`, `backend/app/main.py`, `backend/app/static/js/api.js`
- **Reproduction:** Submit wrong password to `POST /api/v1/auth/login` -> returned HTTP `400 Bad Request`.
- **Fix Applied:** Added `AuthenticationFailedError(LLMShieldError)` (`status_code = 401`), switched `authenticate_user()` to raise it with `WWW-Authenticate: Bearer` in `main.py`, and updated `api.js` 401 handling for `/api/v1/auth/*` login/register attempts.
- **Regression Test:** `tests/api/test_auth_api.py::{test_login_invalid_password,test_login_inactive_user_rejected_401}`
- **Verification Result:** **PASS** — Confirmed HTTP `401` + `WWW-Authenticate: Bearer` in pytest and live native `verify_stage_c.py`.

### DEF-KALI-014 (P2 — Docker Host Exposure (`0.0.0.0`) & `.env` `ENVIRONMENT` Override)
- **Affected Modules:** `compose.yaml`, `docker-compose.prod.yaml`, `docker/.env.example`, `backend/app/core/config.py`, `docs/DEPLOYMENT_DOCKER.md`
- **Reproduction:** Run `docker compose up -d` alongside a native `.env` (`ENVIRONMENT=development`); `compose.yaml` exposed `0.0.0.0:8000` and interpolated `ENVIRONMENT=${ENVIRONMENT:-production}` to `development`.
- **Fix Applied:** Changed port mapping to `${API_BIND_HOST:-127.0.0.1}:${API_PORT:-8000}:8000`, added `AliasChoices("ENVIRONMENT", "APP_ENV")` in `config.py`, and switched Compose substitution variables to `DOCKER_ENVIRONMENT`/`DOCKER_ENABLE_DEMO_ACCOUNTS`/`DOCKER_DEBUG`.
- **Regression Test:** `tests/unit/test_docker_config.py::test_compose_yaml_orchestration`
- **Verification Result:** **PASS** — `verify_stage_i.py` confirmed `HostIp: 127.0.0.1`, `env=production`, `demo=False`, and `Skipping demo RBAC account seeding` in container logs.

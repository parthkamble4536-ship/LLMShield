# LLMShield — Automated Regression Test Report (Stage H)

**Execution Date:** 2026-12-28  
**Platform:** Kali GNU/Linux Rolling `2026.4` (`7.3.7+kali.3-amd64`, `x86_64`)  
**Python / Test Toolchain:** `Python 3.14.11`, `pytest-9.2.0`, `pytest-asyncio-1.5.0`, `pytest-cov-7.1.0`  
**Command Executed:**
```bash
.venv/bin/python -m pytest tests/ --cov=backend/app --cov-report=term-missing -q
```

---

## 1. Execution Summary

| Metric | Kali Result (Post-Remediation) | Kali Initial Baseline | Historical Windows Baseline |
| :--- | :--- | :--- | :--- |
| **Collected Tests** | `261` | `253` | `253` |
| **Passed** | **`261`** | `253` | `253` |
| **Failed** | **`0`** | `0` | `0` |
| **Skipped** | **`0`** | `0` | `0` |
| **Errors** | **`0`** | `0` | `0` |
| **Warnings** | `11` (Starlette/GenAI/ResourceWarnings) | `11` | `10` |
| **Statement Coverage** | **`89%`** (`5,100` stmts, `566` missed) | `87%` (`5,078` stmts, `637` missed) | `88%` (`5,536` stmts, `645` missed) |
| **Duration** | `76.04s` | `59.86s` | `113.11s` |

> **Statement-Count Explanation (Windows `5,536` vs. Kali `5,100`):** Verified empirically across `audit/phase-8-security/PHASE_8_REGRESSION_REPORT.md` and Kali `Python 3.14.11` (`coverage 7.18.1`): Python 3.14 implements PEP 649 lazy annotations (`__annotate__`), so `dataclass`/Pydantic attribute type-annotation lines are no longer executed at import time as runtime bytecode statements (e.g., `backend/app/reporting/models.py` reports `36` statements on Python 3.14 vs. `94` on Python 3.13). Zero tests or source modules were removed.

---

## 2. Net New & Updated Regression Tests (+8 Net New Tests)

1. `tests/api/test_targets_api.py::test_seed_target_authorizations_preserves_revoked_target` — verifies `seed_target_authorizations()` preserves `REVOKED` targets across restarts (`DEF-KALI-002`).
2. `tests/api/test_system_api.py::test_dashboard_supports_get_and_head` — verifies `/dashboard` and `/app` accept both `GET` and `HEAD` (`DEF-KALI-007`).
3. `tests/integration/test_adapters.py::test_ssrf_safe_http_transports_construct_and_reach_local_mock` — verifies `create_safe_sync_client()` and `OpenAICompatibleAdapter` construct cleanly and execute live HTTP requests (`DEF-KALI-008`).
4. `tests/unit/test_security_validators.py::test_get_validator_unknown_type_falls_back_cleanly` — verifies `get_validator()` fallback logging without `NameError` (`DEF-KALI-009`).
5. `tests/integration/test_sqlite_lifecycle.py::test_engine_pool_pre_ping_enabled` — verifies SQLAlchemy sync and async engines enable `pool_pre_ping` for connection recovery (`DEF-KALI-010`).
6. `tests/api/test_auth_api.py::test_login_inactive_user_rejected_401` (plus updated `test_login_invalid_password`) — verifies HTTP `401 Unauthorized` + `WWW-Authenticate: Bearer` on invalid/inactive logins (`DEF-KALI-013`).
7. `tests/api/test_auth_api.py::test_seed_default_users_skipped_in_production` — verifies demo accounts are skipped when `ENVIRONMENT=production` unless opted in (`DEF-KALI-012`).
8. `tests/unit/test_config.py::test_app_env_fallback_and_demo_accounts_gating` — verifies legacy `APP_ENV` fallback and `demo_accounts_enabled` rules (`DEF-KALI-012`, `DEF-KALI-014`).

Plus extended assertions in:
- `tests/unit/test_reporting_renderers.py::test_render_pdf_handles_xml_special_chars_and_long_content` (`oninput` HTML filter and CSV `Advisory Summary` key check, `DEF-KALI-006`).
- `tests/release/test_linux_readiness.py::TestLinuxScriptIntegrity` (`pyproject.toml` flat-layout discovery, `*.key` hardening, `is_pid_active` zombie guard, `/health` readiness wait, `DEF-KALI-001` & `DEF-KALI-003`).

---

## 3. Suite Breakdown

- `tests/api/` (17 files): All passed
- `tests/integration/` (4 files): All passed
- `tests/release/` (2 files): All passed
- `tests/security/` (1 file, 28 penetration scenarios): All passed
- `tests/unit/` (26 files): All passed

# LLMShield — Backend and Database Verification Report (Stage C)

**Verification Date:** 2026-12-28  
**Runtime Mode:** Native Kali Linux daemon (`./scripts/linux/start.sh --daemon`) on `http://127.0.0.1:8000`  
**Database Engine:** Embedded SQLite (`data/llmshield.db`) in Write-Ahead Logging (`WAL`) mode  
**Execution Artifacts:** `scratch/verify_stage_c.py`, `scratch/verify_stage_c_edge.py`  

---

## 1. Summary Matrix (Stages C1–C9)

| Stage | Verification Domain | Outcome | Key Evidence |
| :--- | :--- | :--- | :--- |
| **C1** | Startup, Health, Routing, Frontend, Middleware | **PASS** | `/health` `200`, `/readiness` `200`, `/api/v1/system/status` `200`, `/dashboard` `200`, `/docs` `200`; CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` present |
| **C2** | SQLite WAL, Migrations, FKs, Persistence, Concurrency | **PASS** | `WAL` mode active, `PRAGMA integrity_check = ok`, `25` tables, Alembic `a1b2c3d4e5f6`, `PRAGMA foreign_keys = 1` (orphan `INSERT` rejected with `IntegrityError`), `busy_timeout = 5000`, `0600` file perms, `16/16` parallel reads `200`, assessment state persisted across daemon restart |
| **C3** | Authentication, JWT, RBAC & Session Controls | **PASS (with note)** | User registration (`201`), valid login (`200`), unauthenticated (`401`), `?token=` query-string rejected (`401`), expired JWT rejected (`401`), tampered JWT rejected (`401`), `AUDITOR` role blocked from target creation (`403`); note: invalid login credentials return HTTP `400` (`INVALID_CREDENTIALS`) rather than `401` |
| **C4** | Organizations & Tenant Isolation | **PASS** | Org create (`201`), get (`200`), patch (`200`), duplicate slug rejected (`400`), member listing (`200`), cross-org access via Org B user rejected (`403` on `/organizations/{id}` and `X-Organization-ID` header override) |
| **C5** | Targets, Authorization, Revocation, SSRF & Nonce Replay | **PASS (Post-Remediation)** | Initial run uncovered `DEF-KALI-002` (revoked target re-seeded on restart). Fixed in `organization_service.py`; post-remediation re-run (`scratch/verify_stage_c.py`: `29 checks run, 0 failed`) confirmed `REVOKED` target stays `REVOKED` across restart, alongside `422` invalid adapter, SSRF block, nonce `409`, and live retest gate |
| **C6** | Assessments Lifecycle & ARS Scoring | **PASS** | Assessment create (`201`), `PENDING` cancellation (`ABORTED`), full execution (`COMPLETED`, `12` tests executed, `12` failed in `VULNERABLE` mode, `risk_score = 100.0`), `12` execution rows returned |
| **C7** | Findings, Risk Posture, Frameworks & Advisory | **PASS** | `12` findings returned, finding detail includes `execution_payload` and `execution_raw_response`, security posture (`CRITICAL`), OWASP/ATLAS/NIST mappings (`200`), advisory status (`200`), deterministic fallback finding advisory and executive summary (`200`, `deterministic-fallback`) |
| **C8** | Replay & Regression Workflows | **PASS** | Offline replay (`201`, `12` replayed), live retest (`201`, `12` replayed while authorized; blocked with `400` when revoked), session list & comparison (`12` comparisons), finding promotion (`201`), regression campaign (`CLEAN`), cross-tenant access returns `404` |
| **C9** | Audit Logs, Forensics & Ed25519 Verification | **PASS (with doc note)** | Immutable audit logs retrieved (`18` entries), `12` hash-chained forensic traces, `/verify` returned `VALID` (`is_hash_chain_intact=True`, `is_signature_valid=True`), independent offline Ed25519 verification against `/api/v1/system/public-key` succeeded, single-row payload tamper on disposable DB copy caught as `INVALID` at `seq=0`; `4` registered test suites returned (note: `README.md` mentions 5 suites while `registry.py` registers 4 suites / 12 test cases) |

---

## 2. Detailed Defect Observed in Stage C & Post-Remediation Verification

### `DEF-KALI-002` (P1 — Authorization Bypass Across Restart — RESOLVED)
- **Affected Code:** `backend/app/services/organization_service.py` (`seed_target_authorizations`), invoked at startup by `backend/app/main.py` (`lifespan`).
- **Reproduction:**
  1. Register a target and issue a DCV authorization grant.
  2. Revoke the authorization (`POST /api/v1/targets/{id}/revoke`) and verify `authorization_status == "REVOKED"`.
  3. Restart the LLMShield daemon (`./scripts/linux/stop.sh && ./scripts/linux/start.sh --daemon`).
  4. Query `GET /api/v1/targets/{id}`.
- **Expected:** Target remains `REVOKED` and cannot be assessed without an explicit new authorization grant.
- **Actual (Before Fix):** `seed_target_authorizations()` logged `"Seeded 1 missing authorization grant(s) for existing targets."` and created an `ACTIVE` `INTERNAL_ADMIN_OVERRIDE` grant valid for 365 days, changing `authorization_status` back to `AUTHORIZED`.
- **Root Cause:** `seed_target_authorizations()` queried `TargetAuthorization` filtering by `status="ACTIVE"` rather than checking whether any authorization record (including `REVOKED` or `EXPIRED`) already exists for `target.id`.
- **Post-Remediation Verification (PASS):** Changed the lookup to `.filter_by(target_id=target.id).first()`, added regression test `tests/api/test_targets_api.py::test_seed_target_authorizations_preserves_revoked_target`, and re-ran `scratch/verify_stage_c.py` (`29 checks run, 0 failed`), confirming `Revoked target stays REVOKED across restart -> expected REVOKED, got REVOKED`. Also remediated and regression-tested live HTTP transport (`DEF-KALI-008`), security validator logging (`DEF-KALI-009`), and SQLAlchemy `pool_pre_ping` recovery (`DEF-KALI-010`) — see `audit/kali/DEFECT_REGISTER.md`.

---

## 3. Additional Observations (For Security Review & Documentation Alignment)

1. **`400` vs `401` on invalid credentials (`DEF-KALI-013` RESOLVED):** Initial Stage C baseline noted `POST /api/v1/auth/login` returned HTTP `400` (`INVALID_CREDENTIALS`); remediated via `AuthenticationFailedError` to return **HTTP `401 Unauthorized`** with `WWW-Authenticate: Bearer` and re-verified in live `verify_stage_c.py` (`status=401`) and `test_auth_api.py`.
2. **Test suite count documentation mismatch:** `README.md` lists 5 security test suites (including "Output Security"), whereas `backend/app/testing/registry.py` defines 4 suites (`Prompt Injection`, `Jailbreak`, `System Prompt & Confidentiality`, `Tool Abuse`) totaling 12 deterministic tests.
3. **`EmailStr` domain validation:** Registration validates RFC email domains (`.local` rejected with `422`), working properly for standard domains.
4. **System status model display:** `.env.example` sets `GEMINI_MODEL="gemini-2.0-flash"`, overriding `config.py`'s default `gemini-3.5-flash-lite` once `.env` is generated.

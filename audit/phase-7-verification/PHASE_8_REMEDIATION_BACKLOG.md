# LLMShield — Phase 8 Remediation Backlog

**Origin:** Phase 7 Independent Security Audit  
**Target Milestone:** Phase 8 (Security Hardening, Penetration Testing & Defense in Depth)

---

## Prioritized Backlog Items

### Medium Priority

#### `REM-P8-01`: Implement Global HTTP Security Headers & Content Security Policy (CSP)
- **Originating Finding:** `SEC-01`
- **Affected Component:** `backend/app/main.py`, `backend/app/core/config.py`
- **Expected Outcome:**  
  FastAPI application attaches defense-in-depth headers on all API, static file, and dashboard responses:
  - `Content-Security-Policy`: Restricts script and style execution to `'self'` and `'unsafe-inline'`.
  - `X-Content-Type-Options: nosniff`: Prevents MIME-confusion attacks.
  - `X-Frame-Options: DENY`: Prevents clickjacking and framing of the dashboard.
  - `Referrer-Policy: strict-origin-when-cross-origin`: Restricts referrer information leakage.
- **Verification Criteria:**  
  Automated tests in `tests/api/test_system_api.py` asserting header presence and correct directives across all HTTP responses.

---

### Low Priority

#### `REM-P8-02`: Consistent Frontend Dynamic Escaping
- **Originating Finding:** `SEC-03`
- **Affected Component:** `backend/app/static/js/app.js` (line 285)
- **Expected Outcome:**  
  All interpolated properties in template literals (including `f.forensic_hash_ref` and status codes) pass through `this.escape(...)` to maintain 100% defense-in-depth output encoding.
- **Verification Criteria:**  
  Manual code review and unit tests confirming that setting a synthetic malicious hash ref does not execute in the browser DOM.

#### `REM-P8-03`: Optional HttpOnly Session Cookie Support
- **Originating Finding:** `SEC-02`
- **Affected Component:** `backend/app/api/v1/auth.py`, `backend/app/static/js/api.js`
- **Expected Outcome:**  
  Support setting an `HttpOnly`, `SameSite=Lax`, `Secure` session cookie upon login, while preserving Bearer JWT header validation for headless API clients and CLI automation.
- **Verification Criteria:**  
  Automated tests asserting cookie flags and seamless dashboard authentication without storing raw tokens in `localStorage`.

---

### Informational / Operational

#### `REM-P8-04`: Restrict Local Development CORS Origins
- **Originating Finding:** `SEC-04`
- **Affected Component:** `backend/app/main.py`
- **Expected Outcome:**  
  Remove wildcard `allow_origins=["*"]` even when `DEBUG=True`, restricting development CORS to explicitly defined origins: `["http://localhost:8000", "http://127.0.0.1:8000", "http://localhost:3000", "http://127.0.0.1:3000"]`.
- **Verification Criteria:**  
  Test verifying that cross-origin requests from arbitrary origin headers are denied by CORS policy.

#### `REM-P8-05`: Automated Docker Multi-Container CI Integration Test
- **Originating Finding:** `OPS-01`
- **Affected Component:** `.github/workflows/` or local test harness
- **Expected Outcome:**  
  Add automated end-to-end multi-container spin-up, migration, and healthcheck verification in an environment with an active Docker daemon.
- **Verification Criteria:**  
  Containers `llmshield-api`, `llmshield-db`, and `llmshield-redis` achieve `healthy` status and pass smoke tests.

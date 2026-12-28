# LLMShield — Security and Operational Hardening Review (Stage F)

**Review Date:** 2026-12-28  
**Platform:** Kali GNU/Linux Rolling `2026.4` (`Python 3.14.11`)  
**Scope:** Native Kali deployment, backend API, frontend SPA, forensic integrity, dependencies, secrets, and filesystem permissions  

> **Scope Disclaimer:** This evidence-based security review evaluates implemented controls, static analysis, automated security/penetration unit tests (`tests/security/test_penetration.py`), and live functional/negative probes on `127.0.0.1:8000`. It does **not** constitute an independent third-party penetration test against an externally hosted production environment.

---

## 1. Tested Controls & Evidence

| Control Domain | Implementation Checked | Verification Evidence | Status |
| :--- | :--- | :--- | :--- |
| **Authentication & Session** | Argon2id password hashing (`core/security.py`), HS256 JWT (`sub`, `iat`, `exp`, `iss="LLMSHIELD_AUTH"`), HTTP `401` + `Bearer` on bad/inactive logins, production demo suppression (`demo_accounts_enabled`) | Live native & prod checks: unauthenticated/expired/tampered/`?token=` rejected `401`, wrong password `401`, prod UI hides demo quick-login and handles login/registration cleanly | **VERIFIED** |
| **RBAC & Tenant Isolation** | 5 system roles (`ORG_ADMIN`, `SECURITY_LEAD`, `OPERATOR`, `AUDITOR`, `VIEWER`), `X-Organization-ID` membership enforcement | Stage C: `AUDITOR` blocked (`403`) on target creation; Org B rejected (`403`) on Org A endpoints and `404` on Org A targets/replay/regression; Stage D GUI org switch isolated | **VERIFIED** |
| **Target Authorization Governance** | Nonce replay protection, revocation, expiry check, startup seed guard | Stage C: duplicate nonce returns `409`; revoked target blocks assessments/live-retest (`400`) and persists `REVOKED` across daemon restart after `DEF-KALI-002` fix | **VERIFIED** |
| **SSRF Protection** | `NetworkSecurityPolicy` + DNS-pinned `httpcore` transport (`transport.py`) | Stage C & `test_adapters.py`: `EXTERNAL_DEFAULT` blocks `127.0.0.1` (`SSRF_POLICY_VIOLATION`); `INTERNAL_AUTHORIZED` blocks `169.254.169.254`; `DEF-KALI-008` fixed live transport | **VERIFIED** |
| **HTTP Security Headers & CORS** | Middleware in `backend/app/main.py` | Verified on `/dashboard`: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy` (`default-src 'self'`, `frame-ancestors 'none'`), `Referrer-Policy`, `COOP`, `HSTS`; strict 4-origin CORS list (no `*`) | **VERIFIED** |
| **XSS & Output Encoding** | `App.escape()`, `textContent` toasts (`DEF-KALI-007`), ID-only `onclick` (`DEF-KALI-004`), `<iframe sandbox="allow-scripts">` preview, `html.escape()` in `html.py`, `_xml_esc()` in `pdf.py` | Stage D: target named `Kali <Shield> & Target` and `Throwaway's` rendered safely across SPA, toast, HTML preview, and PDF without JS execution or XML parser failure | **VERIFIED** |
| **SQL Injection & CSV Formula Injection** | SQLAlchemy ORM parameterized queries; `sanitize_csv_cell()` (`=`, `+`, `-`, `@`, `\t`, `\r`) | `test_penetration.py` + `test_reporting_renderers.py` (`8` formula triggers escaped with `'`) | **VERIFIED** |
| **Input & Path Safety** | Pydantic v2 schema validators; `UUID` / `org_id` lookups; `restore.sh` pre-verification | Stage C/D: invalid adapter (`422`), bad URL blocked, invalid org slug rejected; `scripts/package_release.py` excludes `.env`, `*.db`, `*.key`, `*.pem` | **VERIFIED** |
| **Error Information Disclosure** | RFC 7807 exception handlers (`main.py`); `readiness` `503` without tracebacks | Stage C/G: invalid IDs return structured `404`; corrupt DB startup/error returns RFC JSON without stack traces | **VERIFIED** |
| **Cryptographic & Forensic Integrity** | Ed25519 keypair (`0600`), SHA-256 hash chain + RFC 8785 JCS + `LedgerIntegrityVerifier` (11 tamper checks) | Stage C: `/verify` `VALID`, independent offline `cryptography` Ed25519 signature check passed; single-row payload tamper caught (`INVALID` at `seq=0`) | **VERIFIED** |
| **Secret Management & Permissions** | 256-bit random `SECRET_KEY` in `.env` (`0600`); `data/` dirs `0700`; DB/keys/logs/backups `0600`; log redaction & secret scan | Verified `stat -c "%a"`: `.env` `600`, `signing_ed25519.key` `600`, `llmshield.db*` `600`, `server.log` `600`, `data/{,keys,backups,logs}` `700`; zero secrets found in `server.log`, reports, screenshots, or git diff | **VERIFIED** |

---

## 2. Static & Dependency Checks

- **Ruff Security & Bug Scan:** `.venv/bin/ruff check --select S,E9,F821 --ignore S101,S105,S106 backend/app` reported **0 critical security/bug findings** after resolving `F821` in `backend/app/testing/validators.py` (`4` pre-existing `S110` try/except/pass notices remain in `health.py`, `crypto.py`, `recovery.py` for non-fatal optional fallbacks).
- **Ruff Style/Full Lint & Mypy:** Full `ruff check backend/` reports `815` pre-existing style/formatting notices (import sorting, line length); `mypy --explicit-package-bases` surfaced `DEF-KALI-008` in `transport.py` (fixed) alongside `27` pre-existing strict typing annotations in untouched modules (`catalog.py`, `registry.py`, `session.py`, `advisory/service.py`, `auth.py`, `targets.py`).
- **Dependency CVE Audit (`pip-audit -r requirements.txt`):** Re-executed after upgrading direct cryptographic & JWT packages (`cryptography==51.0.1`, `pyjwt==2.15.1`): **eliminated all 29 fixed CVEs**, reducing findings from 30 across 3 packages down to **1 remaining upstream unfixed transitive advisory**:
  - `pillow==13.0.0` (latest PyPI release, pulled transitively via `reportlab`): `CVE-2026-137940` (`fix_versions: []`, integer modulo/divide overflow in `ImageMath.lambda_eval` on crafted mode-`I` TIFF images — `ImageMath` and untrusted TIFF ingestion are unused by LLMShield).
  - Running `pip-audit -r requirements.txt --ignore-vuln CVE-2026-137940` exits `0` (`No known vulnerabilities found, 1 ignored`).
- **Key Installed Dependencies:** `fastapi==0.141.1`, `starlette==1.11.2`, `pydantic==2.13.5`, `SQLAlchemy==2.1.10`, `cryptography==51.0.1`, `PyJWT==2.15.1`, `argon2-cffi==23.1.0`, `httpx==0.28.1`, `reportlab==5.0.1`, `google-genai==1.75.0`, `psycopg2-binary==2.9.13`.

---

## 3. Identified Risks & Operational Recommendations

1. **Pre-Seeded Demo Accounts in Development / Opt-In Modes (`ENABLE_DEMO_ACCOUNTS`):**
   - `seed_default_users_and_organization()` seeds demo operator accounts (`admin@llmshield.ai`, `lead@llmshield.ai`, `auditor@llmshield.ai`) and displays `#demoQuickLoginSection` **only** in `development`/`testing` or when `ENABLE_DEMO_ACCOUNTS=true` (suppressed in `production`/`staging` and Docker Compose by default, `DEF-KALI-012` resolved).
   - **Guidance:** Keep native development bound to `127.0.0.1` (`HOST=127.0.0.1`) and deploy publicly only with `ENVIRONMENT=production`, `ENABLE_DEMO_ACCOUNTS=false`, and a strong `SECRET_KEY`.
2. **Loopback Plaintext HTTP (Native Mode):**
   - Native Uvicorn serves HTTP on `127.0.0.1:8000`. Do **not** bind `0.0.0.0` without a TLS-terminating reverse proxy (Nginx/Caddy). Docker Compose defaults host binding to `127.0.0.1:${API_PORT:-8000}` (`API_BIND_HOST`, `DEF-KALI-014`).
3. **JWT Revocation / Client-Side Storage:**
   - JWTs are stored in `localStorage` and remain valid until `ACCESS_TOKEN_EXPIRE_MINUTES` (60 min) without a server-side revocation list; logout clears client state only.

---

## 4. Checks Remaining Unverified

- **Live Google Gemini API Calls:** Not executed (no external API key configured; deterministic fallback verified).
- **External Network Penetration Testing:** Out of scope for standalone local verification.

# LLMShield — Evidence Index & Audit Trail

**Audit Date:** 2026-11-24  
**Audit Milestone:** Phase 7 Independent Verification  
**Repository State:** Commit `2ceea29` on branch `main`

---

## 1. Traceable Evidence Matrix

| Claim / Verification Area | Concrete Evidence Source | Location / File Path | Line Range | Observed Value / Result |
|---|---|---|---|---|
| **Git Safety & Commit Integrity** | `git log -5 --oneline` | Working Directory | N/A | Commit `2ceea29` confirmed HEAD. Working tree 100% clean. |
| **Test Suite Reproducibility** | Pytest Execution Task | `tests/` | 187 items | 187 passed, 0 failed, 1 warning, 59.81s execution time. |
| **Total Code Coverage** | Pytest Coverage Report | `backend/app/` | 4,863 stmts | 470 missed, 90% total line coverage verified. |
| **Argon2id Password Hashing** | Source Inspection | `backend/app/core/security.py` | L12–L33 | `PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)` RFC 9106. |
| **JWT Algorithm Pinned** | Source Inspection & Audit Test | `backend/app/core/security.py` | L56, L69 | Pinned to `HS256`, algorithm `'none'` rejected with HTTP 401. |
| **Target Credential Encryption at Rest** | Source Inspection | `backend/app/core/security.py` | L91–L111 | AES-256 via Fernet (`TOKEN_ENCRYPTION_KEY` or derived SHA-256). |
| **RBAC Enforcement** | Controlled Audit Test | `audit/phase-7-verification/scripts/test_runner.py` | AUD-RBAC-01 | User with `VIEWER` role denied `target:create` with HTTP 403. |
| **Cross-Tenant IDOR Prevention** | Controlled Audit Test | `audit/phase-7-verification/scripts/test_runner.py` | AUD-IDOR-01 to 06 | Cross-tenant access to Target, Assessment, HTML, PDF, JSON, CSV returns HTTP 404. |
| **Backend Consent Gating** | Source Inspection | `backend/app/advisory/service.py` | L88–L93 | `can_use_gemini = settings.GEMINI_ENABLED and self.client.is_configured and user_consent`. Default is `False`. |
| **Synthetic Canary & Key Redaction** | Source Inspection & Script Execution | `backend/app/advisory/sanitizer.py` | L30–L65 | Canary token and Google API key redacted to `[REDACTED_CANARY_TOKEN]` and `[REDACTED_GOOGLE_KEY]`. |
| **Two-Tier SSRF Defense** | Source Inspection & Unit Tests | `backend/app/adapters/network/policy.py` | L20–L68 | Blocks RFC 1918, RFC 6598, loopback, link-local, and cloud metadata (169.254.169.254). |
| **CSV Formula Injection Defense** | Source Inspection & Unit Tests | `backend/app/reporting/renderers/json_csv.py` | L13–L24 | Sanitizes `=`, `+`, `-`, `@`, `\t`, `\r` prefixes with single quote (`'`). |
| **Corporate Light PDF Report** | ReportLab Generation Test | `backend/app/reporting/renderers/pdf.py` | L30–L388 | Pure white background (`#FFFFFF`), navy/teal accents, NumberedCanvas `Page X of Y`, `%PDF-` header, `%%EOF`. |
| **Standalone HTML Report** | Source Inspection & Unit Tests | `backend/app/reporting/renderers/html.py` | L20–L460 | Zero external CDN scripts or fonts. Embedded print stylesheet `@media print`. |
| **Forensic Hash Chaining** | Source Inspection | `backend/app/forensics/ledger.py` | L37–L70 | Monotonic sequence indexing and SHA-256 prev_hash chaining. |
| **Forensic Tamper Detection** | Controlled Audit Test | `audit/phase-7-verification/scripts/test_runner.py` | AUD-FOR-01 | Modifying single byte in sequence 0 triggers status `INVALID` and failure reason. |
| **Ed25519 Checkpoint Signing** | Source Inspection | `backend/app/core/crypto.py` | L85–L110 | Asymmetric Ed25519 signatures over canonical JSON checkpoints. |
| **Docker Configuration** | Unit Tests & File Inspection | `Dockerfile`, `compose.yaml` | L1–L115 | Multi-stage build, non-root user `10001:10001`, `read_only: true`, `cap_drop: ALL`. |
| **Docker Runtime Limitation** | Host Execution | CLI `docker ps` | N/A | Daemon inactive on host (`npipe:////./pipe/docker_engine`). Documented as limitation. |

---

## 2. Redaction & Credential Hygiene Verification

1. All API keys in `.env` (`GEMINI_API_KEYS`) were inspected and confirmed excluded from Git via `.gitignore`.
2. Output of `GET /api/v1/advisory/status` was inspected in `test_get_advisory_status_endpoint` to confirm that keys and secrets are never returned over HTTP.
3. All audit scripts and documentation contain strictly synthetic tokens (`CANARY_SECRET_TOKEN_9988`, `nonce-alpha-1234567890-test`).

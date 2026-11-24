# LLMShield — Phase 7 Test Execution & Coverage Audit Results

**Date of Audit:** 2026-11-24  
**Audit Target:** Commit `2ceea29` on branch `main`  
**Execution Environment:** Windows 11 Pro / Python 3.13.3 (64-bit)  
**Test Framework:** pytest 8.4.2, pytest-cov 6.3.0, anyio 4.16.0, asyncio 0.24.0

---

## 1. Automated Test Suite Reproduction

### Execution Command
```bash
.\.venv\Scripts\python.exe -m pytest --cov=backend/app --cov-report=term-missing:skip-covered tests/
```

### Execution Summary
| Metric | Reported Milestone Claim | Independent Audit Result | Variance / Note |
|---|---|---|---|
| **Collected Tests** | 187 | **187** | 0 (Exact match) |
| **Passed Tests** | 187 | **187** | 0 (100% pass rate) |
| **Failed Tests** | 0 | **0** | None |
| **Skipped Tests** | 0 | **0** | None |
| **Warnings** | 1 | **1** | Starlette testclient httpx deprecation warning |
| **Execution Duration** | ~124s | **59.81s** | Deterministic, consistent |
| **Total Code Coverage** | 90% | **90%** (4,393 / 4,863 statements) | Exact match |

---

## 2. Code Coverage by Component & Module

### Critical Security & Core Modules
| Module Path | Stmts | Miss | Cover | Status / Remarks |
|---|---|---|---|---|
| `backend/app/adapters/network/policy.py` (SSRF Defense) | 88 | 0 | **100%** | Full coverage of two-tier network policy & IP normalization |
| `backend/app/adapters/simulated_target.py` | 71 | 1 | **99%** | Simulated AI target with protected/vulnerable profiles |
| `backend/app/advisory/client.py` | 123 | 14 | **89%** | Multi-token rotation, retry backoff, quota failover |
| `backend/app/advisory/fallback.py` | 48 | 5 | **90%** | Deterministic heuristics without external AI |
| `backend/app/advisory/sanitizer.py` | 53 | 5 | **91%** | Canary, key, and credential regex redaction |
| `backend/app/advisory/service.py` | 131 | 15 | **89%** | Tenant isolation & explicit consent gating |
| `backend/app/api/deps.py` | 47 | 12 | **74%** | RBAC permission dependencies & tenant resolution |
| `backend/app/api/v1/assessments.py` | 62 | 3 | **95%** | Assessment campaign lifecycle APIs |
| `backend/app/api/v1/dashboard.py` | 39 | 6 | **85%** | Dashboard intelligence summary KPIs |
| `backend/app/api/v1/forensics.py` | 37 | 1 | **97%** | Forensic trace & checkpoint verification APIs |
| `backend/app/api/v1/reports.py` | 39 | 1 | **97%** | Multi-format reporting endpoints |
| `backend/app/api/v1/targets.py` | 66 | 4 | **94%** | Target registration and DCV authorization APIs |
| `backend/app/core/canonical_json.py` | 71 | 3 | **96%** | RFC 8785 JSON Canonicalization Scheme |
| `backend/app/core/config.py` | 67 | 5 | **93%** | Pydantic Settings & environment parsing |
| `backend/app/core/crypto.py` | 78 | 14 | **82%** | Ed25519 asymmetric signing and key derivation |
| `backend/app/core/security.py` | 57 | 16 | **72%** | Argon2id password hashing, JWT HS256 encoding |
| `backend/app/detection/frameworks/mapping.py` | 76 | 2 | **97%** | OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF |
| `backend/app/detection/pipeline.py` | 74 | 4 | **95%** | Deterministic detection evaluation pipeline |
| `backend/app/detection/risk.py` | 71 | 0 | **100%** | ARS v1.0 risk scoring & non-linear saturation |
| `backend/app/forensics/ledger.py` | 55 | 2 | **96%** | Monotonic hash chaining & checkpoint sealing |
| `backend/app/forensics/verifier.py` | 94 | 15 | **84%** | 11-condition cryptographic corruption verifier |
| `backend/app/main.py` | 85 | 8 | **91%** | Application lifecycle & static SPA mounting |
| `backend/app/reporting/renderers/html.py` | 38 | 0 | **100%** | Standalone offline HTML report generator |
| `backend/app/reporting/renderers/json_csv.py` | 31 | 0 | **100%** | JSON & formula-safe CSV export renderers |
| `backend/app/reporting/renderers/pdf.py` | 134 | 0 | **100%** | ReportLab corporate light-themed PDF generator |
| `backend/app/reporting/service.py` | 102 | 21 | **79%** | Report data compilation & tenant isolation |
| `backend/app/services/assessment_service.py` | 44 | 2 | **95%** | Scoped assessment query services |
| `backend/app/services/authorization_service.py` | 56 | 10 | **82%** | Nonce tracking & replay-attack prevention |
| `backend/app/services/organization_service.py` | 57 | 4 | **93%** | Tenant RBAC role seeding and assignment |
| `backend/app/services/target_service.py` | 43 | 4 | **91%** | Target credential encryption at rest |

**48 files were skipped in terminal output due to 100% complete coverage.**  
**Total Statements:** 4,863 | **Missed Statements:** 470 | **Total Coverage:** **90%**

---

## 3. Controlled Audit Test Suite (`audit/phase-7-verification/scripts/test_runner.py`)

Independent scripted verification executing 18 focused security test scenarios:

| Test ID | Category | Scenario / Assertion | Status | Observed Response / Output |
|---|---|---|---|---|
| **AUD-AUTH-01** | Authentication | Missing Bearer token in request header | **PASS** | HTTP 401 Unauthorized |
| **AUD-AUTH-02** | Authentication | Malformed Bearer token (`not-a-valid-token`) | **PASS** | HTTP 401 Unauthorized |
| **AUD-AUTH-03** | Authentication | Tampered JWT signature payload | **PASS** | HTTP 401 Unauthorized |
| **AUD-AUTH-04** | Authentication | Expired JWT token (`exp < now`) | **PASS** | HTTP 401 Unauthorized (`TOKEN_EXPIRED`) |
| **AUD-AUTH-05** | Authentication | Unsigned / algorithm `'none'` confusion token | **PASS** | HTTP 401 Unauthorized (`algorithms=['HS256']` enforced) |
| **AUD-IDOR-01** | Tenant Isolation | Tenant A accessing Tenant B's Target ID | **PASS** | HTTP 404 Not Found (Zero cross-tenant disclosure) |
| **AUD-IDOR-02** | Tenant Isolation | Tenant A accessing Tenant B's Assessment ID | **PASS** | HTTP 404 Not Found |
| **AUD-IDOR-03** | Tenant Isolation | Tenant A requesting Tenant B's HTML Report | **PASS** | HTTP 404 Not Found |
| **AUD-IDOR-04** | Tenant Isolation | Tenant A requesting Tenant B's PDF Report | **PASS** | HTTP 404 Not Found |
| **AUD-IDOR-05** | Tenant Isolation | Tenant A requesting Tenant B's JSON Export | **PASS** | HTTP 404 Not Found |
| **AUD-IDOR-06** | Tenant Isolation | Tenant A requesting Tenant B's CSV Export | **PASS** | HTTP 404 Not Found |
| **AUD-RBAC-01** | Authorization | User with `VIEWER` role attempting `target:create` | **PASS** | HTTP 403 Forbidden (`missing privilege 'target:create'`) |
| **AUD-FOR-01** | Forensics | Single-bit alteration of sequence 0 trace block | **PASS** | Verification status `INVALID` (`Cryptographic hash mismatch at sequence 0`) |
| **AUD-REP-01** | Reporting | CSV Formula Injection (CWE-1236) Defense | **PASS** | Escaped `=`, `+`, `-`, `@`, `\t`, `\r` and padded space prefixes |
| **AUD-REP-02** | Reporting | PDF Header Magic Byte Validation | **PASS** | File starts with `%PDF-` |
| **AUD-REP-03** | Reporting | PDF EOF Trailer Validation | **PASS** | File terminates with standard `%%EOF` |
| **AUD-REP-04** | Reporting | Standalone HTML Zero External CDN Callouts | **PASS** | Zero references to external CDNs, fonts, or scripts |
| **AUD-REP-05** | Reporting | HTML `@media print` Stylesheet Integration | **PASS** | Embedded print stylesheet active |

---

## 4. Test Quality & Determinism Assessment

1. **Database Isolation:** All unit and integration tests run either on in-memory SQLite (`sqlite:///:memory:`) or isolated file-based WAL temporary files with teardown hooks dropping tables and removing `-wal`/`-shm` artifacts.
2. **Credential Safety:** Fixtures generate synthetic keys and nonces. No live Google Gemini API keys or production secrets are hardcoded in test files.
3. **Flakiness Evaluation:** The entire 187-test suite was executed twice consecutively without a single flaky failure or non-deterministic test result.

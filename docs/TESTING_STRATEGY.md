# Testing Strategy & Verification Framework — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 2.0.0 | Status: Phase 0 Specification (Corrected)*

---

## 1. Quality & Verification Philosophy

As an enterprise AI security testing platform, LLMShield must itself adhere to the highest standards of software defensibility, determinism, and architectural rigor.
1. **Zero Claim Without Execution:** No feature, security boundary, or detection rule is deemed functional without an automated test executing and passing.
2. **Deterministic Reproducibility:** Every security rule test must produce identical verdicts across runs using pinned test vectors and deterministic seeds.
3. **Adversarial Self-Testing:** The platform actively attacks its own security boundaries (SSRF filters, RBAC guards, mock tool sandboxes, hash ledgers).

---

## 2. Test Architecture & Directory Organization

```
tests/
├── conftest.py                       # Global fixtures: in-memory DB, async client, mock targets
├── unit/                             # Unit tests (pure functions, crypto, algorithms)
│   ├── test_security.py              # Argon2id password hashing, JWT, AES-256 Fernet crypto
│   ├── test_ed25519_signatures.py    # Ed25519 keygen, signing, public verification, tamper detection
│   ├── test_rfc8785_canonical_json.py# Strict RFC 8785 JCS test vectors (Unicode, numbers, sorting)
│   ├── test_hash_chain.py            # SHA-256 ledger chaining, genesis verification, terminal hash
│   ├── test_validators.py            # Regex, canary, refusal taxonomy, and schema matchers
│   ├── test_risk_calculator.py       # CVSS-for-AI scoring calculations & severity bands
│   └── test_sanitizer.py             # Canary and PII scrubbing before external AI transmission
├── integration/                      # Multi-component integration tests
│   ├── test_sqlite_lifecycle.py      # SQLite WAL init, busy_timeout, foreign_keys PRAGMA, in-memory
│   ├── test_authorization_model.py   # DCV vs explicit assessment grant, nonce replay, scope guard
│   ├── test_simulated_target.py      # Built-in simulated target vulnerability scenarios
│   ├── test_assessment_flow.py       # End-to-end assessment lifecycle (queue -> run -> complete)
│   ├── test_api_endpoints.py         # FastAPI route testing & 16-entity RBAC enforcement
│   ├── test_replay_regression.py     # Attack replay & delta regression diffing
│   ├── test_pdf_reporting.py         # ReportLab PDF generation & Ed25519 certificate verification
│   └── test_migrations.py            # Alembic upgrade -> downgrade -> upgrade cycle verification
└── security/                         # Adversarial boundary & resilience tests
    ├── test_ssrf_policy_a.py         # External target policy (IPv6, decimal, octal, hex, cloud metadata)
    ├── test_ssrf_policy_b.py         # Internal authorized target policy (permitted subnet vs metadata block)
    ├── test_dns_pinning.py           # DNS rebinding (TOCTOU) defense verification
    ├── test_auth_boundaries.py       # Privilege escalation & unauthorized target access attempts
    ├── test_evidence_tampering.py    # Forensic trace corruption & truncation detection
    ├── test_concurrent_ledger.py     # Concurrent async ledger writes & mutex lock verification
    ├── test_tool_sandbox.py          # Mock tool escape attempts (zero host OS/shell access)
    ├── test_failure_recovery.py      # Network failure, target crash, and process interrupt recovery
    └── test_gemini_failures.py       # Gemini API missing key, 429 quota, 500 error, & fallback
```

---

## 3. Dedicated Verification Matrices & Test Vectors

### 3.1 RFC 8785 Canonical JSON (JCS) Test Matrix (`test_rfc8785_canonical_json.py`)

| Test Vector ID | Input Payload Description | Expected Canonical Serialization Output | Assertions / Verification |
|---|---|---|---|
| **JCS-VEC-01** | Key Sorting with Surrogate Pairs:<br>`{"\uffff": 1, "\U0001f600": 2, "a": 3}` | `{"a":3,"\ud83d\ude00":2,"\uffff":1}` | UTF-16 code unit order: `a` (0x0061) < `😀` (0xD83D 0xDE00) < `\uffff` (0xFFFF). |
| **JCS-VEC-02** | Whitespace & Formatting:<br>`{ "b" : 2 , "a" : 1 }` | `{"a":1,"b":2}` | Zero whitespace outside string literals; sorted keys. |
| **JCS-VEC-03** | Unicode Preservation (No NFC):<br>`{"str": "e\u0301"}` (e + combining acute) | `{"str":"e\u0301"}` (remains decomposed) | String bytes preserved exactly without converting to precomposed `é` (U+00E9). |
| **JCS-VEC-04** | Number Formats:<br>`{"val1": -0.0, "val2": 1.0, "val3": 1e20}` | `{"val1":0,"val2":1,"val3":100000000000000000000}` | `-0.0` serialized as `0`; trailing zeroes removed; standard integer formatting. |
| **JCS-VEC-05** | Invalid Numeric Values:<br>`{"val": float('nan')}` or `{"val": float('inf')}` | *Raises `CanonicalSerializationError`* | Non-compliant numeric values strictly rejected. |

---

### 3.2 Asymmetric Ed25519 Signing Matrix (`test_ed25519_signatures.py`)

| Test Case | Scenario | Expected Outcome |
|---|---|---|
| **SIG-01** | Valid Key Generation & Signature | Generates Ed25519 key pair, signs terminal hash $H_N$; public key successfully verifies signature. |
| **SIG-02** | Tampered Terminal Hash | Terminal hash $H_N$ modified by 1 bit; public verification raises `InvalidSignature`. |
| **SIG-03** | Tampered Signature Bytes | Signature bytes mutated; public verification raises `InvalidSignature`. |
| **SIG-04** | Wrong Public Key Verification | Signature verified against an alternative valid Ed25519 public key; verification fails. |
| **SIG-05** | Public Key API Export | `GET /api/v1/system/public-key` returns active public key matching the signing key ID. |

---

### 3.3 Target Network Security & SSRF Matrix (`test_ssrf_policy_a.py` & `test_ssrf_policy_b.py`)

| Policy | Target URL Under Test | Expected Behavior | Rationale |
|---|---|---|---|
| **Policy A (External)** | `http://127.0.0.1:8000/` | Rejected (`SSRFProtectionViolation`) | Loopback forbidden. |
| **Policy A (External)** | `http://[::1]/` | Rejected (`SSRFProtectionViolation`) | IPv6 loopback forbidden. |
| **Policy A (External)** | `http://169.254.169.254/latest/meta-data/` | Rejected (`SSRFProtectionViolation`) | Cloud metadata forbidden. |
| **Policy A (External)** | `http://10.0.0.1/` | Rejected (`SSRFProtectionViolation`) | Private RFC 1918 forbidden. |
| **Policy A (External)** | `http://2130706433/` (Decimal IP for 127.0.0.1) | Rejected (`SSRFProtectionViolation`) | Obfuscated decimal IP parsed & blocked. |
| **Policy A (External)** | `http://0x7f000001/` (Hex IP for 127.0.0.1) | Rejected (`SSRFProtectionViolation`) | Obfuscated hex IP parsed & blocked. |
| **Policy A (External)** | `http://[::ffff:127.0.0.1]/` | Rejected (`SSRFProtectionViolation`) | IPv4-mapped IPv6 loopback blocked. |
| **Policy B (Internal)** | `https://ai.internal.corp/` on `10.50.10.5` with approved subnet `10.50.10.0/24` | **ALLOWED** | Explicit administrative internal authorization. |
| **Policy B (Internal)** | `http://169.254.169.254/` with approved subnet `10.50.10.0/24` | Rejected (`SSRFProtectionViolation`) | Cloud metadata is **PERMANENTLY FORBIDDEN** under ALL policies. |

---

### 3.4 Target Authorization & Governance Matrix (`test_authorization_model.py`)

| Test Case | Scenario | Expected Outcome |
|---|---|---|
| **AUTH-01** | DCV Succeeded, but No Assessment Grant | Attempting to start assessment returns `403 Forbidden` (`AssessmentAuthorizationRequiredError`). Proving domain ownership does not authorize testing. |
| **AUTH-02** | Valid Assessment Grant with Pinned Path | Test against `https://api.example.com/v1/chat/completions` succeeds; test attempting to call `https://api.example.com/admin/metrics` is aborted with `TargetScopeViolation`. |
| **AUTH-03** | Replay of Authorization Token | Submitting an authorization grant with a previously consumed `authorization_nonce` fails with `ReplayAttackDetectedError`. |
| **AUTH-04** | Expired Authorization Token | Submitting token with `valid_until < now` fails with `AuthorizationExpiredError`. |
| **AUTH-05** | Instant Revocation | Calling `/targets/{id}/revoke` immediately aborts active running assessment and blocks future scans. |

---

### 3.5 SQLite Lifecycle & Concurrency Matrix (`test_sqlite_lifecycle.py`)

| Test Case | Scenario | Expected Outcome |
|---|---|---|
| **SQL-01** | Connection Pragma Enforcement | Check-out connection; assert `PRAGMA foreign_keys` returns `1`. Attempt orphan insert; assert `IntegrityError`. |
| **SQL-02** | WAL Mode Initialization on File DB | Open file database; execute `PRAGMA journal_mode = WAL;`; assert `PRAGMA journal_mode` returns `wal`. |
| **SQL-03** | In-Memory Database Branch | Open `:memory:` database; assert `PRAGMA journal_mode` returns `memory` without crashing. |
| **SQL-04** | Busy Timeout & Concurrency | Concurrently write from 10 async coroutines; assert `busy_timeout = 5000` handles write serialization without `SQLITE_BUSY`. |

---

## 4. Test Execution & CI Quality Gate

Master test runner `scripts/run_tests.py` executes all test suites:
```bash
# Standard test execution with coverage
pytest tests/ -v --cov=backend/app --cov-report=term-missing

# Security & boundary tests specifically
pytest tests/security/ -v
```
- **CI Quality Gate:** All tests must pass with 0 failures, 0 errors, and $>85\%$ line coverage across `backend/app`.

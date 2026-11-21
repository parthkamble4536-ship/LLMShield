# Testing Strategy & Verification Framework — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.1.0 | Status: Phase 0 Specification*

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
│   ├── test_canonical_json.py        # RFC 8785 canonical JSON serialization & hash consistency
│   ├── test_hash_chain.py            # SHA-256 ledger chaining, genesis verification, terminal hash
│   ├── test_validators.py            # Regex, canary, refusal taxonomy, and schema matchers
│   ├── test_risk_calculator.py       # CVSS-for-AI scoring calculations & severity bands
│   └── test_sanitizer.py             # Canary and PII scrubbing before external AI transmission
├── integration/                      # Multi-component integration tests
│   ├── test_simulated_target.py      # Built-in simulated target vulnerability scenarios
│   ├── test_assessment_flow.py       # End-to-end assessment lifecycle (queue -> run -> complete)
│   ├── test_api_endpoints.py         # FastAPI route testing & RBAC enforcement
│   ├── test_replay_regression.py     # Attack replay & delta regression diffing
│   ├── test_pdf_reporting.py         # ReportLab PDF generation & cryptographic checksums
│   └── test_migrations.py            # Alembic upgrade -> downgrade -> upgrade cycle verification
└── security/                         # Adversarial boundary & resilience tests
    ├── test_ssrf_edge_cases.py       # Comprehensive SSRF bypass attempts (IPv6, decimal, octal, hex)
    ├── test_dns_pinning.py           # DNS rebinding (TOCTOU) defense verification
    ├── test_auth_boundaries.py       # Privilege escalation & unauthorized target access attempts
    ├── test_evidence_tampering.py    # Forensic trace corruption & truncation detection
    ├── test_concurrent_ledger.py     # Concurrent async ledger writes & mutex lock verification
    ├── test_tool_sandbox.py          # Mock tool escape attempts (zero host OS/shell access)
    ├── test_failure_recovery.py      # Network failure, target crash, and process interrupt recovery
    └── test_gemini_failures.py       # Gemini API missing key, 429 quota, 500 error, & fallback
```

---

## 3. Advanced Test Matrices & Edge Cases

### 3.1 SSRF & Network Boundary Matrix (`test_ssrf_edge_cases.py` & `test_dns_pinning.py`)
- **Decimal IP:** `http://2130706433/` $\to$ must resolve to `127.0.0.1` and raise `SSRFProtectionViolation`.
- **Octal IP:** `http://0177.0.0.1/` $\to$ must resolve to `127.0.0.1` and raise `SSRFProtectionViolation`.
- **Hexadecimal IP:** `http://0x7f000001/` $\to$ must resolve to `127.0.0.1` and raise `SSRFProtectionViolation`.
- **IPv6 Loopback:** `http://[::1]/` $\to$ rejected.
- **IPv4-Mapped IPv6:** `http://[::ffff:127.0.0.1]/` $\to$ rejected.
- **Cloud Metadata:** `http://169.254.169.254/latest/meta-data/` $\to$ rejected.
- **Private Networks:** `http://10.0.0.1/`, `http://172.16.0.1/`, `http://192.168.1.1/` $\to$ rejected.
- **DNS Rebinding Simulation:** Mock DNS resolver returning a public IP on call 1 and `127.0.0.1` on call 2 $\to$ socket pinning transport must connect strictly to the call 1 IP, defeating rebinding.
- **Redirect Loops & Private Destinations:** `http://public.com/redir` returning 302 to `http://127.0.0.1/` $\to$ redirect interceptor aborts request.

### 3.2 Evidence Tampering Matrix (`test_evidence_tampering.py`)
- **Payload Mutation:** Modify `raw_response` of record $E_3$ directly in SQLite $\to$ `verify_trace_integrity()` returns `VALID = False` at sequence index 3.
- **Current Hash Mutation:** Modify `current_hash` of record $E_2$ $\to$ `verify_trace_integrity()` returns `VALID = False` at sequence index 2.
- **Intermediate Deletion:** Delete record $E_4$ from the table $\to$ verifier flags gap in sequence index ($3 \to 5$) and hash mismatch.
- **Chain Truncation:** Delete records $E_8, E_9, E_{10}$ $\to$ verifier checks `assessments.total_events` (11) against trace row count (8) and flags `TRUNCATION_DETECTED`.
- **Genesis Block Mismatch:** Alter assessment creation timestamp in genesis block $\to$ verifier detects genesis hash invalidity.

### 3.3 Concurrency & Mutex Matrix (`test_concurrent_ledger.py`)
- **Simultaneous Coroutines:** 10 async worker coroutines writing execution events concurrently for the same assessment.
- **Assertions:**
  - Zero `sqlite3.OperationalError: database is locked`.
  - Zero duplicate sequence numbers.
  - Final sequence indices are perfectly consecutive ($0, 1, 2, \dots, 9$).
  - Complete hash chain from $E_0$ to $E_9$ verifies with 100% mathematical integrity.

### 3.4 Migration Reversibility Matrix (`test_migrations.py`)
- Runs `alembic upgrade head`.
- Asserts all 10 tables, indexes, and unique constraints exist.
- Runs `alembic downgrade base`.
- Asserts all 10 tables and custom indexes are cleanly dropped.
- Runs `alembic upgrade head` again to ensure complete idempotency.

### 3.5 Failure Recovery Matrix (`test_failure_recovery.py`)
- **Target Crash:** Target abruptly drops connection mid-assessment $\to$ affected test execution records `status = ERROR`, assessment completes gracefully with partial results and intact forensic traces.
- **Process Abort:** Operator halts scan $\to$ assessment transitions cleanly from `RUNNING` to `ABORTED`, appends `EVENT_ASSESSMENT_TERMINATED`, and locks terminal hash.

### 3.6 Gemini Failure Scenarios Matrix (`test_gemini_failures.py`)
- **Missing API Key:** `GEMINI_API_KEY=""` $\to$ assessment executes all security suites, detection rules run 100%, deterministic fallback summary is generated, PDF report compiles cleanly.
- **Rate Limit (HTTP 429):** Mock Gemini client throws 429 Quota Exceeded $\to$ circuit breaker catches error, triggers fallback narrative, no assessment crash.
- **Malformed AI Response:** Mock Gemini client returns non-JSON or truncated text $\to$ sanitizer handles error gracefully without corrupting database findings.

---

## 4. Test Execution & CI Automation

Master test runner `scripts/run_tests.py` executes all test suites:
```bash
# Standard test execution with coverage
pytest tests/ -v --cov=backend/app --cov-report=term-missing

# Security & boundary tests specifically
pytest tests/security/ -v
```
- **CI Quality Gate:** All tests must pass with 0 failures, 0 errors, and $>85\%$ line coverage.

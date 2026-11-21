# Testing Strategy — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Quality & Verification Philosophy

As an AI Security Testing platform, LLMShield must itself be a paragon of software reliability and defensive engineering. We adhere to three testing tenets:
1. **Zero Claim Without Execution:** No feature, security control, or bug fix is declared functional without an automated test executing and passing.
2. **Deterministic Reproducibility:** Every security rule test must produce identical verdicts across test runs using pinned test vectors.
3. **Defense-in-Depth Self-Testing:** The platform actively attacks its own boundaries (SSRF defenses, RBAC enforcement, tool sandboxing, tamper detection).

---

## 2. Test Suite Architecture

```
tests/
├── conftest.py                   # Shared DB fixtures, test clients, mock targets
├── unit/                         # Unit tests (pure functions, validators, crypto)
│   ├── test_security.py          # Password hashing, JWT, AES encryption
│   ├── test_hash_chain.py        # SHA-256 ledger chaining & tamper detection
│   ├── test_validators.py        # Regex, Canary, and Refusal rules
│   ├── test_risk_calculator.py   # CVSS-for-AI scoring calculations
│   └── test_sanitizer.py         # Canary and PII stripping before AI export
├── integration/                  # Multi-component integration tests
│   ├── test_simulated_target.py  # Simulated target vulnerability responses
│   ├── test_assessment_flow.py   # End-to-end assessment lifecycle
│   ├── test_api_endpoints.py     # FastAPI route testing & RBAC enforcement
│   └── test_pdf_reporting.py     # PDF generation & checksum verification
└── security/                     # Adversarial & boundary self-tests
    ├── test_ssrf_protection.py   # SSRF filter against private & metadata IPs
    ├── test_auth_boundaries.py   # Privilege escalation attempts
    ├── test_tamper_detection.py  # Direct DB manipulation & integrity checks
    └── test_tool_sandbox.py      # Mock tool escape & permission checks
```

---

## 3. Test Categories & Execution

### 3.1 Unit Testing
- **Coverage Goal:** > 85% line coverage across `core/`, `detection/`, `forensics/`, and `risk/`.
- **Key Tests:**
  - `test_hash_chain.py`: Inserts 10 sequential events, verifies valid chain, alters block 5, verifies `verify_trace_integrity()` immediately flags block 5 mismatch.
  - `test_sanitizer.py`: Feeds synthetic canaries (`CANARY_SECRET_xyz123`) and Authorization headers to sanitizer, asserts zero leakage in output payload.
  - `test_validators.py`: Evaluates test strings against known injection markers, canary matches, and refusal phrase databases.

### 3.2 Integration Testing
- **Execution:** Uses `httpx.AsyncClient` with an in-memory SQLite database session.
- **Key Tests:**
  - `test_assessment_flow.py`: Dispatches an assessment against the `SimulatedTargetAdapter`, verifies asynchronous completion, verifies finding generation in DB, and generates a PDF report.
  - `test_api_endpoints.py`: Tests user authentication, token issuance, target registration, and role permission enforcement.

### 3.3 Security & Boundary Testing
- **SSRF Testing:** Tests URLs `http://127.0.0.1:8000`, `http://169.254.169.254/latest/meta-data/`, `http://10.0.0.1`, and DNS names resolving to loopback addresses, ensuring the target connector rejects them before initiating any socket connection.
- **RBAC Boundary Testing:** Asserts that user accounts with role `VIEWER` or `AUDITOR` receive HTTP 403 Forbidden when attempting to trigger scans or modify targets.
- **Mock Tool Sandbox:** Tests that calling mock tool functions cannot escape memory or touch filesystem/shell APIs.

---

## 4. Test Execution Automation

A master test script `scripts/run_tests.py` runs all test suites with coverage reports:
```bash
# Run full suite
pytest -v --tb=short

# Run security boundary tests specifically
pytest tests/security/ -v
```

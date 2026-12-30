# Implementation Roadmap — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Roadmap Overview & Phasing

LLMShield development follows a phased, verification-driven lifecycle. No module is deemed complete until its code, automated unit/integration tests, documentation, and security checks are executed and passing.

```mermaid
flowchart TD
    P0["Phase 0: Specifications & Foundation (Current)"] --> P1["Phase 1: Environment & Persistence Core"]
    P1 --> P2["Phase 2: Auth, RBAC & Target Management"]
    P2 --> P3["Phase 3: Test Engine & Target Adapters"]
    P3 --> P4["Phase 4: Detection & Risk Intelligence"]
    P4 --> P5["Phase 5: Forensic Ledger & Replay Engine"]
    P5 --> P6["Phase 6: Gemini Advisory Integration"]
    P6 --> P7["Phase 7: Dashboard UI & PDF Reporting"]
    P7 --> P8["Phase 8: Security Hardening & Penetration Verification"]
    P8 --> P9["Phase 9: Release Readiness & Documentation"]
    P9 --> P10["Phase 10: Kali Linux Cross-Platform Validation"]
```

---

## 2. Phase-by-Phase Deliverables

### Phase 0: Architecture & Foundation (Current Phase)
- **Objectives:** Inspect workspace, establish isolation from untouched projects, formulate PRD, Architecture, Threat Model, Database Design, Security Matrix, Roadmap, and Risk Register.
- **Verification Gate:** Formal presentation to user and explicit approval to proceed.

### Phase 1: Engineering Foundation & Persistence Core
- **Objectives:**
  - Create Python 3.13 virtual environment (`venv`) and configure dependencies.
  - Establish directory structure (`backend/app`, `frontend`, `tests`, `docs`, `scripts`).
  - Configure Pydantic v2 `BaseSettings` for environment configuration (`.env.example`).
  - Implement SQLAlchemy 2.0 database engine and initial Alembic migrations for all 10 tables.
  - Setup structured logging and standard error handlers.
  - Configure `pytest` runner and initial smoke test.
- **Verification Gate:** Database migration creates all tables cleanly on SQLite; initial test runner passes.

### Phase 2: Core Backend, Authentication & Target Management
- **Objectives:**
  - Implement Argon2id password hashing and JWT token issuance.
  - Implement FastAPI RBAC dependencies (`ADMIN`, `TESTER`, `AUDITOR`, `VIEWER`).
  - Implement User and Target CRUD endpoints.
  - Implement encrypted storage of target tokens using AES-256-GCM authenticated encryption.
  - Implement target authorization verification mechanism.
  - Build structured audit logging middleware.
- **Verification Gate:** Automated unit/integration tests verifying auth boundaries, encrypted storage, and unverified target rejection.

### Phase 3: Security Test Framework & Target Adapters
- **Objectives:**
  - Implement `BaseTargetAdapter` interface.
  - Implement `SimulatedTargetAdapter` featuring configurable vulnerability modes (vulnerable vs. defended against injection, leaks, tool abuse).
  - Implement `OpenAICompatibleAdapter` and `GenericWebhookAdapter` with strict SSRF filtering.
  - Implement test suite definitions for Modules 2, 3, 4, 5, and 6.
  - Build asynchronous `TestOrchestrator` with non-blocking execution queue.
- **Verification Gate:** Assessment executes end-to-end against `SimulatedTargetAdapter` and persists raw execution records.

### Phase 4: Deterministic Detection Engine & Risk Intelligence
- **Objectives:**
  - Implement rule-based Regex matcher, Canary tracker, and Refusal validator.
  - Implement confidence scoring calculation ($0.0$ to $1.0$).
  - Build AI Risk Calculator: CVSS-for-AI scoring, OWASP LLM category mapping, and remediation template association.
  - Connect execution pipeline to automatic Finding generation.
- **Verification Gate:** 100% of simulated vulnerability test cases trigger correct findings with explainable risk scores without any LLM involvement.

### Phase 5: Forensic Trace, Attack Replay & Regression Engine
- **Objectives:**
  - Implement SHA-256 hash-chained event persistence in `forensic_traces`.
  - Build `verify_trace_integrity()` utility that audits the hash chain and detects tampering.
  - Implement Attack Replay endpoint to re-execute past tests with identical seeds.
  - Implement assessment comparison matrix to detect security regressions between target versions.
- **Verification Gate:** Unit tests confirm that tampering with a database record invalidates the hash verification check; replay returns deterministic results.

### Phase 6: Gemini AI Intelligence Layer (Decoupled)
- **Objectives:**
  - Implement `GeminiClient` wrapper using the Google Gemini SDK.
  - Build `DataSanitizer` to scrub canaries, tokens, and PII prior to external transmission.
  - Implement retry limits, request timeouts, and circuit breaker.
  - Implement `DeterministicFallbackProvider` ensuring full operational capability if the Gemini API key is missing or offline.
- **Verification Gate:** Tests verify that assessment completion and reporting work identically with Gemini disabled or enabled.

### Phase 7: Web Dashboard & Enterprise PDF Reporting
- **Objectives:**
  - Develop responsive single-page dashboard (Overview, Targets, Assessments, Live Execution, Findings, Forensics, Replay, Reports, Settings).
  - Implement ReportLab enterprise PDF generator: Executive Summary, Risk Matrix, Findings with Evidence, Forensic Verification Certificate.
  - Implement JSON and CSV data exporters.
- **Verification Gate:** PDF and JSON reports successfully generated and verified for layout, accuracy, and formula-injection safety.

### Phase 8: Security Hardening & Penetration Testing
- **Objectives:**
  - Perform SSRF testing against private IP ranges (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`).
  - Verify RBAC privilege enforcement on all endpoints.
  - Verify mock tool sandboxing (confirm zero host OS escape).
  - Test rate limiting, input validation bounds, and error handling sanitization.
- **Verification Gate:** Zero high/critical findings in self-assessment; test coverage > 85%.

### Phase 9: Release Readiness & Documentation
- **Objectives:**
  - Package Dockerfile and docker-compose configurations.
  - Produce comprehensive user guide, API reference, deployment guide, and release checklist.
  - Verify clean installation workflow from scratch on Windows 11.
- **Verification Gate:** Fresh installation in clean directory succeeds with one command.

### Phase 10: Kali Linux Validation
- **Objectives:**
  - Clone repository in native Kali Linux test workspace.
  - Run setup script, execute migrations, run full automated test suite.
  - Verify dashboard launch and run simulated assessment end-to-end.
  - Document validation report in `docs/KALI_VALIDATION.md`.
- **Verification Gate:** 100% test pass rate on native Kali Linux.

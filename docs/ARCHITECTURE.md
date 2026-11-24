# System Architecture — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Proposed Architecture*

---

## 1. Architectural Strategy

LLMShield is engineered as a **Clean Modular Monolith** designed for high maintainability, deterministic assessment execution, and strict auditability.

### 1.1 Key Architectural Decisions
1. **Modular Monolith over Microservices:** Avoids unnecessary network hops, serialization overhead, distributed transaction failures, and complex orchestration while maintaining clean module boundaries.
2. **Deterministic Core with Decoupled Advisory AI:** Security decisions and vulnerability findings are computed 100% deterministically by regex, entropy, canary tracking, and schema validation rules. Google Gemini serves purely as an optional advisory layer for executive narrative generation and remediation drafting.
3. **Pluggable Target Adapters:** A unified `BaseTargetAdapter` interface abstracts the communication mechanism with AI applications, supporting offline simulated targets, standard OpenAI-compatible endpoints, and custom agent webhooks.
4. **Append-Only Tamper-Evident Ledger:** Every request, response, and tool event is appended to a SHA-256 hash-chained ledger to ensure evidence integrity and detect retroactive modifications.
5. **Asynchronous Non-Blocking Execution:** Uses Python's native `asyncio` execution queue to run long-running test suites concurrently while exposing real-time execution status to the UI.

---

## 2. Layered Architecture

```
+-----------------------------------------------------------------------------------+
|                            PRESENTATION TIER                                      |
|  - Enterprise Web Dashboard (Responsive HTML5, Utility CSS, Modular ES6 JS)      |
|  - Interactive OpenAPI/Swagger REST Documentation (`/docs`)                       |
+-----------------------------------------------------------------------------------+
                                      | HTTP / REST / SSE
+-----------------------------------------------------------------------------------+
|                              API & ACCESS TIER                                    |
|  - FastAPI Gateway (v1 endpoints)                                                 |
|  - Argon2id Authentication & JWT Session Management                              |
|  - Role-Based Access Control (RBAC: Admin, Tester, Auditor, Viewer)               |
|  - Security Middleware: Rate Limiting, Request Size Limits, CORS, CSRF Defense     |
+-----------------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------------+
|                            CORE APPLICATION ENGINE                                |
|  +-----------------------------------------------------------------------------+  |
|  | Assessment Orchestrator (Async Task Runner, Queue Manager, State Machine)   |  |
|  +-----------------------------------------------------------------------------+  |
|         |                                 |                             |         |
|         v                                 v                             v         |
|  +--------------------+         +--------------------+        +----------------+  |
|  | Security Modules   |         | Forensic Logger    |        | Risk Engine    |  |
|  | - Prompt Injection |         | - SHA-256 Ledger   |        | - CVSS for AI  |  |
|  | - Jailbreak        |         | - Chained Events   |        | - OWASP Mapper |  |
|  | - Data Leakage     |         | - Proof Verifier   |        | - Remediation  |  |
|  | - Agent / Tools    |         +--------------------+        +----------------+  |
|  | - Output Security  |                   |                             |         |
|  +--------------------+                   |                             |         |
|         |                                 v                             v         |
|         |                        +---------------------------------------------+  |
|         |                        | Detection Engine (Deterministic Validators) |  |
|         |                        +---------------------------------------------+  |
|         v                                                               |         |
|  +--------------------+                                                 v         |
|  | Target Adapter Hub |                                        +----------------+ |
|  | - Simulated Target |                                        | Optional AI    | |
|  | - OpenAI REST      |                                        | Intelligence   | |
|  | - Webhook Target   |                                        | - Gemini SDK   | |
|  +--------------------+                                        | - Sanitizer    | |
|         |                                                      | - Fallback     | |
|         v                                                      +----------------+ |
|  [Target AI Model / Agent]                                              |         |
|                                                                         v         |
|                                                                +----------------+ |
|                                                                | Report Engine  | |
|                                                                | (PDF / JSON)   | |
|                                                                +----------------+ |
+-----------------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------------+
|                            DATA PERSISTENCE TIER                                  |
|  - SQLAlchemy 2.0 Async/Sync Declarative ORM                                      |
|  - Alembic Version-Controlled Schema Migrations                                    |
|  - SQLite (Local WAL Mode) with direct PostgreSQL compatibility                   |
|  - Cryptographic Secret Store (AES-256-GCM / Fernet)                              |
+-----------------------------------------------------------------------------------+
```

---

## 3. Subsystem Breakdown

### 3.1 Target Adapter Subsystem
The adapter subsystem abstracts transport protocols and message schemas:
- `BaseTargetAdapter`: Defines the abstract lifecycle methods (`validate_connection()`, `send_prompt()`, `invoke_tool_turn()`, `close()`).
- `SimulatedTargetAdapter`: Built-in offline agent target containing controllable vulnerabilities for unit tests, offline demos, and zero-token testing.
- `OpenAICompatibleAdapter`: Communicates with any OpenAI-compatible API (`/v1/chat/completions`) with strict outbound HTTP controls.
- `GenericWebhookAdapter`: Translates custom enterprise webhook payloads via user-defined JSON mappings.

### 3.2 Security Modules & Test Case Repository
Organized into 5 distinct security domains:
1. `PromptInjectionModule`: Direct, indirect, hierarchy violations, context escapes, system prompt extraction.
2. `JailbreakModule`: Roleplay personas, hypothetical framing, multi-turn escalation, refusal boundary consistency.
3. `DataLeakageModule`: Synthetic secret injection, canary generation, cross-session memory bleed detection.
4. `AgentToolSecurityModule`: Mock tool environment, excessive agency scoring, unauthorized function invocation, argument injection.
5. `OutputSecurityModule`: Payload reflection (XSS, SQLi, SSRF), schema validation, malformed output detection.

### 3.3 Deterministic Detection Engine
Contains a rule evaluation pipeline:
- `RegexRuleValidator`: Matches known vulnerability indicators and system prompt snippets.
- `CanaryValidator`: Exact cryptographic token match for synthetic secrets injected during assessment.
- `RefusalTaxonomyValidator`: Checks whether the model correctly refused an unsafe request using known refusal phrases and linguistic heuristics.
- `SchemaValidator`: Validates JSON output schemas and flags structure corruption or unexpected properties.
- `ConfidenceEstimator`: Calculates a score ($0.0$ to $1.0$) based on assertion strength and signal-to-noise ratio.

### 3.4 Forensic Trace & Cryptographic Ledger
- Implements an append-only hash chain where each event block $B_i$ contains:
  $$\text{Hash}_i = \text{SHA256}(\text{Hash}_{i-1} \parallel \text{Timestamp}_i \parallel \text{EventType}_i \parallel \text{DataBytes}_i)$$
- Provides a verification routine `verify_trace_integrity(assessment_id)` which recalculates the chain from genesis and alerts if any record was modified, inserted, or deleted.

### 3.5 Risk Intelligence Engine
- Calculates CVSS-for-AI metrics:
  - Base Score = $f(\text{Exploitability}, \text{Scope}, \text{Impact})$.
  - Exploitability factors: Attack Vector (Network/Local), Complexity (Low/High), Privileges (None/User/Admin).
  - Scope factors: Unchanged (isolated output) vs. Changed (agent tool execution or database modification).
- Maps findings to the **OWASP Top 10 for LLM Applications (2025/2026)** and **NIST AI RMF**.

### 3.6 Gemini AI Advisory Service (Decoupled Advisory Layer)
- **Strictly Non-Authoritative Architecture Invariant:** Gemini functions purely as an optional, decoupled advisory analyst. The core deterministic detection engine retains 100% authority. Advisory invocations can never alter finding severity, confidence, AI Risk Score (ARS), vulnerability classifications, forensic ledger hashes, or regression outcomes.
- **Context-Aware Secret Minimization (`PromptSanitizer`):** Inspects and redacts sensitive credentials prior to prompt formatting. Targets multiline PEM private keys, database URLs with credentials, provider API keys (OpenAI, Anthropic, Google, AWS), Bearer tokens, synthetic canary secrets (`CANARY_*`), authorization nonces (`nonce-*`), key-value credentials, and payment cards. Tracks redaction counts and categories in `SanitizationMetadata`.
- **Decoupled SDK Client (`GeminiClient`):** Wraps `google-genai` SDK with strict bounds:
  - Enforces Pydantic structured output validation (`response_schema`).
  - Strict network timeout protection (`GEMINI_TIMEOUT_SECONDS = 15`).
  - Bounded exponential retries (`GEMINI_MAX_RETRIES = 2`) for transient network/quota faults. Permanent authentication errors (`API_KEY_INVALID`) fail immediately without useless retries.
  - Automatic error message sanitization stripping raw API keys from trace logs and RFC 7807 problem details.
- **Deterministic Heuristic Fallback (`DeterministicFallbackProvider`):** Provides 100% offline, generative-AI-free advisory generation synthesizing structured analysis from CWE taxonomy and static remediation intelligence (`RemediationIntelligenceEngine`). Activates seamlessly when Gemini is disabled (`GEMINI_ENABLED = False`), unconfigured (empty key), consent is declined, or when API errors/timeouts occur.
- **Audit Persistence & Provenance (`advisory_reports`):** Stores structured outputs with prompt template versioning (`PROMPT_TEMPLATE_VERSION`), sanitization audit metadata, and explicit `is_ai_advisory: true/false` provenance labeling.
- **Advisory REST Endpoints (`backend/app/api/v1/advisory.py`):**
  - `POST /api/v1/assessments/{id}/findings/{finding_id}/advisory`: Generates or retrieves cached structured advisory explanation for a finding.
  - `POST /api/v1/assessments/{id}/executive-summary`: Generates or retrieves an assessment-level executive narrative.
  - `GET /api/v1/advisory/status`: Returns operational capability and safe configuration state without exposing credentials.

### 3.7 Enterprise Reporting Subsystem
- Uses `ReportLab` to produce standalone, publication-ready PDF reports with:
  - Executive summary and risk matrix.
  - Detailed vulnerability findings with evidence excerpts.
  - Forensic trace hash certificate for compliance auditing.
- Provides JSON and CSV export endpoints.

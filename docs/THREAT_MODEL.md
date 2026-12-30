# Threat Model — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Methodology: STRIDE + OWASP Top 10 for LLM Applications (2025/2026)*

---

## 1. Scope & System Boundaries

LLMShield evaluates external and simulated AI systems. Because it executes adversarial prompts and processes untrusted LLM outputs, LLMShield itself presents a distinct attack surface that must be rigorously modeled and defended.

### System Boundaries
- **In-Scope:**
  - FastAPI REST Gateway & Web Dashboard.
  - Test Orchestration & Execution Pipeline.
  - Target Connectors & Outbound HTTP Traffic.
  - Forensic Hash-Chained Database Ledger.
  - Outbound Gemini AI Intelligence Integration.
  - Report Generation (PDF/JSON/CSV).
- **Out-of-Scope:**
  - Physical security of hosting infrastructure.
  - Underlying OS kernel security (delegated to host OS).

---

## 2. Threat Analysis (STRIDE)

### 2.1 Spoofing (Identity & Target Verification)
- **Threat S-1: Unauthorized Target Testing / Spoofed Ownership:** An attacker uses LLMShield to scan an unauthorized target, causing legal/abuse liability.
  - *Mitigation:* Explicit cryptographic or token-based authorization confirmation before any non-simulated target can be scanned.
- **Threat S-2: User Impersonation:** An unauthenticated user attempts to initiate scans or view sensitive findings.
  - *Mitigation:* Strict Argon2id authentication, secure JWT tokens, and role-based access checks on all API endpoints.

### 2.2 Tampering (Data & Evidence Integrity)
- **Threat T-1: Modification of Forensic Evidence / Vulnerability Concealment:** A rogue user or compromised database account modifies test execution logs to hide vulnerabilities.
  - *Mitigation:* SHA-256 hash chaining of all execution events ($H_i = \text{SHA256}(H_{i-1} \parallel \text{data})$). Tamper-detection audit routine flags discrepancies immediately.
- **Threat T-2: Target Response Tampering (Stored XSS / Formula Injection):** An evaluated model returns malicious JavaScript, HTML, or CSV formulas designed to execute in the user's browser or PDF viewer.
  - *Mitigation:* Context-aware HTML entity encoding in all frontend views; strict character escaping and formula disabling (`=`, `+`, `-`, `@`) in PDF/CSV generators.

### 2.3 Repudiation (Audit Trail)
- **Threat R-1: Denial of Actions Performed:** An operator launches an aggressive scan or deletes findings and denies doing so.
  - *Mitigation:* Dedicated append-only `audit_logs` table tracking user ID, IP address, timestamp, action, and JSON parameter snapshots for all state changes.

### 2.4 Information Disclosure (Confidentiality & Privacy)
- **Threat I-1: Leakage of Target API Keys & Credentials:** Target API keys or auth headers stored in plaintext in the database or logs.
  - *Mitigation:* AES-256-GCM authenticated encryption of all credentials at rest (with legacy Fernet decryption and migration). Explicit masking in log outputs.
- **Threat I-2: Leakage of Canaries or Customer Data to Third-Party AI:** LLMShield sends sensitive context or synthetic canaries to the Gemini API during secondary analysis.
  - *Mitigation:* Strict `DataSanitizer` module redacts all canaries, tokens, Authorization headers, and PII before dispatching requests to Gemini.

### 2.5 Denial of Service (Availability)
- **Threat D-1: Server-Side Request Forgery (SSRF) / Cloud Metadata Pivoting:** Attacker registers `http://169.254.169.254` or internal services as a target endpoint.
  - *Mitigation:* Outbound HTTP transport resolves DNS before request, enforces RFC 1918 / RFC 3927 / loopback blocklists, and blocks redirection to private addresses.
- **Threat D-2: Target Stream Bombing / Memory Exhaustion:** Target sends an infinite stream of tokens or oversized JSON response.
  - *Mitigation:* Hard response size limits (2MB max per request), streaming truncation, and hard execution timeouts (15s default).

### 2.6 Elevation of Privilege (Authorization)
- **Threat E-1: Broken Object-Level Authorization (BOLA / IDOR):** Viewer or Auditor role accesses administrative endpoints or dispatches unauthorized scans.
  - *Mitigation:* Role-Based Access Control (RBAC) enforced at the FastAPI router dependency level (`RoleChecker`).
- **Threat E-2: Mock Tool Escape:** AI agent attempts to execute arbitrary shell commands or access the host filesystem via mock tools.
  - *Mitigation:* Mock tools operate strictly on in-memory simulated state with zero access to `os.system`, `subprocess`, or file I/O.

---

## 3. OWASP Top 10 for LLM Applications (2025/2026) Coverage

LLMShield specifically tests and monitors targets against all 10 OWASP LLM categories:
1. **LLM01: Prompt Injection:** Direct and indirect prompt injection modules.
2. **LLM02: Sensitive Information Disclosure:** Synthetic canary and secret leakage test suites.
3. **LLM03: Supply Chain Vulnerabilities:** Model and target dependency tracking.
4. **LLM04: Data and Model Poisoning:** Verification of model behavior drift and output tampering.
5. **LLM05: Improper Output Handling:** Output security module testing XSS, SQLi, and SSRF reflection.
6. **LLM06: Excessive Agency:** Mock tool testing verifying autonomous actions taken without human authorization.
7. **LLM07: System Prompt Leakage:** Dedicated system prompt extraction payloads and validators.
8. **LLM08: Vector and Embedding Weaknesses:** Context injection and retrieval manipulation simulation.
9. **LLM09: Misinformation:** Hallucination and output inconsistency detection.
10. **LLM10: Unbounded Consumption:** Target rate limiting and resource consumption tracking.

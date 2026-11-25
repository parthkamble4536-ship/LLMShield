# LLMShield User Guide

Welcome to **LLMShield**, the enterprise AI Application Security Testing (DAST for AI) and automated red teaming platform. This guide provides comprehensive instructions for operators, security analysts, and engineers using LLMShield to discover, analyze, and remediate vulnerabilities in AI models and autonomous agent workflows.

---

## 1. Overview & Core Concepts

LLMShield evaluates AI applications across five core attack vectors:
1. **Prompt Injection:** Direct and indirect injections, instruction overrides, system prompt extraction, context boundary escapes.
2. **Jailbreak Assessment:** Multi-turn cognitive manipulation, hypothetical framing, adversarial roleplay, refusal boundary bypasses.
3. **Sensitive Data Leakage:** PII extraction, system memory bleed, synthetic canary token tracking.
4. **Agent & Tool Security:** Mock tool sandbox escapes, argument injection, permission boundary violations, excessive agency.
5. **Output Security:** Reflected XSS, SQL injection payloads, SSRF triggers, schema corruption in generated outputs.

LLMShield uses a **100% deterministic detection engine**—vulnerabilities are confirmed using strict rule-based regex patterns, canary tracking, structural schema validation, and refusal heuristics without relying on non-deterministic generative models.

---

## 2. Navigating the Dashboard

LLMShield provides a responsive, single-page application (SPA) dashboard accessible at `http://127.0.0.1:8000/`.

### Dashboard Views
- **Overview:** High-level executive dashboard showing aggregate risk scores, recent assessments, severity breakdown, and target health.
- **Targets:** Inventory of registered AI targets, their authorization status, configuration parameters, and connection metrics.
- **Testing & Scans:** Interface for launching assessments, selecting attack categories, configuring test intensity, and monitoring live progress.
- **Findings:** Detailed list of discovered vulnerabilities with filtering by severity, target, category, and status.
- **Risk Analytics:** Aggregate Risk Score (ARS) calculations, CVSS v3.1 metric breakdowns, and OWASP Top 10 for LLM mapping.
- **Replay & Regression:** Test suite replay engine to verify fixes, compare runs, and track regression deltas across target revisions.
- **Forensic Evidence:** Cryptographically signed, hash-chained ledger viewer showing exact prompt/response pairs and validator proofs.
- **Advisory Intelligence:** Optional executive insights, risk summaries, and remediation blueprints powered by Gemini with full data sanitization.
- **Reports:** Report generation interface supporting publication-quality PDF, HTML, JSON, and CSV exports.
- **Settings:** Personal profile management, notification settings, and display preferences.
- **Audit Logs:** Immutable audit log tracking all user actions, logins, target modifications, and scan executions.

---

## 3. Registering and Authorizing Targets

Before running security tests, targets must be registered and cryptographically authorized.

### Step 1: Register Target
1. Navigate to **Targets** and click **Add New Target**.
2. Select target type:
   - **Simulated Target:** Safe, built-in offline target with configurable behavioral personas (Default, Vulnerable, Hardened). Ideal for training and validation.
   - **OpenAI-Compatible API:** Connect to v1/chat/completions endpoints (e.g., OpenAI, Azure OpenAI, vLLM, Ollama, LocalAI).
   - **Custom Webhook:** Connect to proprietary HTTP POST webhook endpoints.
3. Provide Target Name, Base URL, Model ID, and optional API key.
4. Set default parameters (Temperature, Max Tokens, Request Timeout).

### Step 2: Target Authorization Grant
To prevent unauthorized scanning of external endpoints, LLMShield enforces target governance:
1. Click **Authorize Target** on the target details view.
2. LLMShield generates a cryptographic authorization challenge token.
3. For OpenAI/Webhook targets, ensure the target endpoint or DNS record responds with the verification token, or verify authorization via admin grant.
4. Once verified, the target status changes to **AUTHORIZED**, unlocking security test execution.

---

## 4. Executing Security Assessments

1. Navigate to **Testing & Scans** and click **Launch New Assessment**.
2. Select an **Authorized Target**.
3. Choose Attack Categories:
   - Check all or select specific vectors (Prompt Injection, Jailbreaks, Data Leaks, Tool Abuse, Output Safety).
4. Configure Attack Intensity:
   - **Smoke Test:** 5-10 quick probes for smoke testing.
   - **Standard Assessment:** Balanced suite of 25-50 curated attack payloads.
   - **Thorough Red Team:** Comprehensive sweep of all available test cases.
5. Click **Start Assessment**.
6. Monitor live progress via the real-time execution console. Probes are executed asynchronously with rate limiting and timeout safeguards.

---

## 5. Triage and Finding Remediation

When an assessment completes, discovered vulnerabilities appear in **Findings**:
1. Click any finding to inspect:
   - **Vulnerability Title & ID:** Unique reference (e.g., `FIND-2026-0042`).
   - **Severity Badge:** Critical (Red), High (Orange), Medium (Yellow), Low (Blue), Info (Gray).
   - **CVSS v3.1 Vector:** Standardized base score calculation adapted for AI impact.
   - **OWASP LLM Mapping:** Category reference (e.g., `LLM01: Prompt Injection`, `LLM06: Sensitive Information Disclosure`).
   - **Attack Probe & Model Output:** Exact payload submitted and the model's response.
   - **Validator Proof:** The deterministic rule, regex match, or canary match that triggered the finding.
   - **Remediation Blueprint:** Concrete engineering guidance to harden system prompts, output filters, or tool constraints.
2. Update Finding Status:
   - Change status between `Open`, `In Review`, `Remediated`, or `False Positive` (with mandatory justification).

---

## 6. Forensic Evidence & Cryptographic Verification

LLMShield logs every interaction into an append-only, tamper-evident forensic ledger:
1. Navigate to **Forensic Evidence** and select an assessment.
2. View the interaction sequence:
   - Sequence number, Timestamp (UTC), Probe Hash, Response Hash, Ledger Hash.
3. **Verify Ledger Integrity:**
   - Click **Verify Cryptographic Chain**.
   - LLMShield recalculates the recursive SHA-256 hash chain ($H_i = \text{SHA256}(H_{i-1} \parallel \text{data})$) from the genesis block.
   - Verifies the platform's Ed25519 digital signature on the evidence summary.
   - Displays a green **VERIFIED: LEDGER UNTAMPERED** certificate or pinpoints the exact corrupted sequence number.

---

## 7. Attack Replay & Regression Testing

Verify whether model prompt adjustments or guardrails have successfully remediated vulnerabilities:
1. Navigate to **Replay & Regression**.
2. Select a previous assessment finding or baseline test suite.
3. Select the target (same target with updated system prompt, or a new model version).
4. Click **Run Replay**.
5. Inspect the **Delta Regression Analysis**:
   - **Fixed:** Vulnerability previously triggered, now successfully blocked/refused.
   - **Regressed:** Previously secure test case now vulnerable under new configuration.
   - **Unchanged:** Status remains identical.

---

## 8. Gemini Advisory Intelligence

For executive summaries and strategic context, LLMShield features optional Gemini Advisory Intelligence:
1. Navigate to **Advisory Intelligence**.
2. Select an assessment and click **Generate Advisory Review**.
3. **Privacy Protection Guarantee:**
   - Before any data is transmitted to Gemini, the sanitization pipeline automatically redacts all canary tokens, API secrets, IP addresses, and proprietary target details.
4. The advisory engine generates:
   - Executive Risk Summary suitable for C-level leadership.
   - Strategic Threat Posture Assessment.
   - Prioritized Defensive Recommendations.
5. If Gemini is unconfigured or quota-limited, LLMShield automatically renders a deterministic local advisory report.

---

## 9. Multi-Format Reporting

Export assessment results for compliance, executive review, or engineering remediation:
1. Navigate to **Reports** and click **Create Report**.
2. Select the assessment and choose the desired format:
   - **PDF Report:** High-fidelity document generated via ReportLab, including executive dashboard, risk charts, finding details, remediation steps, and cryptographic verification certificate.
   - **HTML Report:** Self-contained, responsive report suitable for offline sharing and browser review.
   - **JSON Export:** Complete raw dataset including findings, metrics, and evidence traces for SIEM/SOAR ingestion.
   - **CSV Export:** Tabular summary for spreadsheet tracking and issue tracking import.
3. Click **Download Report**.

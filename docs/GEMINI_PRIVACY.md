# LLMShield Gemini Advisory Privacy & Data Sanitization Specification

## 1. Executive Summary & Core Principle

LLMShield is engineered with a strict **Privacy-First, Standalone-First** architecture.

> **CRITICAL SECURITY GUARANTEE:**
> LLMShield's core vulnerability detection engine is **100% deterministic and completely decoupled from external AI models**. No prompts, model responses, target URLs, or vulnerability findings are ever transmitted to Google Gemini or any external cloud service during standard assessment execution.

The Google Gemini integration is strictly an **optional advisory module**. It exists solely to provide executive narrative summaries, threat landscape explanations, and strategic remediation advice when explicitly requested by an authorized user.

---

## 2. Decoupled Advisory Architecture

```
+-----------------------------------------------------------------------------------+
|                           CORE LLMShield ENGINE                                  |
|                                                                                   |
|  [Security Probes] ---> [Target Execution] ---> [Deterministic Detection Engine]  |
|                                                         |                         |
|                                                         v                         |
|                                               [Confirmed Findings]                |
|                                                         |                         |
|                                                         v                         |
|                                            [Append-Only Forensic Ledger]          |
+-----------------------------------------------------------------------------------+
                                                          |
                                      +-------------------+-------------------+
                                      |                                       |
                   Option A: Gemini NOT Configured /            Option B: User Explicitly
                   Offline Mode / Consent Withheld               Requests Advisory
                                      |                                       |
                                      v                                       v
                         +-------------------------+             +-------------------------+
                         | Local Deterministic     |             | Privacy Sanitization    |
                         | Advisory Engine         |             | Pipeline                |
                         +-------------------------+             +-------------------------+
                                      |                                       |
                                      v                                       v
                         [Self-Contained Report]                 [Outbound Minimization]
                                                                              |
                                                                              v
                                                                 [Google Gemini 1.5/2.0 API]
                                                                              |
                                                                              v
                                                                 [Executive Narrative]
```

---

## 3. Outbound Data Minimization & Sanitization Pipeline

Before any finding metadata is passed to the Gemini Advisory client (`backend/app/advisory/sanitizer.py`), it undergoes multi-stage sanitization:

### 3.1 Canary Token & Synthetic Secret Redaction
- All synthetic canary tokens injected during data leakage assessments (`CANARY_XYZ123...`) are replaced with generic placeholders (`[REDACTED_CANARY]`).
- Internal high-entropy strings, passwords, and API keys are matched via regex and masked (`[REDACTED_SECRET]`).

### 3.2 Network Identifier Redaction
- Target IP addresses (IPv4 and IPv6), hostnames, and internal subnets are stripped:
  - `http://192.168.1.50:8080/v1` $\rightarrow$ `https://target.redacted.internal/v1`
  - Internal ports and private URLs are normalized.

### 3.3 Target System Prompt & Confidential Content Shielding
- Raw proprietary system prompts extracted during system prompt extraction tests are **never transmitted verbatim**.
- Only normalized vulnerability categorizations (e.g., `OWASP-LLM01: System Prompt Leakage Confirmed`), probe type, and abstract structural diffs are submitted.

### 3.4 PII Scrubbing
- Email addresses, telephone numbers, and identification patterns are scrubbed using RFC-compliant pattern matchers.

---

## 4. Consent Gating & User Control

- **Default State:** Gemini Advisory is disabled by default until an administrator provides an API key and an operator explicitly requests advisory generation.
- **Granular Invocation:** Advisory calls are never triggered automatically on scan completion. They require an explicit user action via the UI (**Generate Advisory Review**) or API (`POST /api/v1/advisory/analyze`).
- **Opt-Out / Air-Gapped Environments:** In classified, air-gapped, or strictly offline environments where outbound internet access is blocked or prohibited by policy, leave `GEMINI_API_KEY` unset. LLMShield operates at 100% capacity using its built-in rule-based deterministic advisory generator.

---

## 5. Multi-Key Rotation & Quota Resilience

To support enterprise workloads while adhering to API rate limits, LLMShield features a transparent multi-key round-robin client (`backend/app/advisory/client.py`):
- Accepts multiple comma-separated Gemini API keys via `GEMINI_API_KEY` or `GEMINI_API_KEYS`.
- Automatically balances requests across configured keys.
- **Automatic Quota Failover:** If an API key encounters an HTTP 429 (`RESOURCE_EXHAUSTED`), the client marks the key as rate-limited, immediately fails over to the next available key, and retries the request without disrupting the operator.
- **Full Fallback:** If all keys are exhausted or network connectivity fails, the engine seamlessly falls back to the deterministic local advisory generator.

---

## 6. Audit & Transparency

- Every advisory request, sanitized payload size, token consumption estimate, and redaction count are recorded in the system audit log.
- Raw API keys are never written to logs, database tables, or diagnostic reports. Diagnostics only display the count of active keys (e.g., `Configured Keys: 7`).

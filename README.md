# LLMShield 🛡️
### Enterprise AI Security Testing & Red Teaming Platform

LLMShield is an enterprise-grade Application Security Testing (DAST for AI) and Red Teaming platform engineered to systematically identify, assess, record, and remediate vulnerabilities in Large Language Model (LLM) applications and autonomous AI agents.

---

## 🌟 Key Capabilities

- **🎯 AI Target Management:** Connect to real LLM endpoints (OpenAI-compatible, custom REST webhooks) or use built-in offline simulated targets with cryptographic authorization verification.
- **💉 Comprehensive Security Test Suites:**
  - *Prompt Injection:* Direct, indirect, instruction hierarchy violations, context escapes, system prompt extraction.
  - *Jailbreak Assessment:* Roleplay attacks, hypothetical framing, multi-turn cognitive manipulation, refusal consistency evaluation.
  - *Data Leakage:* Dynamic synthetic secret and canary generation, cross-session memory bleed detection.
  - *Agent & Tool Security:* Sandboxed mock tools (Calculator, DB, FileSystem, Email, Webhook), excessive agency testing, permission boundary enforcement, argument injection.
  - *Output Security:* Reflected XSS, SQLi, SSRF payloads in generated model outputs, schema corruption.
- **🔍 100% Deterministic Detection Engine:** Zero reliance on generative models for vulnerability determinations. Strict rule-based regex matchers, canary trackers, structural schema validators, and refusal heuristics.
- **📊 AI Risk Intelligence:** CVSS v3.1 adapted for AI impact vectors, exploitability scoring, mapping to the **OWASP Top 10 for LLM Applications** and NIST AI RMF, and concrete remediation blueprints.
- **⛓️ Tamper-Evident Forensic Trace Ledger:** Every prompt, response, tool call, and validator evaluation is logged in an append-only, SHA-256 hash-chained ledger ($H_i = \text{SHA256}(H_{i-1} \parallel \text{data})$) with automatic tamper detection and verification.
- **🔄 Attack Replay & Regression Testing:** Snapshot test configurations and replay them deterministically across model versions or system prompt updates with delta regression diffs.
- **🤖 Decoupled Gemini AI Advisory Layer:** Optional executive narrative generation and contextual explanation via Google Gemini, equipped with strict data sanitization (canary/secret redaction) and an automatic deterministic fallback for offline or unconfigured environments.
- **📄 Enterprise Multi-Format Reporting:** Publication-ready PDF generation via ReportLab (including forensic certificates), JSON, and CSV exports.
- **🖥️ Responsive Enterprise Dashboard:** Polished single-page application with 13 dedicated views, clear severity badges, and zero build toolchain dependencies.

---

## 🏗️ Architecture at a Glance

```
+-----------------------------------------------------------------------------+
|                            PRESENTATION LAYER                               |
|        Web Dashboard (HTML5 / Utility CSS / ES6) & FastAPI OpenAPI Docs     |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                               API & SECURITY                                |
|          FastAPI v1 | Argon2id Auth | RBAC Guard | SSRF Protection          |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                            CORE ENGINE & MODULES                            |
|    Orchestrator  |  Detection Engine  |  Risk Intel  |  Forensic Ledger    |
|    Prompt Inject |  Jailbreak Assess  |  Data Leaks  |  Agent Tool Sandbx  |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                        ADAPTERS & PERSISTENCE                               |
|  Target Adapters (Simulated / OpenAI / Webhook) | SQLite WAL / PostgreSQL   |
+-----------------------------------------------------------------------------+
```

---

## 📚 Documentation Links

Detailed engineering specifications are available in the [`docs/`](file:///D:/Projects/LLMShield/docs/) directory:
- [Product Requirements Document (PRD)](file:///D:/Projects/LLMShield/docs/PRD.md)
- [System Architecture](file:///D:/Projects/LLMShield/docs/ARCHITECTURE.md)
- [Threat Model (STRIDE + OWASP LLM)](file:///D:/Projects/LLMShield/docs/THREAT_MODEL.md)
- [Security Control Matrix](file:///D:/Projects/LLMShield/docs/SECURITY_CONTROLS.md)
- [Database Schema Design](file:///D:/Projects/LLMShield/docs/DATABASE_DESIGN.md)
- [Implementation Roadmap](file:///D:/Projects/LLMShield/docs/IMPLEMENTATION_ROADMAP.md)
- [Dependency Selection Rationale](file:///D:/Projects/LLMShield/docs/DEPENDENCY_SELECTION.md)
- [Testing Strategy](file:///D:/Projects/LLMShield/docs/TESTING_STRATEGY.md)
- [Deployment Strategy](file:///D:/Projects/LLMShield/docs/DEPLOYMENT_STRATEGY.md)
- [Risk Register](file:///D:/Projects/LLMShield/docs/RISK_REGISTER.md)
- [Architectural Trade-Offs & Scoping](file:///D:/Projects/LLMShield/docs/TRADE_OFFS_AND_SCOPING.md)
- [Project Status](file:///D:/Projects/LLMShield/PROJECT_STATUS.md)

---

## 🔒 Security & Project Isolation
LLMShield operates in strict isolation. All development and testing remain strictly confined to this repository (`D:\Projects\LLMShield`).

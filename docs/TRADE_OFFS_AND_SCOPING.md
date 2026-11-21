# Architectural Trade-Offs & Scope Boundaries — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Architectural Trade-Off Analysis

### 1.1 Architecture: Modular Monolith vs. Distributed Microservices
- **Decision:** Modular Monolith with strict boundary encapsulation.
- **Trade-Off Considered:** Microservices offer independent service scaling and polyglot runtimes. However, for an AI security assessment platform, microservices introduce severe downsides:
  - Network latency between orchestrator, detection engine, and database slows down multi-turn evaluations.
  - Maintaining a distributed SHA-256 hash-chained ledger across microservice boundaries requires distributed consensus protocols (e.g., Raft), introducing immense complexity for zero practical gain.
  - Operational overhead (Kubernetes, service meshes, distributed tracing) harms standalone developer usability on Kali Linux and Windows laptops.
- **Outcome:** Clean Python package boundaries (`app.engine`, `app.detection`, `app.forensics`, `app.risk`) provide identical decoupling, easy maintenance, and 10x faster execution without external infrastructure dependencies.

### 1.2 Detection Strategy: Deterministic Rules vs. LLM-as-a-Judge
- **Decision:** Deterministic rule and canary validation for all vulnerability determinations; Generative AI (Gemini) restricted to secondary narrative analysis only.
- **Trade-Off Considered:** "LLM-as-a-Judge" is convenient for unstructured evaluation. However:
  - Generative models are non-deterministic: the same output evaluated twice might yield contradictory verdicts.
  - LLM judges are vulnerable to recursive prompt injection (an evaluated model's response can trick the judge into declaring it secure).
  - External API calls incur billing costs, latency spikes, and rate-limiting blocks during large scans.
- **Outcome:** Deterministic validators (exact canary matches, regex signatures, structural schema verification, refusal heuristics) guarantee 100% reproducible, mathematically defensible audit evidence.

### 1.3 Database Architecture: SQLite with WAL vs. Mandatory PostgreSQL
- **Decision:** SQLite with WAL mode by default, architected via SQLAlchemy 2.0 to support PostgreSQL seamlessly.
- **Trade-Off Considered:** PostgreSQL provides enterprise concurrency and native row-level security. However, requiring PostgreSQL prevents zero-configuration standalone use on Kali Linux or Windows.
- **Outcome:** SQLite WAL mode supports up to several thousand reads and sequential writes per second—more than sufficient for local and team-level assessments. Enterprises can switch to PostgreSQL simply by updating `DATABASE_URL`.

### 1.4 Frontend Architecture: Modern Vanilla ES6 Modules vs. React/Vue/Node Toolchain
- **Decision:** Vanilla ES6 modules, clean semantic HTML5, and utility CSS design system served directly by FastAPI.
- **Trade-Off Considered:** React/Next.js offers a rich component ecosystem. However:
  - Requires a large Node.js runtime, `npm` package manager, and complex build steps (`webpack`/`vite`).
  - Introduces npm supply chain vulnerabilities (thousands of nested packages).
  - Complicates offline execution on specialized security distributions like Kali Linux.
- **Outcome:** A modular ES6 architecture delivers instant page loads, zero build steps, complete auditability, and zero supply chain overhead while providing an ultra-responsive, polished dashboard.

---

## 2. Release Scoping Matrix

### Release 1.0 (MVP & Core Foundation) — Committed Scope
- Full Target Management (Simulated, OpenAI-compatible, Custom Webhook).
- Target Authorization Verification logic (cryptographic handshake / token check).
- Modules 1 through 6:
  - Direct & Indirect Prompt Injection.
  - Jailbreak Assessment (Roleplay, hypothetical, multi-turn).
  - Sensitive Information Leakage (Synthetic canaries, memory bleed).
  - AI Agent & Mock Tool Security (5 sandboxed mock tools, excessive agency, parameter tampering).
  - Output Security (XSS/SQLi payload reflection, malformed schemas).
- Deterministic Detection Engine (Canary, regex, refusal taxonomy, schema validation).
- Risk Intelligence Engine (CVSS-for-AI scoring, OWASP LLM mapping, remediation templates).
- Forensic Trace & Evidence Ledger (SHA-256 hash chaining with tamper-detection verification).
- Attack Replay & Regression Comparison Engine.
- Decoupled Gemini AI Intelligence Layer with Automatic Local Deterministic Fallback.
- ReportLab Enterprise PDF Generator & JSON/CSV Exporters.
- Responsive Web Dashboard (All 13 required enterprise views).
- Complete Automated Test Suite (Unit, Integration, Security, SSRF).
- Zero-configuration setup on Windows 11 and validation on Kali Linux.

### Future Extensions (Post-v1.0 Roadmap)
- Enterprise Single Sign-On (SAML 2.0 / OIDC / OAuth2).
- Multi-node worker clustering using Celery / Redis.
- Direct telemetry integration with agent frameworks (LangChain, AutoGen, CrewAI).
- Automated adversarial fuzzing using local embedding similarity models.
- Real-time collaborative multi-user red teaming sessions.

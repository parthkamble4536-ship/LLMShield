# Architecture Decision Records (ADRs) — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## ADR-001: Architectural Pattern — Modular Monolith over Microservices
- **Status:** Accepted (2026-11-22)
- **Context:** An AI security assessment engine performs complex, stateful multi-turn evaluations, manages an atomic hash-chained ledger, and coordinates simulated tool environments. We needed to choose between a distributed microservices architecture and a modular monolith.
- **Decision:** Adopt a Clean Modular Monolith with strictly decoupled Python packages (`engine`, `detection`, `risk`, `forensics`, `adapters`, `reporting`).
- **Consequences:** Eliminates distributed transaction failures, network latency between test steps, and Docker/Kubernetes operational overhead for local security researchers on Kali Linux. Enables rapid zero-configuration development while preserving clean separation of concerns.

---

## ADR-002: Vulnerability Detection — Deterministic Core over LLM-as-a-Judge
- **Status:** Accepted (2026-11-22)
- **Context:** Evaluating whether an LLM was jailbroken, leaked a secret, or violated policy can theoretically be judged by another LLM ("LLM-as-a-Judge").
- **Decision:** Vulnerability verdicts (`VULNERABLE`, `SECURE`, `INCONCLUSIVE`) must be 100% computed by deterministic regex rules, exact synthetic canary matches, refusal taxonomy heuristics, and schema validators. Generative AI (Gemini) is restricted strictly to secondary advisory narratives.
- **Consequences:** Guarantees 100% reproducible results, prevents evaluator inversion attacks (where target output tricks the judge), eliminates cloud billing per evaluation test, and provides mathematically defensible audit evidence.

---

## ADR-003: Database Persistence — SQLite WAL Mode as Default with PostgreSQL Support
- **Status:** Accepted (2026-11-22)
- **Context:** The platform requires persistent relational storage for targets, assessments, execution traces, findings, and audit logs.
- **Decision:** Use SQLite in Write-Ahead Logging (`WAL`) mode with foreign key pragma enforcement for standalone local execution. Build all models using SQLAlchemy 2.0 Declarative ORM and Alembic migrations, allowing enterprise users to switch to PostgreSQL via the `DATABASE_URL` environment variable without code modifications.
- **Consequences:** Zero database setup friction for individual security testers on Windows or Kali Linux; enterprise readiness for centralized server deployments.

---

## ADR-004: Reporting Engine — ReportLab over HTML-to-PDF Binaries
- **Status:** Accepted (2026-11-22)
- **Context:** Enterprise security reports must be generated in high-quality PDF format. Common tools like `wkhtmltopdf` or headless Chromium require heavy system-level binary dependencies.
- **Decision:** Use `ReportLab` (pure Python PDF generation engine).
- **Consequences:** Zero external binary dependencies; runs cleanly on both Windows 11 and minimal Linux environments without browser installations; prevents SSRF/XSS vectors inherent in headless browser renderers.

---

## ADR-005: User Interface Architecture — Modular Vanilla ES6 over React/Node
- **Status:** Accepted (2026-11-22)
- **Context:** The dashboard requires a polished, modern, responsive interface with 13 distinct views.
- **Decision:** Build a single-page application using semantic HTML5, utility CSS, and native modular ES6 JavaScript served directly by FastAPI's static file mount.
- **Consequences:** Zero `node_modules` directory bloat, zero webpack/vite compilation steps, instant startup, zero npm supply chain attack vectors, and effortless distribution in offline environments.

---

## ADR-006: Target Network Security — Pinned Socket Transport for SSRF & DNS Rebinding Defense
- **Status:** Accepted (2026-11-22)
- **Context:** Standard HTTP clients resolve DNS and connect in separate operations, leaving a time-of-check to time-of-use (TOCTOU) window vulnerable to DNS rebinding attacks targeting cloud metadata (`169.254.169.254`) or internal networks.
- **Decision:** Implement a custom `httpx` async transport that resolves DNS once, validates all returned IPs against forbidden CIDR ranges, opens the TCP connection directly to the validated IP, and manually sets the HTTP `Host` header and TLS SNI extension.
- **Consequences:** Renders DNS rebinding mathematically impossible; guarantees all outbound traffic stays within authorized public network boundaries.

---

## ADR-007: Cryptographic Ledger — RFC 8785 Canonical JSON Serialization (JCS)
- **Status:** Accepted (2026-11-22)
- **Context:** Hashing JSON objects requires byte-for-byte deterministic serialization across different platforms, architectures, and operating systems.
- **Decision:** Enforce RFC 8785 JSON Canonicalization Scheme (JCS) for all forensic event payloads before computing SHA-256 hashes: keys sorted lexicographically by UTF-16 code units, zero whitespace, Unicode NFC normalization, and IEEE 754 float formatting.
- **Consequences:** Guarantees that SHA-256 event hashes are 100% stable and verifiable across Windows, Kali Linux, and any standard verification script.

---

## ADR-008: Evidence Defense — Terminal Checkpointing against Hash-Chain Truncation
- **Status:** Accepted (2026-11-22)
- **Context:** If a database is compromised, an attacker could delete the last $k$ events of an assessment without invalidating the remaining chain from genesis.
- **Decision:** Implement a mandatory `EVENT_ASSESSMENT_TERMINATED` event recording `total_events` count and `terminal_hash`. Persist these values in `assessments.final_hash` and `assessments.total_events`. The verification algorithm strictly asserts that `len(events) == total_events` and `events[-1].current_hash == final_hash`.
- **Consequences:** Any historical truncation or deletion of late-stage vulnerability evidence is detected immediately during audit verification.

---

## ADR-009: AI Intelligence Layer — Decoupled Advisory Service with Local Fallback
- **Status:** Accepted (2026-11-22)
- **Context:** Google Gemini provides helpful executive summaries and remediation insights, but relying on an external cloud API for core platform operation risks downtime, quota exhaustion, and confidential data leakage.
- **Decision:** Strictly isolate the Gemini client behind a `DataSanitizer` (redacting canaries, tokens, and PII). Enforce request timeouts and rate limits. If the API key is missing or calls fail, seamlessly fallback to a local deterministic narrative generator without breaking assessment execution or report generation.
- **Consequences:** Zero external API lock-in; platform remains 100% operational in air-gapped or offline environments.

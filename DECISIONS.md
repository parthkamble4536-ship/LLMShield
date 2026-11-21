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
- **Decision:** Implement a custom DNS-pinned async transport (`PinnedAsyncHTTPTransport`) extending `httpx.AsyncHTTPTransport` that resolves DNS once, validates all returned IPs against forbidden CIDR ranges, opens the TCP connection directly to the validated IP, and sets the HTTP `Host` header and TLS SNI extension manually.
- **Consequences:** Renders DNS rebinding mathematically impossible; guarantees all outbound traffic stays within authorized network boundaries without writing custom TCP socket protocols.

---

## ADR-007: Cryptographic Ledger — RFC 8785 Canonical JSON Serialization (JCS)
- **Status:** Accepted (2026-11-22) — *Updated in Review Gate*
- **Context:** Hashing JSON objects requires byte-for-byte deterministic serialization across different platforms, architectures, and operating systems.
- **Decision:** Follow RFC 8785 (JSON Canonicalization Scheme - JCS) strictly. Keys must be sorted lexicographically by UTF-16 code units (`key.encode('utf-16-be')`). Whitespace is eliminated outside strings. Number formatting adheres to IEEE 754 rules (`-0.0` $\to$ `0`). `NaN`, `Infinity`, and `-Infinity` are strictly rejected with `CanonicalSerializationError`. **Unicode normalization (such as NFC) is explicitly omitted**, strictly honoring RFC 8785 Section 3.2.2.
- **Consequences:** Guarantees 100% interoperable, byte-stable SHA-256 event hashes without mutating original Unicode payload representations.

---

## ADR-008: Evidence Authenticity — Ed25519 Asymmetric Checkpoint Signatures
- **Status:** Accepted (2026-11-22) — *Updated in Review Gate*
- **Context:** Terminal assessment checkpoints require cryptographic verification by third parties (auditors, regulators, customers) without sharing private platform secrets. Symmetric HMAC is unsuitable for public verification.
- **Decision:** Use **Ed25519** (RFC 8032) asymmetric digital signatures. The private key is stored securely on the filesystem with `0600` permissions and never exposed via APIs. The public key is published via API and embedded in exported reports. HMAC is restricted strictly to internal symmetric operations (e.g., DCV challenge tokens and CSRF protection).
- **Consequences:** Independent, verifiable proof of assessment authenticity without compromising platform private keys.

---

## ADR-009: AI Intelligence Layer — Decoupled Advisory Service with Local Fallback
- **Status:** Accepted (2026-11-22)
- **Context:** Google Gemini provides helpful executive summaries and remediation insights, but relying on an external cloud API for core platform operation risks downtime, quota exhaustion, and confidential data leakage.
- **Decision:** Strictly isolate the Gemini client behind a `DataSanitizer` (redacting canaries, tokens, and PII). Enforce request timeouts and rate limits. If the API key is missing or calls fail, seamlessly fallback to a local deterministic narrative generator without breaking assessment execution or report generation.
- **Consequences:** Zero external API lock-in; platform remains 100% operational in air-gapped or offline environments.

---

## ADR-010: Outbound Policy Architecture — Two-Tier Network Governance
- **Status:** Accepted (2026-11-22)
- **Context:** A rigid SSRF policy prevents legitimate testing of customer-owned internal AI endpoints, while a loose policy risks cloud metadata theft and internal network pivoting.
- **Decision:** Establish two separate policies:
  - *Policy A (Default External):* Zero-tolerance block on loopback, RFC 1918 private space, link-local, CGNAT, and cloud metadata.
  - *Policy B (Explicitly Authorized Internal):* Requires `ADMIN` privilege, explicit subnet enumeration in `allowed_internal_subnets`, and generates high-severity audit records. Cloud metadata (`169.254.169.254`) remains **permanently forbidden and non-whitelabelable** under all policies.
- **Consequences:** Safely accommodates enterprise VPC testing while maintaining absolute defense against metadata compromise.

---

## ADR-011: Enterprise Persistence — 16-Entity Relational Model for Tenancy and RBAC
- **Status:** Accepted (2026-11-22)
- **Context:** Enterprise environments require multi-tenancy, granular roles/permissions, formal target authorization records, and signing key lifecycle management.
- **Decision:** Implement a 16-entity domain model (`organizations`, `users`, `roles`, `permissions`, `role_permissions`, `organization_memberships`, `targets`, `target_authorizations`, `signing_keys`, `test_suites`, `test_cases`, `assessments`, `test_executions`, `forensic_traces`, `findings`, `reports`, `audit_logs`).
- **Consequences:** Ensures clean tenant isolation, fine-grained access control, and complete audit governance without compromising data integrity.

---

## ADR-012: SQLite Runtime Governance — Connection PRAGMAs and WAL Mode Lifecycle
- **Status:** Accepted (2026-11-22)
- **Context:** SQLite requires explicit configuration to guarantee foreign key enforcement, prevent busy-lock errors, and support in-memory test databases.
- **Decision:**
  - Execute `PRAGMA foreign_keys = ON;` and `PRAGMA busy_timeout = 5000;` on every connection checkout via SQLAlchemy event hooks.
  - Execute `PRAGMA journal_mode = WAL;` during file database initialization, and assert `journal_mode == "wal"`.
  - In-memory test databases (`:memory:`) operate in `memory` mode and are handled separately in test fixtures.
  - Write transactions explicitly use `BEGIN IMMEDIATE` combined with an in-memory assessment mutex to eliminate concurrency deadlocks.
- **Consequences:** Highly concurrent, reliable local database execution with zero foreign key bypasses.

---

## ADR-013: Network Transport — Maintained HTTP Library Extension over Raw Sockets
- **Status:** Accepted (2026-11-22)
- **Context:** Implementing low-level raw TCP/TLS socket code from scratch introduces severe protocol parsing, TLS negotiation, and connection leak risks.
- **Decision:** Extend `httpx.AsyncHTTPTransport` to implement connection-time DNS resolution, IP policy validation, and pinned socket connection, while preserving standard TLS SNI, certificate validation (`verify=True`), and HTTP protocol handling.
- **Consequences:** Production-grade HTTP/1.1 and HTTP/2 transport with 100% defense against DNS rebinding and zero fragile custom socket code.

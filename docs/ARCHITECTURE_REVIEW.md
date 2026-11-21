# Architecture Review & Threat Mitigation Audit — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Phase 0 Final Review*

---

## 1. Executive Summary

This document records the comprehensive architectural review of LLMShield conducted prior to Phase 1 implementation. The review evaluates the platform's architectural integrity across five critical enterprise security vectors:
1. **Target Adapter Security & SSRF Defense** (DNS rebinding, socket pinning, IP validation).
2. **Forensic Evidence Integrity** (Canonical serialization, gapless sequence numbers, atomic transactions, checkpointing).
3. **Target Authorization Model** (Identity verification, strict scope constraints, budgets, lifecycle).
4. **Database & Data Consistency** (Foreign keys, transaction boundaries, state machines, migration reversibility).
5. **Testing & Failure Resilience** (Adversarial testing, race condition handling, recovery behaviors).

---

## 2. Findings & Architectural Corrections

### 2.1 Target Adapter & SSRF Boundary

| Review Area | Baseline Vulnerability / Risk | Architectural Correction in LLMShield |
|---|---|---|
| **DNS Rebinding** | Time-of-check to time-of-use (TOCTOU) vulnerability where a domain resolves to a public IP during validation, but to `127.0.0.1` or `169.254.169.254` during the actual HTTP connection. | **DNS Pinning Transport:** Custom `httpx` transport resolves DNS *once*, validates the resolved IP against the forbidden IP registry, and opens the TCP connection directly to the validated IP while retaining the target domain in the HTTP `Host` header and TLS SNI extension. |
| **IP Obfuscation** | Attackers bypass naive string regexes using decimal (`http://2130706433/`), octal (`http://0177.0.0.1/`), hex (`http://0x7f.0.0.1/`), or IPv4-mapped IPv6 (`::ffff:127.0.0.1`). | **Canonical IP Parsing:** Extract hostname, resolve via system DNS to raw IP addresses, and parse all resolved addresses using Python's `ipaddress.ip_address()` checking against a comprehensive CIDR blocklist. |
| **HTTP Redirects** | Target responds with HTTP 301/302 redirect pointing to an internal resource (e.g., `Location: http://169.254.169.254/latest/meta-data/`). | **Redirect Interception:** Automatic redirects are strictly disabled by default. If redirects are explicitly permitted, each redirect hop is intercepted, re-validated through the DNS pinning pipeline, and capped at a maximum of 3 hops. |
| **Proxy Bypass** | Environment variables (`HTTP_PROXY`, `HTTPS_PROXY`) could cause outbound traffic to inadvertently route internal targets through an internal corporate proxy. | **Isolated Transport Configuration:** Target connectors bypass system proxies for target evaluations unless a dedicated, authenticated outbound egress proxy is explicitly declared in target configuration. |
| **Resource Bombing** | Streaming responses from hostile targets causing unbounded memory growth or process stalls. | **Hard Stream Bounds:** Target connectors enforce a 15-second default timeout, a 2 MB hard response body cap, and maximum 5-turn multi-turn interaction bounds. |

---

### 2.2 Evidence Integrity & Cryptographic Ledger

| Review Area | Baseline Vulnerability / Risk | Architectural Correction in LLMShield |
|---|---|---|
| **Serialization Variance** | Non-deterministic JSON serialization (key ordering, whitespace variance, Unicode escaping, floating-point string formats) produces different hashes on different platforms. | **RFC 8785 Canonical JSON (JCS):** All event payloads are canonicalized using strict RFC 8785 rules (lexicographically sorted keys, no whitespace, Unicode NFC normalization, standard number representation) prior to hashing. |
| **Chain Truncation** | An attacker with database write access could delete the last $k$ events of an assessment without invalidating the remaining chain from genesis. | **Terminal Checkpoint & Event Count:** Assessments record a terminal checkpoint event (`EVENT_ASSESSMENT_TERMINAL`) with total event count, timestamp, and terminal hash. The `assessments` record persists `final_hash` and `total_events`. Verification confirms exact count matching. |
| **Concurrent Writers** | Multiple concurrent async test cases writing to the ledger simultaneously could cause chain branching or SQLite locking errors (`SQLITE_BUSY`). | **Serialized Execution Queue / Mutex:** An assessment-level lock (`asyncio.Lock`) serializes all trace append operations, guaranteeing strict monotonic sequence ordering ($0, 1, 2, \dots, N$) and atomic transactions. |
| **Genesis Determinism** | Undefined initial hash value allows arbitrary starting states. | **Deterministic Genesis Hash ($H_0$):** $H_0 = \text{SHA256}(\text{"GENESIS"} \parallel \text{assessment\_id} \parallel \text{target\_id} \parallel \text{initiator\_id} \parallel \text{created\_at})$. |
| **Signed Checkpoints** | A compromised database could be rewritten end-to-end if the attacker recalculates all hashes. | **HMAC-SHA256 / Ed25519 Signed Checkpoints:** Terminal assessment hashes are signed with a platform signing key generated on installation and stored securely outside the database, enabling third-party verification of report authenticity. |
| **Trust Assumptions** | Inappropriate claims of "absolute immutability". | **Documented Cryptographic Boundary:** The ledger guarantees tamper evidence (detection of historical modification). It does not prevent destructive truncation if the host machine itself is entirely wiped without external backup/anchoring. |

---

### 2.3 Target Authorization & Governance

| Review Area | Baseline Vulnerability / Risk | Architectural Correction in LLMShield |
|---|---|---|
| **Unauthorized Scanning** | Operators or compromised accounts scan third-party endpoints without verified authorization. | **Two-Factor Ownership Verification:** Real targets require either a cryptographic challenge file hosted at `/.well-known/llmshield-challenge.txt` or a signed cryptographically verifiable authorization token. |
| **Scope Creep** | An authorized target for Prompt Injection is attacked with high-impact Agent Tool manipulation or DDoS payloads. | **Granular Scope Enforcement:** Each target's authorization explicitly limits `allowed_schemes`, `allowed_hosts`, `allowed_ports`, `allowed_path_prefix`, and `permitted_test_categories`. |
| **Runaway Scans** | An assessment consumes excessive target API credits or overwhelms downstream services. | **Request & Rate Budgets:** Target definitions enforce `max_rpm` (requests per minute), `max_total_requests_per_assessment`, and `timeout_seconds`. |
| **Indefinite Authorizations** | Authorizations remain active indefinitely after testing concludes. | **TTL & Instant Revocation:** Authorizations carry an explicit `expires_at` timestamp (max 30 days) and an instant `/targets/{id}/revoke` endpoint that immediately aborts any running scans. |

---

### 2.4 Database Architecture & Consistency

| Review Area | Baseline Vulnerability / Risk | Architectural Correction in LLMShield |
|---|---|---|
| **SQLite Foreign Keys** | SQLite disables foreign key enforcement by default, risking orphaned records. | **Connection Hook Enforcement:** SQLAlchemy engine configuration registers `PRAGMA foreign_keys = ON;` on every database connection check-out. |
| **State Machine Corruption** | Assessments skipping states (e.g., jumping from `PENDING` directly to `COMPLETED` or re-opening a `COMPLETED` assessment). | **Enforced Lifecycle State Machine:** Transitions are strictly validated: `PENDING` $\to$ `RUNNING` $\to$ `COMPLETED` / `FAILED` / `ABORTED`. Invalid transitions raise `InvalidStateTransitionError`. |
| **Ledger Inconsistency** | Test execution finishes and updates status, but ledger write fails, leaving unrecorded events. | **Atomic Transaction Boundaries:** The update to `test_executions` and the insert into `forensic_traces` occur inside a single atomic database transaction (`session.begin()`). |
| **Migration Reversibility** | Irreversible database migrations breaking downgrade paths. | **Symmetric Migrations:** Every Alembic migration script must include a fully implemented, tested `downgrade()` function that completely restores the previous schema state. |

---

## 3. Review Conclusion

The architectural foundation of LLMShield has been validated as robust, defensible, and compliant with enterprise security standards. With the inclusion of the detailed specifications in `TARGET_SECURITY_SPECIFICATION.md`, `EVIDENCE_INTEGRITY_SPECIFICATION.md`, `AUTHORIZATION_MODEL.md`, and `DATABASE_REVIEW.md`, the platform is fully specified and ready for Phase 1 implementation.

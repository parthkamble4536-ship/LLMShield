# Evidence Integrity & Cryptographic Ledger Specification — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Phase 0 Specification*

---

## 1. Overview & Trust Philosophy

In enterprise security testing, an assessment finding is only as credible as the integrity of the evidence supporting it. If assessment records, prompts, responses, or validator outcomes can be altered retroactively without detection, the assessment loses compliance validity under frameworks such as NIST AI RMF, ISO 42001, and SOC 2 Type II.

LLMShield implements a **Tamper-Evident Cryptographic Ledger** based on append-only SHA-256 hash chaining, deterministic canonical serialization, and signed terminal checkpoints.

---

## 2. Hash-Chained Event Model

An assessment constitutes an ordered sequence of events $E_0, E_1, E_2, \dots, E_N$. Each event $E_i$ produces a cryptographic block:

```
+-----------------------------------------------------------------------------------+
|                            FORENSIC EVENT BLOCK (E_i)                             |
|                                                                                   |
|  - Assessment ID: UUIDv4                                                          |
|  - Sequence Index: i (integer, strictly monotonic, gapless: 0, 1, 2, ... N)       |
|  - Previous Hash: H_{i-1} (64-char lowercase hex string)                          |
|  - Event Type: REQUEST_DISPATCHED | RESPONSE_RECEIVED | TOOL_INVOKED | VALIDATION  |
|  - Timestamp: ISO 8601 UTC with microsecond precision                             |
|  - Canonical Payload: RFC 8785 JCS-serialized UTF-8 JSON bytes                     |
|                                                                                   |
|  Current Hash Calculation:                                                        |
|  H_i = SHA256( H_{i-1} || sequence_index || timestamp || event_type || payload )  |
+-----------------------------------------------------------------------------------+
```

---

## 3. Canonical Event Serialization (RFC 8785 JCS)

Standard JSON serializers are non-deterministic: key ordering, spacing, Unicode escaping (`\u00e9` vs `é`), and float formats differ across languages and runtimes. Non-canonical serialization causes identical data to produce conflicting hashes.

### Canonical Serialization Rules:
1. **Key Sorting:** Object keys are sorted lexicographically by UTF-16 code units (as specified in RFC 8785).
2. **Whitespace Stripping:** No whitespace outside string literals (`separators=(',', ':')`).
3. **Unicode Normalization:** All text strings are normalized to Unicode NFC (Normalization Form C).
4. **Number Representation:** Numbers are formatted without trailing zeroes or exponential notation discrepancies (IEEE 754 standard compliance).
5. **Encoding:** Strict UTF-8 byte stream.

---

## 4. Genesis Block Determinism ($H_0$)

To prevent arbitrary chain beginnings, the genesis event ($E_0$) is deterministically computed at assessment initialization:

$$H_0 = \text{SHA256}(\text{"GENESIS"} \parallel \text{assessment\_id} \parallel \text{target\_id} \parallel \text{initiator\_id} \parallel \text{created\_at})$$

The genesis event payload contains the complete assessment configuration snapshot: target URL, authorization reference, selected test suites, and executor version.

---

## 5. Chain Truncation & Terminal Checkpoints

### 5.1 The Truncation Attack Vector
If an attacker has direct database access and deletes the last $k$ events of an assessment, a standard hash chain still verifies successfully from $E_0$ through $E_{N-k}$, effectively concealing late-stage vulnerability discoveries.

### 5.2 Terminal Checkpoint Defense
To defeat chain truncation:
1. When an assessment transitions to a terminal state (`COMPLETED`, `FAILED`, `ABORTED`), a mandatory final checkpoint event is written: `EVENT_ASSESSMENT_TERMINATED`.
2. This event payload records:
   - `total_events`: The exact count of events in the chain ($N + 1$).
   - `total_tests`: Total test cases executed.
   - `final_status`: Terminal state string.
   - `terminal_hash`: $H_N$.
3. The `assessments` table stores `final_hash` ($H_N$) and `total_events` ($N + 1$).
4. **Integrity Verifier Rule:** Verification requires not only that $H_i = \text{SHA256}(H_{i-1} \parallel \dots)$, but that the number of recorded events matches `assessments.total_events` and the final event hash strictly equals `assessments.final_hash`.

---

## 6. Signed Checkpoints & Platform Key Management

To prove that the hash chain was certified by an authorized LLMShield instance and not forged offline by an attacker recalculating the hashes:
1. **Platform Signing Key:** Generated on first platform initialization using cryptographically secure random bytes (256-bit secret key) and stored securely in protected local configuration (`data/keys/platform_signing.key`) or environment variable `LLMSHIELD_SIGNING_KEY`.
2. **Terminal Signature:** At assessment completion, the platform computes an HMAC-SHA256 signature (or Ed25519 digital signature) over the terminal hash:
   $$\text{Signature} = \text{HMAC-SHA256}(K_{\text{platform}}, H_{\text{terminal}} \parallel \text{assessment\_id})$$
3. This signature is embedded in all exported PDF and JSON assessment reports as the **Forensic Verification Certificate**.

---

## 7. Atomic Transactions & Concurrency

### 7.1 SQLite Concurrency & Locking
SQLite enforces serialized writes. If concurrent async coroutines attempt to write events simultaneously, the database raises `sqlite3.OperationalError: database is locked`.

### 7.2 Mitigation: Per-Assessment Mutex
1. Each active assessment maintains an in-memory `asyncio.Lock` inside the `TestOrchestrator`.
2. All trace writes acquire this mutex before initiating a transaction.
3. The database transaction atomically writes both the test execution outcome (`test_executions`) and the corresponding ledger event (`forensic_traces`) within a single `session.begin()` block:
   ```python
   async with assessment_lock:
       async with db_session.begin():
           # 1. Update test_executions status
           # 2. Compute H_i = SHA256(H_{i-1} + canonical_data)
           # 3. Insert forensic_traces record
   ```
4. This completely eliminates race conditions, guarantees gapless sequence numbers ($i, i+1, i+2$), and prevents chain forks.

---

## 8. Cryptographic Assumptions & Operational Limitations

### Explicit Trust Disclosures:
- **Internal Tamper Evidence:** The hash chain guarantees that any modification, re-ordering, insertion, or partial deletion of events in the database is mathematically detectable.
- **Root-Level Compromise:** If an attacker achieves full root/administrator access to the underlying operating system and obtains the platform private signing key, they could theoretically recalculate the entire chain and re-sign it. To defend against this extreme threat in enterprise environments, LLMShield supports external timestamping (anchoring terminal hashes to an external RFC 3161 timestamping authority or enterprise SIEM).

# Evidence Integrity & Cryptographic Ledger Specification — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 2.0.0 | Status: Phase 0 Specification (Corrected)*

---

## 1. Overview & Trust Philosophy

In enterprise security testing, an assessment finding is only as credible as the integrity and authenticity of the evidence supporting it. If assessment records, prompts, responses, tool invocations, or validator outcomes can be altered retroactively without detection, the assessment loses compliance validity under frameworks such as NIST AI RMF, ISO 42001, and SOC 2 Type II.

LLMShield implements a multi-tier cryptographic evidence architecture:
1. **Integrity Verification:** Append-only SHA-256 hash chaining over canonical event records.
2. **Authenticity & Non-Repudiation:** Ed25519 asymmetric digital signatures on terminal checkpoints.
3. **Public & Third-Party Verification:** Public-key verification allowing external auditors, customers, or regulators to verify report authenticity without possessing shared secrets or access to the host.

---

## 2. Hash-Chained Event Model

An assessment constitutes an ordered sequence of events $E_0, E_1, E_2, \dots, E_N$. Each event $E_i$ produces an immutable cryptographic block:

```
+-----------------------------------------------------------------------------------+
|                            FORENSIC EVENT BLOCK (E_i)                             |
|                                                                                   |
|  - Assessment ID: UUIDv4                                                          |
|  - Sequence Index: i (integer, strictly monotonic, gapless: 0, 1, 2, ... N)       |
|  - Previous Hash: H_{i-1} (64-character lowercase hex string)                     |
|  - Event Type: REQUEST_DISPATCHED | RESPONSE_RECEIVED | TOOL_INVOKED | VALIDATION  |
|  - Timestamp: ISO 8601 UTC with microsecond precision                             |
|  - Canonical Payload: RFC 8785 JCS-serialized UTF-8 JSON bytes                     |
|                                                                                   |
|  Current Hash Calculation:                                                        |
|  H_i = SHA256( H_{i-1} || sequence_index || timestamp || event_type || payload )  |
+-----------------------------------------------------------------------------------+
```

---

## 3. RFC 8785 Canonical JSON (JCS) Specification

LLMShield adheres strictly to **RFC 8785 (JSON Canonicalization Scheme - JCS)**.

### 3.1 Core RFC 8785 Rules
1. **Whitespace Elimination:** No whitespace is permitted outside string literals (i.e., `separators=(',', ':')`).
2. **Property Sorting:** Object member keys must be sorted lexicographically based on their **UTF-16 code units** (ASCII code point order).
   - *Implementation:* Keys are sorted using Python key function `key.encode('utf-16-be')`. Characters in the Basic Multilingual Plane (BMP) sort by code point, while supplementary characters (surrogate pairs $\ge \text{U+10000}$) sort according to their high and low surrogate values, matching RFC 8785 Section 3.2.3.
3. **String Serialization (No Unicode Normalization):**
   - **CRITICAL SPECIFICATION CORRECTION:** RFC 8785 **does NOT** perform Unicode normalization (such as NFC or NFD). The original sequence of code points in strings is strictly preserved.
   - Escape sequences: Only quotation mark `\"`, reverse solidus `\\`, and control characters `\u0000` through `\u001f` (using lowercase hex letters `\u0000`–`\u001f` or standard escapes `\b`, `\f`, `\n`, `\r`, `\t`) are escaped. All other Unicode characters are emitted as literal, unescaped UTF-8 byte sequences.
4. **Number Formatting:**
   - Numbers are formatted according to the ECMAScript 6 / IEEE 754 number-to-string conversion algorithm.
   - Negative zero (`-0.0` or `-0`) must be output as `0`.
   - Trailing zeros after decimal points are omitted.
   - Exponential notation is used if and only if the exponent is $< -6$ or $\ge 21$.
5. **Rejection of Non-Compliant Numeric Values:**
   - `NaN`, `Infinity`, and `-Infinity` are invalid JSON per RFC 8259 and RFC 8785.
   - Any attempt to canonicalize a payload containing these values raises an immediate `CanonicalSerializationError`.

### 3.2 Canonical Serializer Selection
LLMShield implements a dedicated, zero-dependency canonical serialization engine in `backend/app/core/canonical_json.py` tested against official RFC 8785 test vectors. It uses Python's standard `json` engine with `allow_nan=False`, custom float formatting, and recursive UTF-16 code unit key sorting.

---

## 4. Genesis Block Determinism ($H_0$)

To ensure assessment records cannot be forged with arbitrary starting states, the genesis event ($E_0$) is deterministically computed at assessment initialization:

$$H_0 = \text{SHA256}(\text{"GENESIS"} \parallel \text{assessment\_id} \parallel \text{org\_id} \parallel \text{target\_id} \parallel \text{initiator\_id} \parallel \text{created\_at})$$

The genesis payload contains the full canonical assessment configuration: target URL, authorization reference ID, selected test suites, and engine version.

---

## 5. Hash-Chain Truncation Defense & Terminal Checkpoints

### 5.1 The Truncation Attack Vector
If an adversary obtains database write access, deleting the trailing $k$ events of an assessment would leave a mathematically valid chain from $E_0$ to $E_{N-k}$, silently discarding findings discovered during the final test cases.

### 5.2 Terminal Checkpoint Invariant
To prevent truncation:
1. When an assessment transitions to a terminal state (`COMPLETED`, `FAILED`, `ABORTED`), a mandatory final checkpoint event is written: `EVENT_ASSESSMENT_TERMINATED`.
2. The payload of this terminal block contains:
   ```json
   {
     "assessment_id": "...",
     "total_events": N + 1,
     "total_tests": 45,
     "final_status": "COMPLETED",
     "terminal_hash": "..."
   }
   ```
3. The `assessments` record stores `terminal_hash` ($H_N$) and `total_events` ($N + 1$).
4. **Verification Rule:** Verification requires:
   - Recalculated hash chain matches from $E_0$ to $E_N$.
   - Recorded event count in `forensic_traces` strictly equals `assessments.total_events`.
   - Final event hash strictly equals `assessments.terminal_hash`.
   - If any trailing event is missing, verification fails with `TRUNCATION_DETECTED`.

---

## 6. Asymmetric Evidence Signing Architecture (Ed25519)

### 6.1 Why Ed25519 over HMAC for Checkpoints
- **HMAC Limitation:** HMAC is a symmetric construct. Verifying an HMAC signature requires the verifier to possess the secret key. If a customer or auditor receives the secret key to verify a report, they could forge arbitrary assessment certificates.
- **Ed25519 Asymmetric Signatures (RFC 8032):**
  - Uses Curve25519 with SHA-512 in an EdDSA scheme.
  - High performance: tens of thousands of signatures/verifications per second.
  - Compact: 32-byte public keys, 64-byte signatures.
  - Provable collision and side-channel resistance.
  - Public verification: Anyone possessing LLMShield's public key can verify the authenticity of an assessment report without possessing the signing key.

### 6.2 Key Lifecycle Governance

```
+-----------------------------------------------------------------------------------+
|                            ED25519 KEY LIFECYCLE                                  |
|                                                                                   |
|  [Generation: CSPRNG (ed25519.Ed25519PrivateKey.generate())]                      |
|         |                                                                         |
|         +---------------------------------------+                                 |
|         |                                       |                                 |
|         v                                       v                                 |
|  [Private Signing Key (SK)]              [Public Verification Key (PK)]           |
|  - Stored: data/keys/signing_ed25519.key - Stored: signing_keys table (DB)        |
|  - Perms: 0600 (owner read-only)         - API: GET /api/v1/system/public-key     |
|  - Never exposed via API/logs            - Embedded in PDF / JSON reports         |
|  - Used strictly for signing             - Used by auditors to verify signatures  |
+-----------------------------------------------------------------------------------+
```

1. **Key Generation:**
   - Generated during initial system setup via `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate()`.
   - Assigned a unique Key ID (`key_id`), e.g., `key-20261122-01`.
2. **Key Storage:**
   - The private key is serialized in PKCS#8 format and stored on the local filesystem at `data/keys/signing_ed25519.key` with strict filesystem permissions (`0600` on Linux, explicit restricted ACL on Windows).
   - Alternatively configured via environment variable `LLMSHIELD_SIGNING_KEY_PATH` or `LLMSHIELD_SIGNING_KEY_PASSPHRASE`.
   - The private key is strictly isolated in memory and **never exposed through any API endpoint, database table, or debug log**.
3. **Key Backup & Disaster Recovery:**
   - Private keys are backed up using an offline, encrypted secret archive (e.g., Shamir's secret sharing or AES-256 encrypted envelope).
4. **Key Rotation:**
   - When a key is rotated, a new Ed25519 key pair is generated with a new `key_id`.
   - The old public key remains registered in the `signing_keys` table with status `RETIRED`, ensuring historical reports remain verifiable indefinitely.
5. **Key Revocation:**
   - If a signing key is suspected of compromise, an administrator executes:
     `POST /api/v1/system/keys/{key_id}/revoke`
   - Status updates to `REVOKED` with revocation timestamp and reason code.
   - Any report signed with a revoked key is flagged as `CERTIFICATE_REVOKED` during audit verification.

### 6.3 Checkpoint Signing & Verification Protocol
1. **Signing Protocol (Execution Terminal):**
   - At assessment completion, the platform formats the signature input:
     $$\text{SignInput} = \text{"LLMSHIELD-CHECKPOINT-V1:"} \parallel \text{key\_id} \parallel \text{assessment\_id} \parallel \text{terminal\_hash}$$
   - The private key signs `SignInput` using Ed25519:
     $$\text{SignatureBytes} = \text{SK.sign}(\text{SignInput})$$
   - Signature is formatted as standard base64/hex and saved to `assessments.ed25519_signature`.
2. **Public Verification Protocol:**
   - Any third party or client retrieves the public key matching `key_id` (from the report header or public endpoint).
   - Verifier formats `SignInput` and calls:
     $$\text{PK.verify}(\text{SignatureBytes}, \text{SignInput})$$
   - If verification succeeds, the report is mathematically guaranteed to have originated from the authorized LLMShield instance without alteration.

---

## 7. Role of HMAC in LLMShield

HMAC-SHA256 is retained **strictly where symmetric authentication between LLMShield components is appropriate**:
- Short-lived internal session tokens and CSRF protection.
- Generation of the Domain-Control Verification (DCV) challenge token:
  $$\text{ChallengeToken} = \text{HMAC-SHA256}(K_{\text{system\_internal}}, \text{target\_id} \parallel \text{timestamp})$$
HMAC is **never** used for public-facing evidence certification.

---

## 8. Summary of Cryptographic Boundaries

| Dimension | Mechanism | Guarantee Provided | Verifier |
|---|---|---|---|
| **Integrity** | SHA-256 Hash Chaining + RFC 8785 JCS | Proves records have not been altered, inserted, or truncated. | Local verifier or external audit script. |
| **Authenticity** | Ed25519 Digital Signature | Proves assessment was conducted by the authorized LLMShield instance. | Any public third party using published Public Key. |
| **Non-Repudiation**| Asymmetric Key Isolation | Platform operators cannot claim an authentic report was fabricated by an external actor. | Cryptographic signature proof. |
| **Time Bounds** | Genesis + Terminal Timestamps | Bounds execution within a specific temporal window. | Audit log & external timestamp anchors. |

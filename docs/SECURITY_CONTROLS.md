# Security Control Matrix — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Security Control Mapping

| Control Domain | Control ID | Threat Mitigated | Technical Implementation | Verification Method |
|---|---|---|---|---|
| **Identity & Access** | SEC-AUTH-01 | Credential Stuffing / Brute Force | Argon2id password hashing ($m=65536, t=3, p=4$); rate-limited `/auth/login` endpoint. | Unit test verifying password hashing format, salt generation, and login rate limiting. |
| **Identity & Access** | SEC-AUTH-02 | Privilege Escalation (STRIDE: E) | Role-Based Access Control (`ADMIN`, `TESTER`, `AUDITOR`, `VIEWER`) via FastAPI dependency injection. | Integration test verifying 403 Forbidden when `VIEWER` attempts assessment creation. |
| **Target Security** | SEC-TGT-01 | Unauthorized Scanning (STRIDE: S) | Cryptographic authorization token confirmation required for live external endpoints. | Automated test verifying refusal to scan unverified endpoints. |
| **Network Egress** | SEC-NET-01 | SSRF / Internal Network Pivoting (STRIDE: D) | Custom HTTP transport resolving hostnames, checking against RFC 1918 / RFC 3927 / loopback blocklists, disabling private redirects. | Unit test targeting `127.0.0.1`, `169.254.169.254`, `10.0.0.1`, and verifying immediate rejection. |
| **Data Protection** | SEC-DAT-01 | Secret Disclosure (STRIDE: I) | AES-256-GCM authenticated encryption of stored target API keys and credentials at rest (with backward-compatible Fernet decryption and migration). | DB inspection and unit tests verifying `aes256gcm:v1:` ciphertexts and legacy Fernet migration. |
| **Data Protection** | SEC-DAT-02 | PII / Canary Leakage to AI (STRIDE: I) | `DataSanitizer` module strips API keys, canaries, and authorization headers before sending data to Gemini. | Mock Gemini client test asserting zero canary strings in outgoing request payloads. |
| **Execution Sandbox**| SEC-SND-01 | Mock Tool Escape (STRIDE: E) | Mock tools (Calculator, DB, FileSystem) maintain purely in-memory data structures; zero host OS or shell access. | Security audit test ensuring zero use of `subprocess`, `os.system`, or unauthorized file handles. |
| **Evidence Ledger** | SEC-LED-01 | Audit Evidence Tampering (STRIDE: T) | SHA-256 cryptographic hash-chained events ($H_i = \text{SHA256}(H_{i-1} \parallel \text{data})$) with automatic tamper detection. | Test intentionally mutating an execution record in SQLite and confirming `verify_integrity()` flags failure. |
| **Output Security** | SEC-OUT-01 | Stored XSS / Formula Injection (STRIDE: T) | HTML entity escaping across all UI templates; CSV formula prefix neutralization (`'`, `=`, `+`, `-`, `@`). | Security test feeding `"><script>alert(1)</script>` and `=cmd|' /C calc'!A0` to UI and report exporters. |
| **Resilience & DoS** | SEC-RES-01 | Memory / Time Resource Exhaustion | Hard execution timeouts (15s), maximum response stream caps (2MB), bounded queue sizes. | Stress test checking response cutoff and task cancellation. |
| **Audit Trail** | SEC-AUD-01 | Non-Repudiation (STRIDE: R) | Append-only audit table logging user ID, IP address, timestamp, action, and JSON parameter snapshots. | Integration test verifying audit log generation on all state-altering endpoints. |

---

## 2. Security Configuration Defaults
- `PASSWORD_MIN_LENGTH`: 12 characters.
- `JWT_EXPIRY_MINUTES`: 60 minutes.
- `MAX_REQUESTS_PER_MINUTE_PER_IP`: 120.
- `TARGET_TIMEOUT_SECONDS_DEFAULT`: 15 seconds.
- `TARGET_MAX_RESPONSE_BYTES`: 2,097,152 (2 MB).
- `DEFAULT_CORS_ORIGINS`: Strictly localhost / same-origin in production.
- `GEMINI_ANALYZE_ENABLED`: `false` by default (opt-in explicit activation).
